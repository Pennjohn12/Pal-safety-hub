// Run the saved callable with the real local policies and synthetic data ports.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import {createEmployeeCertificationOwnerReader} from '../functions/employee-certification-owner.js';
import {snapshotLinkedFieldAuth,snapshotLinkedFieldEmployee} from '../functions/linked-field-snapshot-providers.js';
import {verifyProjectActor} from '../functions/project-record-auth.js';
import projectRecordPolicy from '../functions/project-record-policy.js';
import {canViewProjectPayroll} from '../assets/js/security/project-record-client.js';
import {selectCurrentCertifications,accepted} from '../functions/employee-certification-renewal.js';

const entry=fs.readFileSync(new URL('../functions/index.js',import.meta.url),'utf8');
const code=entry.slice(entry.indexOf('async function readLinkedEmployeeCard('),entry.indexOf('exports.submitEmployeeFieldForm ='));
const grant=()=>({approvedBy:'admin',permissions:['formsRead','payrollRead']});
const job=()=>({name:'Job',status:'active',accessPolicyVersion:'admin-approved-v1',accessVersion:1,
  approvedMemberUids:['owner'],approvedAccess:{owner:grant()}});

test('server and payroll control reject malformed grants even if the permission exists',()=>{
  for(const bad of [null,1,true,{},[],Object.assign([],{owner:grant()}),
    ...[false,1,{},[],''].map(approvedBy=>({owner:{...grant(),approvedBy}})),
    {owner:Object.assign([],grant())},{owner:Object.create(grant())}]){
    const project={...job(),approvedAccess:bad};
    assert.deepEqual(projectRecordPolicy.permissions(project,'owner'),[]);
    assert.equal(canViewProjectPayroll(project,'owner'),false);
  }
  assert.equal(canViewProjectPayroll(job(),'owner'),true);
  assert.deepEqual(projectRecordPolicy.permissions(job(),'owner'),grant().permissions);
});

function fixture(){
  const uid='owner',email='owner@example.invalid',now=Math.floor(Date.now()/1000);
  const account={uid,email,emailVerified:true,disabled:false,tokensValidAfterTime:new Date((now-120)*1000).toISOString()};
  const request={auth:{uid,token:{email,email_verified:true,auth_time:now,iat:now}},
    data:{employeeId:'someone-else',intakeId:'someone-else',action:'approveAccess',targetUid:'someone-else'}};
  const profile={uid,email,name:'Account',disabled:false,role:'employee',accessLevel:'employee',accountState:'active'};
  const employee={id:'worker',emailCanonical:email,name:'Linked worker',phone:'test-phone',privateField:'NEVER_RETURN',
    certifications:[{title:'Existing',url:'NEVER_RETURN',fileName:'NEVER_RETURN',expirationDate:'2027-03-01'},
      {title:'NEVER_RETURN',renewalVersion:1,submissionId:'renewal'}]};
  const claim={employeeId:'worker',authUid:uid,creatorUid:'maker',approvingUid:'reviewer',state:'active',version:1,lockVersion:1};
  const link={...claim,authEmailCanonical:email,intakeId:'orientation',
    authSnapshotHash:snapshotLinkedFieldAuth(account),employeeSnapshotHash:snapshotLinkedFieldEmployee(employee)};
  const intake={id:'orientation',emailCanonical:email,status:'complete',sensitive:'NEVER_RETURN'};
  const rows=new Map([['users/owner',profile],['employeeIdentityLinks/owner',link],['employeeIdentityClaims/worker',claim],
    ['employees/worker',employee],['newHireIntakes/orientation',intake],
    ['employees/legacy',{email,accountUid:uid,name:'NEVER_RETURN'}],['newHireIntakes/legacy',{email,id:'NEVER_RETURN'}]]);
  const reads=[],lists=[],jobs=[job(),{...job(),approvedAccess:{}},{...job(),approvedMemberUids:[]}];
  const authApi={getUser:async id=>{assert.equal(id,uid);return account;}};
  const doc=path=>({path});
  const query=(collection,field,op,value,cap)=>({
    collection,field,op,value,cap,
    where:(key,operator,v)=>query(collection,key,operator,v),
    limit:n=>query(collection,field,op,value,n),
    async get(){
      assert.deepEqual([collection,field,op,value,cap],['projects','approvedMemberUids','array-contains',uid,50]);
      return {docs:jobs.map((project,i)=>({id:'job'+i,data:()=>project}))};
    }
  });
  const tx={async get(ref){
    reads.push(ref.path||ref.collection+'.'+ref.field);
    if(ref.path)return {exists:rows.has(ref.path),data:()=>structuredClone(rows.get(ref.path))};
    assert.equal(ref.op,'==');assert.equal(ref.cap,2);
    const matches=[...rows].filter(([k,v])=>k.startsWith(ref.collection+'/')&&v[ref.field]===ref.value);
    return {size:Math.min(2,matches.length)};
  }};
  const db={doc,collection:query,runTransaction:(fn,options)=>{assert.deepEqual(options,{readOnly:true});return fn(tx);}};
  const own={id:'inspection',projectId:'job0',submittedByUid:uid,submittedBy:uid,formKey:'harness-checklist'};
  const ports={db,admin:{auth:()=>authApi},exports:{},onCall:(_,fn)=>fn,projectRecordPolicy,verifyProjectActor,
    createEmployeeCertificationOwnerReader,selectCurrentCertifications,acceptedCertification:accepted,
    localDateInTimeZone:()=>'2026-12-18',cleanText:(s,n)=>String(s||'').trim().slice(0,n),
    cleanEmail:s=>s.trim().toLowerCase(),requireVerifiedActiveProfile:async()=>profile,
    projectRecords:{async list(actor,options){
      assert.equal(actor.uid,uid);lists.push(options);
      return {rows:[own,{...own,submittedByUid:'other'},{...own,submittedBy:'other'},
        {...own,projectId:'other'},{...own,id:"invalid'"},{...own,submittedByUid:undefined}]};
    }}};
  const call=new Function(...Object.keys(ports),code+';return exports.getMyEmployeeCenter;')(...Object.values(ports));
  return {read:()=>call(request),rows,claim,profile,employee,intake,account,reads,lists,link,jobs,tx};
}
test('only a unique approved pair releases summary fields and the exact linked orientation',async()=>{
  const f=fixture(),out=await f.read();
  assert.equal(out.employeeRecordsAvailable,true);assert.equal(out.profile.name,'Linked worker');
  assert.deepEqual(out.orientation,{id:'orientation',status:'complete',completed:true});
  assert.deepEqual(out.certifications,[{title:'Existing',reviewStatus:'approved',current:true,expirationDate:'2027-03-01'}]);
  assert.doesNotMatch(JSON.stringify(out),/NEVER_RETURN/);
  assert.deepEqual(f.lists,[{projectId:'job0',kind:'fieldForms'}]);assert.equal(out.projects.length,1);
  assert.deepEqual(out.history.map(r=>r.id),['inspection']);
  assert.ok(!f.reads.some(r=>r.includes('legacy')||r.includes('someone-else')));
});
test('an owner with no linked intake cannot inherit one by matching email',async()=>{
  const f=fixture();f.link.intakeId='';
  const out=await f.read();assert.equal(out.employeeRecordsAvailable,true);assert.equal(out.orientation,null);
  assert.ok(!f.reads.some(r=>r.startsWith('newHireIntakes')));
});
test('unproven identity cannot expose personnel data or disrupt separately approved work',async()=>{
  for(const change of [
    f=>f.rows.delete('employeeIdentityLinks/owner'),f=>f.rows.delete('employeeIdentityClaims/worker'),
    f=>f.claim.authUid='other',f=>f.claim.lockVersion++,f=>f.link.operationLock={},
    f=>f.link.state='revoked',f=>f.employee.identityVersion=2,f=>f.employee.archived=true,
    f=>f.intake.emailCanonical='changed@example.invalid',f=>f.link.authSnapshotHash='a'.repeat(64),
    f=>f.rows.set('employees/duplicate',{...f.employee}),f=>f.rows.set('newHireIntakes/duplicate',{...f.intake}),
    f=>f.rows.set('employeeIdentityLinks/duplicate',{...f.link}),f=>f.tx.get=async()=>{throw Error('private');}
  ]){
    const f=fixture();change(f);const out=await f.read();
    assert.equal(out.employeeRecordsAvailable,false);assert.equal(out.profile.name,'Account');
    assert.equal(out.profile.employeeId,'');assert.equal(out.orientation,null);assert.deepEqual(out.certifications,[]);
    assert.equal(out.projects.length,1);assert.equal(out.history.length,1);
    assert.doesNotMatch(JSON.stringify(out),/NEVER_RETURN|Linked worker|test-phone|Existing/);
  }
});
test('project and identity checks are independent in both directions',async()=>{
  const f=fixture();f.jobs[0].approvedMemberUids=[];
  const out=await f.read();assert.equal(out.employeeRecordsAvailable,true);
  assert.deepEqual(f.lists,[]);assert.deepEqual(out.history,[]);assert.deepEqual(out.projects,[]);
});
test('revoked account or mismatched profile stops before any project history or personnel lookup',async()=>{
  for(const change of [f=>f.account.disabled=true,f=>f.profile.uid='other',f=>f.profile.role='admin',
    f=>f.account.tokensValidAfterTime=new Date(Date.now()+60000).toISOString()]){
    const f=fixture();change(f);await assert.rejects(f.read(),{code:'permission-denied'});
    assert.deepEqual(f.reads,[]);assert.deepEqual(f.lists,[]);
  }
});
test('My PAL distinguishes an unverified link from an empty file and never renders stored certificate URLs',async()=>{
  const html=fs.readFileSync(new URL('../projects.html',import.meta.url),'utf8');
  const body=html.slice(html.indexOf('  function renderMyEmployeeCenter(data)'),html.indexOf('  window.openEmployeeOrientation ='));
  const nodes=new Map();
  const element=()=>({children:[],append(child){this.children.push(child);},
    set textContent(v){this.innerHTML=v;},get textContent(){return this.innerHTML;}});
  const document={getElementById(id){if(!nodes.has(id))nodes.set(id,element());return nodes.get(id);},createElement:element};
  const render=new Function('document','setupEmployeeCertUpload','renderEmployeeCenterFormButtons','escapeHtml','canUseLegacyFieldForm',
    body+';return renderMyEmployeeCenter;')(document,()=>{},()=>{},String,projectRecordPolicy.canUseLegacyFieldForm);
  const f=fixture(),confirmed=await f.read();confirmed.certifications[0].url='https://example.invalid/never-show';
  render(confirmed);
  const cert=nodes.get('employee-center-cert-list');
  assert.match(cert.innerHTML,/Existing/);assert.doesNotMatch(cert.innerHTML,/href|never-show/);
  assert.match(cert.children[0].textContent,/PAL Office/);
  assert.match(nodes.get('employee-center-orientation-status').textContent,/Orientation complete/);
  f.rows.delete('employeeIdentityLinks/owner');render(await f.read());
  assert.match(cert.textContent,/could not be verified/);assert.doesNotMatch(cert.innerHTML,/Existing/);
  assert.doesNotMatch(nodes.get('employee-center-attention').innerHTML,/0 certification|complete/);
  assert.match(nodes.get('employee-center-history-list').innerHTML,/PAL Safety Form/);
});
