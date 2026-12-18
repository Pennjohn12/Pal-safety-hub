import assert from 'node:assert/strict';
import test from 'node:test';
import fs from 'node:fs';
import policy from '../functions/project-record-policy.js';
import {verifyProjectActor} from '../functions/project-record-auth.js';
import {projectServiceFixture} from './issue2-project-service-fixture.mjs';

// Exercise the real page and callable bodies with synthetic ports only.
const text=name=>fs.readFileSync(new URL('../'+name,import.meta.url),'utf8');
const home=text('index.html'),entry=text('functions/index.js');
function block(source,start,end){
  const a=source.indexOf(start),b=source.indexOf(end,a+start.length);
  assert.ok(a>=0&&b>a);return source.slice(a,b);
}
function compile(ports,body){return new Function(...Object.keys(ports),body)(...Object.values(ports));}
const project=(id,name,jobNumber)=>({id,name,jobNumber,status:'active',accessPolicyVersion:'admin-approved-v1',
  accessVersion:3,approvedMemberUids:['person'],approvedAccess:{person:{approvedBy:'admin',permissions:['formsWrite']}}});
const a=project('a','Annex','001'),b=project('b','Mill','002');
function browser(projects=[a,b]){
  const auth={currentUser:{uid:'person',emailVerified:true}},saved=[];
  const select={value:''},form={job_name:'Annex',job_number:'001'};
  const controls={'daily-report-project-select':select,'daily-report':{querySelector:()=>form}};
  const ports={auth,palCurrentUser:auth.currentUser,palProjects:projects,palFormAuthEpoch:1,
    getStoredCurrentProject:()=>a,localStorage:{getItem:()=>a.jobNumber},setStoredCurrentProject:()=>{},
    fieldWorkflowWriteAllowed:()=>true,PAL_FIELD_WORKFLOW_DELIVERY_MODE:'pre-cutover',
    document:{getElementById:id=>controls[id]},window:{formToJSON:x=>({...x})},serverTimestamp:()=>0,
    protectedRecords:{save:async(...args)=>saved.push(args)}};
  const api=compile(ports,'let refreshDailyReportProjects;'+block(home,'    function cleanProjectValue(','    let palDocumentSubmissionInFlight')+
    block(home,'    async function saveDailyReportToFirestore()', '    window.saveForm = function(pageId)')+
    'return {find:findProjectForDocument,report:saveDailyReportToFirestore,refresh(fn){refreshDailyReportProjects=fn;},change(){palFormAuthEpoch++;}};');
  return {auth,saved,select,form,...api};
}
test('visible job details override prior device state without using an unrestricted lookup',async()=>{
  const f=browser();
  for(const fields of [{linked_project:' mill '},{job_number:'002'},{job_name:'Mill',job_no:'002'},{project_id:'b'}]){
    assert.equal((await f.find(fields)).id,'b');
  }
  for(const fields of [{},{linked_job_number:'002',project_name:'Annex'},{project_id:'a',job_number:'002'},{projectId:'missing',project_name:'Mill'}]){
    assert.equal(await f.find(fields),null);
  }
  f.auth.currentUser.emailVerified=false;assert.equal(await f.find({job_number:'002'}),null);
});
test('duplicate jobs, wrong assignments and account changes cannot redirect a form',async()=>{
  const f=browser([a,b,project('c','Other','002')]);
  assert.equal(await f.find({job_number:'002'}),null);
  assert.equal((await f.find({job_number:'002',project_name:'Mill'})).id,'b');
  for(const change of [{approvedMemberUids:['other']},{status:'inactive'},{accessPolicyVersion:'legacy'},
    {deleted:true},{archived:true},{approvedAccess:{}},{accessVersion:0}]){
    assert.equal(await browser([{...a,...change}]).find({projectId:'a'}),null);
  }
  const list=[],switching=browser(list);
  switching.refresh(async()=>{list.push(a);switching.change();});
  assert.equal(await switching.find({job_number:'001'}),null);
});
test('report requires a matching selection even with a saved device project',async()=>{
  const projects=structuredClone([a,b]),f=browser(projects);assert.equal((await f.report()).reason,'no-project');
  f.select.value='a';assert.equal((await f.report()).reason,'no-report-access');
  for(const p of projects)p.approvedAccess.person.permissions.push('reportsWrite');
  const previous=f.auth.currentUser;f.auth.currentUser={uid:'other',emailVerified:true};
  assert.equal((await f.report()).reason,'not-signed-in');f.auth.currentUser=previous;
  f.select.value='b';assert.equal((await f.report()).reason,'project-conflict');
  assert.equal(f.saved.length,0);f.select.value='a';assert.equal((await f.report()).saved,true);
  assert.equal(f.saved.length,1);assert.equal(f.saved[0][0],'a');assert.equal(f.saved[0][2].jobNumber,'001');
});

function employee(options={}){
  const f=projectServiceFixture('employee',['formsWrite']);
  const job=f.rows['projects/job'];Object.assign(job,{name:'Mill',jobNumber:'002',id:'spoofed'});
  const snapshot=(id,row)=>({id,exists:!!row,data:()=>structuredClone(row)});
  const ref={where(key,op,value){
    assert.deepEqual([key,op,value],['approvedMemberUids','array-contains','person']);return {
      limit(n){assert.equal(n,201);return {get:async()=>({docs:options.rows||[snapshot('a',a),snapshot('job',job)]})};}
    };
  },doc(id){return {get:async()=>snapshot(id,id==='job'?job:undefined)};}};
  const now=Math.floor(Date.now()/1000),user={uid:'person',email:'person@example.invalid',emailVerified:true,
    disabled:false,tokensValidAfterTime:new Date((now-100)*1000).toISOString()};
  const auth={uid:user.uid,token:{email:user.email,email_verified:true,iat:now,auth_time:now}};
  class HttpsError extends Error{constructor(code,message){super(message);this.code=code;}}
  const ports={exports:{},onCall:(cfg,handler)=>{assert.equal(cfg.region,'us-east1');return handler;},HttpsError,
    db:{collection(name){assert.equal(name,'projects');return ref;}},admin:{auth:()=>({getUser:async()=>user})},
    projectRecords:{mutate:(actor,input)=>{options.beforeWrite?.(job);return f.service.mutate(actor,input);}},
    verifyProjectActor,projectRecordPolicy:policy,requireVerifiedActiveProfile:async()=>f.rows['users/person']};
  const submit=compile(ports,block(entry,'function cleanText(','async function recordIntegrationFailure(')+
    block(entry,'exports.submitEmployeeFieldForm =','exports.updateTextDeliveryStatus =')+';return exports.submitEmployeeFieldForm;');
  return {effects:f.effects,send:hints=>submit({auth,data:{requestId:'2'.repeat(32),formKey:'harness-checklist',
    documentData:{inspector:'Synthetic'},...hints}})};
}
test('employee submission binds to the real document ID and creates one form and one receipt',async()=>{
  for(const hints of [{projectName:' mill ',jobNumber:'002'},{projectId:'job',jobNumber:'002'}]){
    const f=employee();const result=await f.send(hints);assert.equal(result.projectId,'job');
    assert.equal(f.effects.length,2);assert.match(f.effects[0][0],/^projects\/job\/fieldForms\/employee_/);
    assert.equal(f.effects[0][1].submittedByUid,'person');assert.equal(f.effects[1][1].projectId,'job');
  }
});
test('ambiguous, incomplete, unassigned and contradictory employee lookups cannot write',async()=>{
  const doc={id:'b',exists:true,data:()=>b};
  for(const [hints,rows] of [[{projectName:'Annex',jobNumber:'002'}],[{projectId:'missing',projectName:'Mill'}],
    [{jobNumber:'002'},[doc,{...doc,id:'other'}]],[{jobNumber:'002'},[doc,...Array(200).fill({exists:false})]],
    [{jobNumber:'002'},[{...doc,data:()=>({...b,approvedMemberUids:[]})}]]]){
    const f=employee({rows});await assert.rejects(f.send(hints),{code:'not-found'});assert.deepEqual(f.effects,[]);
  }
});
test('the transaction rejects a project rename, job change or revoked assignment after lookup',async()=>{
  for(const patch of [{name:'Annex'},{jobNumber:'003'},{approvedMemberUids:[]}]){
    const f=employee({beforeWrite:job=>Object.assign(job,patch)});
    await assert.rejects(f.send({jobNumber:'002'}),{code:patch.approvedMemberUids?'permission-denied':'failed-precondition'});
    assert.deepEqual(f.effects,[]);
  }
});
