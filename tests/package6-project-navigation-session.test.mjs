import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import vm from 'node:vm';
import {canApproveProjectAccess,canViewProjectPayroll} from '../assets/js/security/project-record-client.js';
const page=fs.readFileSync(new URL('../projects.html',import.meta.url),'utf8');
function body(name){const a=page.search(new RegExp('  (?:async )?function '+name+'\\('));const m=/\n  (?:async )?function /.exec(page.slice(a+1));return page.slice(a,a+1+m.index);}
function fixture(office=true){const nodes={},events=[],listeners=[],messages=[],warnings=[];const get=id=>{if(!nodes[id]){const n=nodes[id]={textContent:'',innerHTML:'',value:'',style:{},active:false};n.classList={contains:()=>n.active,add:()=>n.active=true,remove:()=>n.active=false};}return nodes[id];};const snap=(name='Snapshot',allowed=true)=>({exists:()=>true,data:()=>({name,allowed})});
 const c=vm.createContext({currentUser:{uid:'A'},auth:{currentUser:{uid:'A',emailVerified:true}},currentUserProfile:null,canApproveProjectAccess,canViewProjectPayroll,employeeCenterAuthGeneration:0,currentProject:null,currentProjectDoc:null,requestedProjectId:null,unsubProjectDetail:null,
 invalidateSensitiveDocumentReviewContext:()=>{},closeProtectedPayrollReview:()=>{},linkedFieldHistoryPage:null,ordinaryFieldHistory:null,canUserAccessProject:d=>d?.allowed!==false,isOfficeRole:()=>office,
 currentProjectFieldForms:[],currentProjectDocs:[],currentProjectPhotos:[],currentProjectReports:[],activeProjectFieldFormFilter:'all',activeProjectDashboardSection:'safety',activeProjectDashboardPreviewMode:'week',activeFieldFormsBrowserMonth:'',activeProjectRecordBrowserMonths:{},updateProjectFieldFormSummary:()=>{},
 URL,window:{location:{href:'https://example.invalid/projects.html'}},history:{replaceState:()=>{}},localStorage:{setItem:()=>{}},document:{getElementById:get,activeElement:null},esc:x=>x,capitalize:x=>x,showView:id=>{get('view-detail').active=id==='view-detail';events.push(['view',id]);},closeProjectSectionWindow:()=>{},db:{},doc:(_db,_col,id)=>({id}),
 getDoc:async ref=>{events.push(['read',ref.id]);return snap();},onSnapshot:(ref,callback,error)=>{const item={id:ref.id,callback,error,closed:false};listeners.push(item);events.push(['listen',ref.id]);return()=>{item.closed=true;events.push(['unsubscribe',ref.id]);};},
 updateProjectSummary:data=>events.push(['summary',data.name]),loadProjectDocs:id=>events.push(['docs',id]),loadProjectPhotos:id=>events.push(['photos',id]),loadProjectReports:id=>events.push(['reports',id]),loadProjectFieldForms:id=>events.push(['forms',id]),loadProjectForemen:data=>events.push(['foremen',data.name]),loadEmployees:async()=>events.push(['employees']),syncSignedTicketRequestsForProject:async(id,data)=>events.push(['sync',id,data.name]),renderProjectTicketsTab:()=>events.push(['tickets']),renderProjectWarehouseTab:()=>events.push(['warehouse']),toast:m=>messages.push(m),console:{warn:(...x)=>warnings.push(x)}});
 vm.runInContext(page.match(/  let projectNavigationGeneration = 0;/)[0]+'\n'+['openProject','refreshProjectDetail','backToProjects'].map(body).join('\n'),c);return {c,get,events,listeners,messages,warnings,snap,run:(id='project-A')=>c.openProject(id,{name:id,allowed:true})};}
function pause(x,key){let release,reject,entered;const ready=new Promise(r=>entered=r),gate=new Promise((r,j)=>{release=r;reject=j;}),old=x.c[key];x.c[key]=async(...args)=>{const value=await old(...args);entered();await gate;return value;};return {ready,release,reject};}
const drift={account:x=>{x.c.currentUser={uid:'A'};x.c.auth.currentUser={uid:'A'};},auth:x=>x.c.employeeCenterAuthGeneration++,back:x=>x.c.backToProjects(),view:x=>x.c.showView('view-projects'),access:x=>x.c.canUserAccessProject=()=>false};
for(const stage of ['getDoc','loadEmployees'])for(const change of Object.keys(drift))for(const failure of [false,true])test(`initial ${stage} ${change} rejection=${failure}`,async()=>{const x=fixture(),g=pause(x,stage),p=x.run();await g.ready;drift[change](x);const before=x.events.length;failure?g.reject(Error('synthetic')):g.release();await p.catch(()=>{});if(change==='access'){assert.equal(x.c.currentProject,null);assert.equal(x.events.at(-1)[0],'view');}else assert.equal(x.events.length,before);assert.equal(x.listeners.length,0);assert.equal(x.warnings.length,0);});
for(const office of [true,false])test('current project positive office='+office,async()=>{const x=fixture(office);await x.run();assert.equal(x.listeners.length,1);assert.equal(x.events.some(e=>e[0]==='employees'),office);assert.equal(x.events.filter(e=>e[0]==='sync').length,1);await x.listeners[0].callback(x.snap('Live'));assert.equal(x.c.currentProject.name,'Live');assert.equal(x.events.filter(e=>e[0]==='sync').length,2);});
test('A to B to A keeps only newest listener owner',async()=>{const x=fixture(),g=pause(x,'getDoc'),p=x.run();await g.ready;x.c.getDoc=async()=>x.snap();await x.run('project-B');await x.run('project-A');g.release();await p;assert.equal(x.listeners.length,2);assert.equal(x.listeners[0].closed,true);assert.equal(x.listeners[1].closed,false);assert.equal(x.c.currentProject.id,'project-A');});
for(const change of Object.keys(drift))test('obsolete snapshot ignored '+change,async()=>{const x=fixture();await x.run();drift[change](x);const before=x.events.length;await x.listeners[0].callback(x.snap('Stale'));if(change==='access'){assert.equal(x.c.currentProject,null);assert.equal(x.listeners[0].closed,true);}else assert.equal(x.events.length,before);assert.notEqual(x.c.currentProjectDoc?.name,'Stale');});
for(const change of Object.keys(drift))for(const failure of [false,true])test(`snapshot employees ${change} rejection=${failure}`,async()=>{const x=fixture();await x.run();const g=pause(x,'loadEmployees'),p=x.listeners[0].callback(x.snap('Live'));await g.ready;drift[change](x);const before=x.events.length;failure?g.reject(Error('private employee')):g.release();await p;assert.equal(x.events.length,before);assert.equal(x.warnings.length,0);});
test('newer snapshot suppresses older post-employee continuation',async()=>{const x=fixture();await x.run();const g=pause(x,'loadEmployees'),p=x.listeners[0].callback(x.snap('Old'));await g.ready;x.c.loadEmployees=async()=>{};await x.listeners[0].callback(x.snap('New'));const count=x.events.length;g.release();await p;assert.equal(x.events.length,count);assert.equal(x.c.currentProjectDoc.name,'New');assert.equal(x.events.at(-1)[2],'New');});
test('same-ID snapshot replacement stays current',async()=>{const x=fixture();await x.run();await x.listeners[0].callback(x.snap('First'));await x.listeners[0].callback(x.snap('Second'));assert.equal(x.c.currentProject.id,'project-A');assert.equal(x.c.currentProject.name,'Second');assert.equal(x.listeners[0].closed,false);});
test('denied returned project goes back without listener',async()=>{const x=fixture();x.c.getDoc=async()=>x.snap('Denied',false);await x.run();assert.equal(x.listeners.length,0);assert.equal(x.c.currentProject,null);assert.match(x.messages[0],/do not have access/);});
test('denied snapshot closes its owned listener',async()=>{const x=fixture();await x.run();await x.listeners[0].callback(x.snap('Denied',false));assert.equal(x.c.currentProject,null);assert.equal(x.listeners[0].closed,true);});
for (const kind of ['listener-denied','missing','initial-denied','initial-missing']) {
  test('the current detail closes and forgets its records on '+kind, async () => {
    const x=fixture();
    if (kind==='initial-denied') x.c.getDoc=async()=>{throw Error('Private error details');};
    if (kind==='initial-missing') x.c.getDoc=async()=>({exists:()=>false});
    await x.run();
    if (!kind.startsWith('initial-')) {
      x.c.currentProjectFieldForms.push('Synthetic record');
      if (kind==='missing') await x.listeners[0].callback({exists:()=>false});
      else x.listeners[0].error(Error('Private error details'));
      assert.equal(x.listeners[0].closed,true);
    } else assert.equal(x.listeners.length,0);
    assert.equal(x.c.currentProject,null);assert.equal(x.c.currentProjectDoc,null);
    assert.equal(x.c.currentProjectFieldForms.length,0);assert.equal(x.get('view-detail').active,false);
    assert.equal(x.messages.length,1);assert.doesNotMatch(x.messages[0],/Private/);
  });
}
test('late listener errors do not retire another project or a reopened project',async()=>{
  const x=fixture();await x.run();await x.run('project-B');
  x.listeners[0].error(Error('Old A'));assert.equal(x.c.currentProject.id,'project-B');
  await x.run();x.listeners[0].error(Error('Old A'));x.listeners[1].error(Error('Old B'));
  assert.equal(x.c.currentProject.id,'project-A');assert.equal(x.listeners[2].closed,false);assert.deepEqual(x.messages,[]);
});
test('the fresh document controls payroll visibility and live grant changes update it without reopening',async()=>{
  const x=fixture(),button=x.get('project-payroll-read-button');
  const row={name:'A',id:'wrong',accessPolicyVersion:'admin-approved-v1',accessVersion:1,status:'active',
    approvedMemberUids:['A'],approvedAccess:{A:{approvedBy:'admin',permissions:['payrollRead']}}};
  const snap=overrides=>({exists:()=>true,data:()=>({...row,...overrides})});
  x.c.getDoc=async()=>snap({});await x.run();
  assert.equal(x.c.currentProject.id,'project-A');assert.equal(button.hidden,false);
  for(const invalid of [{approvedMemberUids:[]},{accessVersion:0},{approvedAccess:{}},{accessPolicyVersion:'old'},
    {status:'inactive'},{archived:true},{deleted:true},{approvedAccess:{A:{permissions:['payrollRead']}}},
    {approvedAccess:{A:{approvedBy:'admin',permissions:['formsRead']}}}]) {
    await x.listeners[0].callback(snap(invalid));assert.equal(button.hidden,true);
    await x.listeners[0].callback(snap({}));assert.equal(button.hidden,false);
  }
  x.listeners[0].error(Error('Access revoked'));assert.equal(button.hidden,true);
});
test('synchronous stale registration closes only just-created handle',async()=>{const x=fixture();let closed=false;x.c.onSnapshot=()=>{x.c.backToProjects();return()=>closed=true;};await x.run();assert.equal(closed,true);assert.equal(x.c.unsubProjectDetail,null);});
test('refresh without owner predicate fails closed',async()=>{const x=fixture();await x.c.refreshProjectDetail('project-A');assert.equal(x.events.length,0);});
test('late sync failure is silent after retirement',async()=>{const x=fixture();let reject;x.c.syncSignedTicketRequestsForProject=()=>new Promise((_r,j)=>reject=j);await x.run();x.c.backToProjects();reject(Error('private sync'));await new Promise(setImmediate);assert.equal(x.warnings.length,0);});
test('current sync failure is fixed and sanitized',async()=>{const x=fixture();x.c.syncSignedTicketRequestsForProject=async()=>{throw Error('private sync');};await x.run();await new Promise(setImmediate);assert.deepEqual(x.warnings,[['GC signature sync failed.']]);});
for(const stale of [false,true])test('actual safety opener plus project helpers stale='+stale,async()=>{const x=fixture();Object.assign(x.c,{allEmployeeSafetyRecords:[{id:'record',source:'fieldForm',sourceId:'form-original',projectId:'project-A',form:{}}],allProjects:[{id:'project-A',name:'A',allowed:true}],safetyRecordCenterLoadGeneration:0,sensitiveApprovalRecoveryContextGeneration:0,canUseLegacyFieldForm:()=>true,LEGACY_INCIDENT_UNAVAILABLE:'Unavailable',switchTab:()=>x.events.push(['tab']),openFieldFormDetail:id=>x.events.push(['detail',id]),invalidateSensitiveDocumentReviewContext:()=>x.c.sensitiveApprovalRecoveryContextGeneration++});x.c.document.querySelector=()=>null;vm.runInContext(body('openOriginalSafetyRecord')+'\n'+body('closeModal'),x.c);const g=pause(x,'getDoc'),p=x.c.openOriginalSafetyRecord('record');await g.ready;if(stale){x.c.currentUser={uid:'B'};x.c.auth.currentUser={uid:'B'};}g.release();await p;assert.equal(x.events.some(e=>e[0]==='detail'),!stale);assert.equal(x.listeners.length,stale?0:1);});
test('new navigation retires old subscription even when new refresh fails',async()=>{const x=fixture();await x.run();x.c.getDoc=async()=>{throw Error('private');};await x.run('project-B');assert.equal(x.listeners[0].closed,true);assert.equal(x.c.unsubProjectDetail,null);assert.deepEqual(x.messages,['The project could not be loaded. Refresh and try again.']);});
