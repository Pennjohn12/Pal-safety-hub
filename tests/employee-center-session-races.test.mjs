// Actual saved page lifecycle/cache/loader functions with in-memory view/Auth
// ports. No HTML rendering engine, Firebase SDK, real Auth or network.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import vm from 'node:vm';
import {canUseLegacyFieldForm} from '../assets/js/legacy-field-form-boundary.js';
const html=fs.readFileSync(new URL('../projects.html',import.meta.url),'utf8');
const slice=(start,end)=>{const at=html.indexOf(start);assert.notEqual(at,-1,start);const stop=html.indexOf(end,at+start.length);assert.notEqual(stop,-1,end);return html.slice(at,stop);};
const state=slice('  function clearMyEmployeeCenterPrivateState()', '  const employeeCenterForms =');
const loader=slice('  window.loadMyEmployeeCenter =', '  function renderEmployeeCenterFormButtons()');
const observer=slice('  onAuthStateChanged(auth, async user => {','  function updateUserUI(user)');
const readers=slice('  window.openEmployeeOrientation =','  window.openEmployeePalForm =')+
  slice('  window.startEmployeeFormReuse =','  async function loadUserProfile(user)');
const logout=slice('  async function doLogout()','  //  PROJECTS');
const flush=()=>new Promise(resolve=>setImmediate(resolve));
const data=name=>({employeeRecordsAvailable:true,profile:{name},orientation:{id:'private-'+name},certifications:[{url:'https://example.invalid/'+name}],
  history:[{id:'form-'+name,formKey:'harness-checklist',documentData:{notes:name}}]});

test('unconfirmed links hide private cards and orientation without losing ordinary form history',async()=>{
  for(const flag of [false,undefined,'true']){
    const {c,set}=fixture();set('A');
    const load=c.loadMyEmployeeCenter(true);
    c.loads[0].resolve({data:{...data('A'),employeeRecordsAvailable:flag}});await load;
    assert.equal(c.myEmployeeCenterData.orientation,null);
    assert.equal(c.myEmployeeCenterData.certifications.length,0);
    assert.equal(c.myEmployeeCenterData.history[0].id,'form-A');
    c.openEmployeeOrientation();assert.equal(c.location.href,'');
  }
});
test('My PAL cache excludes incident/protected history and direct reuse cannot bypass that boundary',async()=>{
  const f=fixture(),c=f.c;f.set('A');const run=c.loadMyEmployeeCenter(true);
  const response=data('A');response.history.push(
    {id:'incident',formKey:'incident-report',documentData:{private:'never cached'}},
    {id:'s_'+'a'.repeat(64),formKey:'harness-checklist',documentData:{private:'never cached'}},
    {id:'partial',formKey:'harness-checklist',binding:null,documentData:{private:'never cached'}});
  c.loads[0].resolve({data:response});await run;
  assert.equal(c.myEmployeeCenterData.history.length,1);assert.equal(c.myEmployeeCenterData.history[0].id,'form-A');
  c.myEmployeeCenterData.history=[{id:'forged',formKey:'harness-checklist',formTitle:'Incident Report',documentData:{private:'never copied'}}];
  c.startEmployeeFormReuse('forged');assert.equal(f.stored.length,0);
});
function fixture(){
  const nodes=new Map();
  const document={getElementById:id=>{
    if(!nodes.has(id)){const node={style:{},classList:{remove(){}}};Object.defineProperty(node,'textContent',{get:()=>node.text||'',set:value=>{node.text=value;node.innerHTML='';}});nodes.set(id,node);}
    return nodes.get(id);
  }};
  const c=vm.createContext({canUseLegacyFieldForm,resetLocalBackupVerification:()=>{},URLSearchParams,document,location:{search:'',href:''},console:{error:()=>{},warn:()=>{}},auth:{currentUser:null},
    publicSafetySignProjectId:null,publicSafetySignFormId:null,publicSafetySignToken:null,publicDailyAccessToken:null,
    publicTicketSignProjectId:null,publicTicketSignTicketId:null,publicTicketSignToken:null,publicNewHireIntakeId:null,
    employeeCenterForms:[['harness-checklist']],sessionStorage:{removeItem:key=>removed.push(key),setItem:(key,value)=>stored.push({key,value})}});
  const removed=[],stored=[];
  vm.runInContext(`window=globalThis;currentUser=null;currentUserProfile=null;myEmployeeCenterData=null;myEmployeeCenterDataUid=null;
    employeeCenterAuthGeneration=0;employeeCenterRequestGeneration=0;unsubProjects=null;unsubProjectDetail=null;
    loads=[];profiles=[];views=[];routes=[];roleApplies=[];toasts=[];signouts=0;cleanupCalls=[];
    // Count page cleanup boundary calls; real payroll/vault rendering is outside this fixture.
    retireNewHireW4Form=()=>cleanupCalls.push('w4');
    closeProtectedPayrollReview=()=>cleanupCalls.push('payroll');
    clearSensitiveVaultView=()=>cleanupCalls.push('vault');
    clearOfficeDocumentCacheState=()=>{}; // Actual Office retirement has its own composed fixture.
    sensitiveDocumentJourney={clear:lane=>cleanupCalls.push('document-'+lane)};
    sensitiveUploadBatchRecovery={invalidate:()=>cleanupCalls.push('upload-recovery')};
    sensitiveDocumentMfaChallenge={accountChanged:async()=>true,blocksPasswordLogin:()=>false,offer:()=>false};
    PAL_DOCUMENT_MFA_CHALLENGE_ENABLED=false;PAL_IS_STAGING=false;
    projectCancels=0;phoneResets=0;
    projectMfaVerification={cancel:()=>projectCancels++};
    employeePhoneSetup={accountChanged:()=>phoneResets++};
    documentMfaNavigationEpoch=0;currentProject=null;
    retireDocumentMfaChallenge=()=>{}; // Challenge lifecycle has its own composed suite.
    getMyEmployeeCenterCallable=()=>new Promise((resolve,reject)=>loads.push({resolve,reject}));
    loadUserProfile=user=>new Promise((resolve,reject)=>profiles.push({user,resolve,reject}));
    onAuthStateChanged=(_auth,callback)=>{observer=callback;};
    showView=name=>routes.push(name);updateUserUI=()=>{};renderEmployeeCenterFormButtons=()=>{};
    applyRoleUI=()=>roleApplies.push(currentUserProfile.uid);isEmployeeOnlyRole=()=>true;
    isDisabledRole=()=>currentUserProfile.role==='disabled';showVerificationPending=()=>{};
    signOut=async()=>{signouts++;auth.currentUser=null;};showError=()=>{};
    renderMyEmployeeCenter=value=>{views.push(value);for(const id of ['employee-center-cert-list','employee-center-history-list','employee-center-reuse-list'])document.getElementById(id).textContent=value.profile.name;};
    toast=value=>toasts.push(value);`,c);
  vm.runInContext(state+loader+readers+logout+observer,c);
  function user(uid){return {uid,email:uid+'@example.invalid',emailVerified:true};}
  const set=uid=>{const value=user(uid);c.auth.currentUser=value;c.currentUser=value;return value;};
  return {c,nodes,removed,stored,set,user,emit:uid=>{const value=uid===null?null:user(uid);c.auth.currentUser=value;return c.observer(value);}};
}
test('A logout B with delayed A success and failed B refresh cannot retain A certifications history reuse or cache',async()=>{
  const f=fixture(),c=f.c;f.set('A');let loaded=c.loadMyEmployeeCenter(true);c.loads[0].resolve({data:data('A')});await loaded;
  assert.equal(c.myEmployeeCenterDataUid,'A');assert.equal(f.nodes.get('employee-center-cert-list').textContent,'A');
  const old=c.loadMyEmployeeCenter(true),signedOut=f.emit(null);
  assert.equal(c.projectCancels,1);assert.equal(c.phoneResets,1);
  assert.deepEqual(Array.from(c.cleanupCalls),['w4','payroll','vault','document-upload','upload-recovery']);
  assert.equal(c.myEmployeeCenterData,null);await signedOut;
  const authB=f.emit('B');c.profiles[0].resolve({uid:'B',role:'employee'});await authB;
  c.loads[2].reject(Error('private B failure'));await flush();
  c.loads[1].resolve({data:data('A-delayed')});await old;
  assert.equal(c.myEmployeeCenterData,null);assert.equal(c.myEmployeeCenterDataUid,null);
  for(const id of ['employee-center-cert-list','employee-center-history-list','employee-center-reuse-list','employee-center-meta'])assert.equal(f.nodes.get(id).textContent,'',id);
  const before=c.location.href;c.openEmployeeOrientation();c.startEmployeeFormReuse('form-A');
  assert.equal(c.location.href,before);assert.equal(f.stored.length,0);assert.ok(f.removed.includes('pal-employee-form-reuse'));
});
test('a stale A profile completion including disabled role cannot overwrite route profile or sign out B',async()=>{
  for(const failure of [false,true]){
    const f=fixture(),c=f.c,first=f.emit('A'),second=f.emit('B');
    assert.deepEqual(Array.from(c.cleanupCalls),['w4','payroll','vault','document-upload','upload-recovery','w4','payroll','vault','document-upload','upload-recovery']);
    c.profiles[1].resolve({uid:'B',role:'employee'});await second;
    c.loads[0].resolve({data:data('B')});await flush();
    c.console.warn=()=>assert.fail('stale profile failure must not publish a warning');
    if(failure)c.profiles[0].reject(Error('private A'));else c.profiles[0].resolve({uid:'A',role:'disabled'});await first;
    assert.equal(c.currentUser.uid,'B');assert.equal(c.currentUserProfile.uid,'B');assert.equal(c.signouts,0);
    assert.deepEqual(Array.from(c.roleApplies),['B']);assert.equal(c.myEmployeeCenterDataUid,'B');
  }
});
test('old account failure cannot clear a newer successful B result',async()=>{
  const f=fixture(),c=f.c;f.set('A');const old=c.loadMyEmployeeCenter(true);
  const next=f.emit('B');c.profiles[0].resolve({uid:'B',role:'employee'});await next;
  c.loads[1].resolve({data:data('B')});await flush();c.loads[0].reject(Error('private A'));await old;
  assert.equal(c.myEmployeeCenterDataUid,'B');assert.equal(f.nodes.get('employee-center-cert-list').textContent,'B');
  assert.equal(c.views.length,1);
});
test('live UID mismatch before observer delivery invalidates cache and disables orientation/reuse readers',async()=>{
  const f=fixture(),c=f.c;f.set('A');const pending=c.loadMyEmployeeCenter(true);c.loads[0].resolve({data:data('A')});await pending;
  c.auth.currentUser=f.user('B');c.openEmployeeOrientation();c.startEmployeeFormReuse('form-A');
  assert.equal(c.myEmployeeCenterData,null);assert.equal(c.location.href,'');assert.equal(f.stored.length,0);
  const before=c.loads.length;await c.loadMyEmployeeCenter(false);assert.equal(c.loads.length,before);
  assert.equal(f.nodes.get('employee-center-cert-list').textContent,'');
});
test('same-UID overlapping refresh accepts newest only and any current refresh failure clears every private projection',async()=>{
  for(const fail of [false,true]){
    const f=fixture(),c=f.c;f.set('A');const first=c.loadMyEmployeeCenter(true),second=c.loadMyEmployeeCenter(true);
    c.loads[1].resolve({data:data('A-new')});await second;
    if(fail)c.loads[0].reject(Error('private stale'));else c.loads[0].resolve({data:data('A-old')});await first;
    assert.equal(c.views.length,1);assert.equal(f.nodes.get('employee-center-history-list').textContent,'A-new');
    const last=c.loadMyEmployeeCenter(true);c.loads[2].reject(Error('private current'));await last;
    assert.equal(c.myEmployeeCenterData,null);assert.equal(f.nodes.get('employee-center-history-list').textContent,'');
  }
});
test('explicit logout clears immediately, before awaited signout, and its late completion cannot hide a new account',async()=>{
  const f=fixture(),c=f.c;f.set('A');const loaded=c.loadMyEmployeeCenter(true);c.loads[0].resolve({data:data('A')});await loaded;
  vm.runInContext('signOut=()=>new Promise(resolve=>{cleanupCalls.push("signout");finishSignout=resolve;});',c);
  const logout=c.doLogout();assert.equal(c.myEmployeeCenterData,null);assert.equal(f.nodes.get('employee-center-cert-list').textContent,'');
  assert.deepEqual(Array.from(c.cleanupCalls),['w4','payroll','vault','document-upload','upload-recovery','signout']);
  const next=f.emit('B');c.profiles[0].resolve({uid:'B',role:'employee'});await next;
  c.finishSignout();await logout;assert.equal(c.routes.at(-1),'view-employee-center');
});
test('hard-login fallback cannot apply late A credentials or profile after B becomes current',async()=>{
  const source=slice('  async function doLogin()', '  async function doRegister()');
  for(const stage of ['credential','profile','profile-error']){
    const f=fixture(),c=f.c;
    f.nodes.set('login-email',{value:'A@example.invalid'});f.nodes.set('login-password',{value:'synthetic-only'});
    c.signInWithEmailAndPassword=()=>new Promise(resolve=>{c.finishCredential=resolve;});
    c.reload=async()=>{};c.getIdToken=async()=>{};c.setTimeout=()=>0;c.loginInProgress=false;
    vm.runInContext(source,c);const login=c.doLogin();
    if(stage!=='credential'){f.set('A');c.finishCredential({user:f.user('A')});await flush();assert.equal(c.profiles.length,1);}
    const next=f.emit('B');c.profiles.at(-1).resolve({uid:'B',role:'employee'});await next;
    if(stage==='credential')c.finishCredential({user:f.user('A')});
    else if(stage==='profile-error')c.profiles[0].reject(Error('private A profile'));
    else c.profiles[0].resolve({uid:'A',role:'disabled'});
    await login;assert.equal(c.currentUser.uid,'B');assert.equal(c.currentUserProfile.uid,'B');assert.equal(c.signouts,0);
    assert.deepEqual(Array.from(c.roleApplies),['B']);
  }
});
