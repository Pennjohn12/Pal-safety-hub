import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import vm from 'node:vm';
import {createProjectMfaVerification} from '../assets/js/security/project-mfa-verification.js';
import {openProjectAccessPanel} from '../assets/js/security/project-access-panel.js';
import {canApproveProjectAccess,canViewProjectPayroll} from '../assets/js/security/project-record-client.js';
import {buildIssue2MfaBrowserFixture} from './issue2-mfa-browser-fixture.mjs';
import {adminScenario} from './issue2-project-service-fixture.mjs';
const tick=()=>new Promise(resolve=>setImmediate(resolve));
const deferred=()=>{let resolve;const promise=new Promise(r=>{resolve=r;});return {promise,resolve};};
class Element {
  constructor(tag,document){this.tag=tag;this.document=document;this.children=[];this.events={};this.style={};this.value='';this.open=false;this.hidden=false;this.disabled=false;this.textContent='';}
  append(...items){for(const item of items){item.parent=this;this.children.push(item);if(this.tag==='select'&&!this.value)this.value=item.value;}}
  replaceChildren(...items){this.children=[];this.append(...items);}
  setAttribute(k,v){this[k]=v;}
  addEventListener(name,fn){(this.events[name]??=[]).push(fn);}
  async emit(name){for(const fn of this.events[name]||[])await fn({preventDefault(){}});}
  get isConnected(){return this===this.document.body||!!this.parent?.isConnected;}
  showModal(){this.open=true;}
  close(){this.open=false;void this.emit('close');}
  remove(){if(this.parent)this.parent.children=this.parent.children.filter(x=>x!==this);this.parent=null;}
  focus(){}
}
const flatten=e=>[e,...e.children.flatMap(flatten)];
function documentFixture(){const document={createElement:tag=>new Element(tag,document),createTextNode:text=>{const e=new Element('#text',document);e.textContent=text;return e;}};document.body=new Element('body',document);return document;}
function fixture(){
  const document=documentFixture(),calls=[];
  const user={uid:'person',email:'person@example.invalid',emailVerified:true};
  const app={options:{projectId:'pal-safety-hub-staging'}},auth={app,name:'PAL',currentUser:user};
  const s={current:true,enabled:true,fresh:false,seconds:2100000000,factors:[{uid:'phone-1',factorId:'phone',phoneNumber:'+12025550123'}],passwordGate:null,sendGate:null,resolveGate:null,resolveError:false,tokenMutate:x=>x};
  const claims=()=>s.tokenMutate({sub:user.uid,email:user.email,email_verified:true,auth_time:s.seconds-(s.fresh?1:400),iat:s.seconds,exp:s.seconds+3600,firebase:{sign_in_second_factor:'phone',second_factor_identifier:'phone-1'}});
  const error=()=>({code:'auth/multi-factor-auth-required',customData:{appName:'PAL',operationType:'reauthenticate'}});
  class PhoneAuthProvider{
    constructor(a){assert.equal(a,auth);}
    async verifyPhoneNumber(options,verifier){assert.ok(options.session);assert.ok(verifier);calls.push('sms');if(s.sendGate)await s.sendGate.promise;return 'verification-id';}
    static credential(id,code){assert.equal(id,'verification-id');assert.equal(code,'123456');return {opaque:true};}
  }
  const sdk={PhoneAuthProvider,PhoneMultiFactorGenerator:{assertion:()=>({opaque:true})},
    EmailAuthProvider:{credential(email,password){assert.equal(email,user.email);assert.equal(password,'private-password');calls.push('password-credential');return {opaque:true};}},
    async reauthenticateWithCredential(u){assert.equal(u,user);calls.push('password');if(s.passwordGate)await s.passwordGate.promise;throw error();},
    async reload(u){assert.equal(u,user);calls.push('reload');},
    async getIdTokenResult(u,force){assert.equal(u,user);assert.equal(force,true);calls.push('token');return {claims:claims()};},
    multiFactor:()=>({enrolledFactors:s.factors}),signOut:async()=>{throw Error('No automatic sign-out');},
    RecaptchaVerifier:class{constructor(a,host){assert.equal(a,auth);assert.ok(host.isConnected);calls.push('verifier');}clear(){calls.push('clear');}},
    getMultiFactorResolver(a,e){assert.equal(a,auth);assert.equal(e.customData.operationType,'reauthenticate');calls.push('resolver');
      return {session:{opaque:true},hints:s.hints??s.factors,async resolveSignIn(){calls.push('resolve');if(s.resolveGate)await s.resolveGate.promise;if(s.resolveError)throw Error('PRIVATE_PROVIDER_DETAIL');s.fresh=true;return {user,operationType:'reauthenticate'};}};}
  };
  let watch;
  const host=createProjectMfaVerification({app,auth,sdk,document,enabled:()=>s.enabled,now:()=>s.seconds,
    schedule:fn=>{watch=fn;return 1;},unschedule:()=>{watch=null;}});
  const find=(tag,text)=>flatten(document.body).find(e=>e.tag===tag&&(text===undefined||e.textContent===text));
  const verify=()=>host.verify({current:()=>s.current,purpose:'opening payroll'});
  async function open(){const promise=verify();await tick();assert.ok(find('dialog')?.open);return {promise};}
  async function send(){find('input').value='private-password';await find('button','Verify password and send code').emit('click');}
  async function confirm(){flatten(document.body).find(e=>e.tag==='input'&&e.type==='text').value='123456';await find('button','Verify code').emit('click');}
  return {document,calls,user,auth,app,s,sdk,host,find,verify,open,send,confirm,watch:()=>watch?.()};
}

test('disabled and wrong-environment paths call no SDK or document operations',async()=>{
  for(const alter of [f=>f.s.enabled=false,f=>f.app.options.projectId='pal-safety-hub',f=>f.user.emailVerified=false]){
    const f=fixture();alter(f);assert.equal(await f.verify(),false);assert.deepEqual(f.calls,[]);assert.equal(f.document.body.children.length,0);
  }
});
test('current verified phone token avoids another SMS, but expired or mismatched claims cannot',async()=>{
  const f=fixture();f.s.fresh=true;assert.equal(await f.verify(),true);assert.deepEqual(f.calls,['reload','token']);
  for(const mutate of [c=>({...c,sub:'other'}),c=>({...c,auth_time:2100000001,iat:2100000000}),c=>({...c,exp:2100000000}),c=>({...c,firebase:{...c.firebase,second_factor_identifier:'other'}})]){
    const g=fixture();g.s.fresh=true;g.s.tokenMutate=mutate;const {promise}=await g.open();await g.find('button','Cancel').emit('click');assert.equal(await promise,false);assert.ok(!g.calls.includes('sms'));
  }
});
test('real controller/adapter composition requires explicit password and code actions and fresh readback',async()=>{
  const f=fixture(),{promise}=await f.open();assert.deepEqual(f.calls,['reload','token']);
  await f.send();assert.equal(f.calls.filter(c=>c==='sms').length,1);assert.equal(f.find('input').value,'');
  await f.confirm();assert.equal(await promise,true);assert.equal(f.document.body.children.length,0);
  assert.equal(f.calls.filter(c=>c==='resolve').length,1);assert.equal(f.calls.filter(c=>c==='clear').length,1);
  assert.deepEqual(f.calls.slice(-2),['reload','token']);
  assert.ok(f.calls.indexOf('clear') < f.calls.lastIndexOf('token'));
});
test('a previously enrolled phone with an opaque ID works for both recent and refreshed verification',async()=>{
  const uid='dHlwZSs/A+I=';
  for(const recent of [true,false]){
    const f=fixture();f.s.fresh=recent;f.s.factors[0].uid=uid;
    f.s.hints=[{uid,factorId:'phone',phoneNumber:'+1 (***) ***-**23'}];
    f.s.tokenMutate=c=>({...c,firebase:{...c.firebase,second_factor_identifier:uid}});
    if(recent)assert.equal(await f.verify(),true);
    else {const {promise}=await f.open();await f.send();await f.confirm();assert.equal(await promise,true);}
    assert.equal(f.calls.filter(x=>x==='sms').length,recent?0:1);
  }
});
test('a different phone in the challenge cannot receive an approval or payroll code',async()=>{
  const f=fixture();f.s.hints=[{...f.s.factors[0],uid:'replacement'}];
  const {promise}=await f.open();await f.send();
  assert.ok(f.calls.includes('resolver'));assert.ok(!f.calls.includes('sms'));
  assert.equal(f.find('button','Verify password and send code').disabled,true);
  await f.find('button','Cancel').emit('click');assert.equal(await promise,false);
});
test('a phone replacement before or during code confirmation fails even with a matching replacement token',async()=>{
  for(const when of ['before','during']){
    const f=fixture(),{promise}=await f.open();await f.send();
    if(when==='during')f.s.resolveGate=deferred();
    const pending=when==='during'?f.confirm():null;
    if(pending){await tick();assert.ok(f.calls.includes('resolve'));}
    f.s.factors=[{...f.s.factors[0],uid:'replacement'}];
    f.s.tokenMutate=c=>({...c,firebase:{...c.firebase,second_factor_identifier:'replacement'}});
    if(pending){f.s.resolveGate.resolve();await pending;}else await f.confirm();
    assert.equal(f.calls.includes('resolve'),when==='during');
    assert.equal(f.find('button','Verify code').disabled,true);
    await f.find('button','Cancel').emit('click');assert.equal(await promise,false);
  }
});
test('no or ambiguous phone factor never offers enrollment or sends SMS',async()=>{
  for(const factors of [[],[{uid:'one',factorId:'totp'}],[{uid:'one',factorId:'phone'},{uid:'two',factorId:'phone'}]]){
    const f=fixture();f.s.factors=factors;const {promise}=await f.open();assert.equal(f.find('button','Verify password and send code').hidden,true);
    await f.find('button','Cancel').emit('click');assert.equal(await promise,false);assert.ok(!f.calls.includes('sms'));
  }
});
test('cancel during password verification cannot send a late code or start another flow',async()=>{
  const f=fixture();f.s.passwordGate=deferred();const {promise}=await f.open();const pending=f.send();await tick();
  f.host.cancel();assert.equal(await promise,false);f.s.passwordGate.resolve();await pending;
  assert.ok(!f.calls.includes('sms'));assert.equal(await f.verify(),false);assert.equal(f.document.body.children.length,0);
});
test('account or project changes during SMS discard the code UI and clear the owned verifier',async()=>{
  for(const change of [f=>f.auth.currentUser={uid:'other'},f=>f.s.current=false]){
    const f=fixture();f.s.sendGate=deferred();const {promise}=await f.open();const pending=f.send();await tick();change(f);f.watch();
    assert.equal(await promise,false);f.s.sendGate.resolve();await pending;
    assert.equal(f.calls.filter(c=>c==='sms').length,1);assert.ok(!f.calls.includes('resolve'));assert.equal(f.calls.filter(c=>c==='clear').length,1);
    assert.equal(f.document.body.children.length,0);
  }
});
test('cancel during code verification cannot return approval after a late Auth effect',async()=>{
  const f=fixture(),{promise}=await f.open();await f.send();f.s.resolveGate=deferred();const pending=f.confirm();await tick();
  f.host.cancel();assert.equal(await promise,false);f.s.resolveGate.resolve();await pending;
  assert.equal(await f.verify(),false);assert.equal(f.calls.filter(c=>c==='resolve').length,1);assert.equal(f.document.body.children.length,0);
});
test('ambiguous provider result and failed fresh-token readback never produce success or automatic retries',async()=>{
  for(const alter of [f=>f.s.resolveError=true,f=>f.s.tokenMutate=c=>({...c,firebase:{...c.firebase,second_factor_identifier:'different'}})]){
    const f=fixture(),{promise}=await f.open();await f.send();alter(f);await f.confirm();
    assert.equal(f.find('button','Verify code').disabled,true);assert.equal(await f.verify(),false);
    assert.doesNotMatch(flatten(f.document.body).map(e=>e.textContent).join(' '),/PRIVATE_PROVIDER_DETAIL|private-password|123456/);
    await f.find('button','Cancel').emit('click');assert.equal(await promise,false);assert.equal(f.calls.filter(c=>c==='sms').length,1);
  }
});
test('overlapping starts and repeated send clicks do not duplicate an Auth or SMS operation',async()=>{
  const f=fixture(),{promise}=await f.open();assert.equal(await f.verify(),false);
  f.s.passwordGate=deferred();const pending=f.send();await tick();await f.find('button','Verify password and send code').emit('click');
  f.s.passwordGate.resolve();await pending;await f.confirm();assert.equal(await promise,true);
  assert.equal(f.calls.filter(c=>c==='password').length,1);assert.equal(f.calls.filter(c=>c==='sms').length,1);
});
test('access panel cancellation prevents the write, and successful verification preserves the reviewed selection',async()=>{
  for(const mode of ['cancel','close','success']){
    const document=documentFixture(),gate=deferred(),writes=[];let context;
    await openProjectAccessPanel({document,project:{name:'Test',accessVersion:3},users:[{id:'target',uid:'target',name:'Person',role:'employee',accessLevel:'employee',disabled:false}],current:()=>true,
      approve:async(...args)=>writes.push(args),refresh:async()=>{},verifyIdentity:current=>{context=current;return gate.promise;}});
    const find=tag=>flatten(document.body).find(e=>e.tag===tag);
    find('textarea').value='Approved for ordinary forms';find('input').checked=true;
    const save=flatten(document.body).find(e=>e.textContent==='Save approved access');const work=save.emit('click');await tick();
    if(mode==='close')find('dialog').close();
    else {assert.equal(find('textarea').disabled,true);find('textarea').value='changed after confirmation began';find('select').value='other';}
    gate.resolve(mode!=='cancel');await work;
    if(mode==='success')assert.deepEqual(writes,[['target',['formsRead'],3,'Approved for ordinary forms']]);
    else assert.equal(writes.length,0);
    if(mode==='close')assert.equal(context(),false);
    if (find('dialog')?.open) find('dialog').close();
  }
});
test('an open project roster retires on an account or project change even during verification', async () => {
  const document=documentFixture(), gate=deferred(), writes=[];
  let current=true,watch,cleared=0;
  await openProjectAccessPanel({document,project:{name:'Test'},current:()=>current,
    users:[{uid:'worker',id:'worker',disabled:false,role:'employee',accessLevel:'employee'}],
    schedule(fn){watch=fn;return 32;},unschedule(id){assert.equal(id,32);cleared++;},
    verifyIdentity:()=>gate.promise,approve:async(...args)=>writes.push(args),refresh:async()=>{}});
  const elements=flatten(document.body), reason=elements.find(e=>e.tag==='textarea');
  reason.value='Assigned to crew';
  elements.find(e=>e.tag==='input').checked=true;
  const pending=elements.find(e=>e.textContent==='Save approved access').emit('click');
  current=false;watch();gate.resolve(true);await pending;
  assert.equal(cleared,1);assert.equal(reason.value,'');assert.equal(document.body.children.length,0);
  assert.deepEqual(writes,[]);
});
test('roster shows the full selected email and ID, and never saves an undisplayed target',async()=>{
  const document=documentFixture(), writes=[];
  const common='same-prefix-'.repeat(4);
  const users=['a','b'].map(id=>({id,uid:id,name:'Same Name',email:common+id+'@example.invalid',
    role:'employee',accessLevel:'employee',disabled:false}));
  users.push({...users[0],uid:'former',id:'former',disabled:true,email:'removed@example.invalid'});
  await openProjectAccessPanel({document,project:{name:'Test',approvedAccess:{former:{permissions:['formsRead']}}},
    users,current:()=>true,approve:async(...args)=>writes.push(args),refresh:async()=>{},verifyIdentity:async()=>true});
  const all=flatten(document.body), find=tag=>all.find(e=>e.tag===tag);
  const select=find('select'), identity=all.find(e=>e['aria-live']==='polite');
  assert.equal(identity.textContent,users[0].email+' · Account ID a');
  assert.match(identity.style.cssText,/overflow-wrap:anywhere/);
  const save=all.find(e=>e.textContent==='Save approved access');
  find('textarea').value='Grant ordinary access';find('input').checked=true;
  select.value='b';await save.emit('click');
  assert.deepEqual(writes,[]);
  await select.emit('change');
  assert.equal(identity.textContent,users[1].email+' · Account ID b');
  assert.equal(find('textarea').value,'');assert.equal(find('input').checked,false);
  select.value='former';await select.emit('change');
  assert.equal(identity.textContent,'Account ID former');
  select.value='';await select.emit('change');
  assert.equal(identity.textContent,'');assert.equal(save.disabled,true);
  select.value='b';await select.emit('change');
  find('textarea').value='Grant ordinary access';find('input').checked=true;
  await save.emit('click');
  assert.deepEqual(writes,[['b',['formsRead'],0,'Grant ordinary access']]);
});
test('only matching active profile IDs can receive grants, and former accounts allow removal only',async()=>{
  const document=documentFixture(),writes=[],employee={role:'employee',accessLevel:'employee',disabled:false};
  const users=[{...employee,uid:'wrong',id:'other'}, {...employee,id:'pending',uid:'pending',accountState:'role-change-pending'},
    {...employee,id:'stale',uid:'stale',accessLevel:'admin'}, {...employee,id:'old',uid:'old',disabled:true},
    {...employee,id:'new',uid:'new'}];
  await openProjectAccessPanel({document,current:()=>true,users,project:{name:'Test',accessVersion:3,
    approvedAccess:{old:{permissions:['payrollRead']}}},verifyIdentity:async()=>true,
    approve:async(...args)=>writes.push(args),refresh:async()=>{}});
  const elements=flatten(document.body), select=elements.find(e=>e.tag==='select');
  assert.deepEqual(select.children.map(o=>o.value),['new','old']);
  select.value='old';await select.emit('change');
  assert.equal(elements.find(e=>e.tag==='fieldset').disabled,true);
  elements.find(e=>e.tag==='input').checked=true;
  elements.find(e=>e.tag==='textarea').value='Assignment ended';
  await elements.find(e=>e.textContent==='Remove project access').emit('click');
  assert.deepEqual(writes,[['old',[],3,'Assignment ended']]);
});
test('the project verification switch is off by default and independent of document activation',()=>{
  const page=fs.readFileSync(new URL('../projects.html',import.meta.url),'utf8');
  assert.match(page,/const PAL_PROJECT_MFA_ENABLED = false;/);
  assert.match(page,/const PAL_DOCUMENT_MFA_CHALLENGE_ENABLED = false;/);
  const condition=page.match(/const projectMfaVerification = createProjectMfaVerification\(\{[\s\S]*?enabled:\(\)=>([^}]+)}/)[1];
  for(const staging of [false,true])for(const project of [false,true])for(const documents of [false,true]){
    assert.equal(vm.runInNewContext(condition,{PAL_PROJECT_MFA_ENABLED:project,PAL_IS_STAGING:staging,
      PAL_DOCUMENT_MFA_CHALLENGE_ENABLED:documents}),project&&staging);
  }
  assert.equal(page.match(/PAL_PROJECT_MFA_ENABLED/g).length,2);
});
test('assembled Admin page passes the reviewed selection through the real client, actor check and service',async t=>{
  const source=buildIssue2MfaBrowserFixture().html.match(/<script>([\s\S]*?)<\/script>/)[1];
  for(const mode of ['forms','inactive','demoted','payroll','unassigned']){
    await t.test(mode,async()=>{
      const f=adminScenario(mode),document=documentFixture(),watches=new Set();
      const controls=new Map(['sample-access','sample-payroll','sample-status'].map(key=>[key,document.createElement('button')]));
      const all=()=>flatten(document.body);
      const find=(tag,text)=>all().find(e=>e.tag===tag&&(text===undefined||e.textContent===text));
      document.getElementById=key=>controls.get(key);document.querySelector=tag=>find(tag);
      const ctx=vm.createContext({document,structuredClone,crypto,
        setInterval(fn){watches.add(fn);return fn;},clearInterval(fn){watches.delete(fn);},
        syntheticProjectCall:(...args)=>f.invoke(...structuredClone(args))});
      ctx.window=ctx;
      vm.runInContext(source,ctx);
      ctx.issue2MfaFixture.reset(mode);
      const payroll=['payroll','unassigned'].includes(mode);
      const pending=controls.get(payroll?'sample-payroll':'sample-access').emit('click');await tick();
      find('input').value='Synthetic-password!';
      await find('button','Verify password and send code').emit('click');
      assert.deepEqual(f.calls,[]);
      all().find(e=>e.type==='text').value='123456';
      await find('button','Verify code').emit('click');await pending;
      if(!payroll){
        assert.equal(find('select').children.length,1);
        assert.equal(find('select').value,'target');
        find('textarea').value='Synthetic assignment';
        if(mode!=='inactive')find('input').checked=true;
        await find('button',mode==='inactive'?'Remove project access':'Save approved access').emit('click');
      }
      assert.deepEqual(f.calls,[payroll?'listProjectRecordsV1':'manageProjectRecordV1']);
      if(mode==='payroll'){
        assert.ok(find('p','1 authorized payroll records.'));
        assert.equal(f.effects[0][1].action,'payroll.viewed');
        assert.deepEqual(f.effects[0][1].recordIds,['pay']);
      }else if(mode==='demoted'||mode==='unassigned'){
        assert.deepEqual(f.effects,[]);assert.ok(f.reads.includes('users/admin'));
        assert.ok(!f.reads.includes('projects/job/fieldForms'));
        assert.ok(all().some(e=>(payroll?/Payroll could not be opened/:/Access denied. Check your Admin role/).test(e.textContent)));
      }else{
        assert.equal(f.effects.length,2);
        const update=f.effects[0][1];assert.equal(update.accessVersion,5);
        if(mode==='forms')assert.deepEqual(update.approvedAccess.target.permissions,['formsRead']);
        else assert.ok(!Object.hasOwn(update.approvedAccess,'target'));
        assert.equal(f.effects[1][1].actorUid,'admin');assert.equal(f.effects[1][1].recordId,'target');
      }
      find('dialog')?.close();
      assert.equal(watches.size,0);
    });
  }
});
test('assembled project listener handles first grant and withdrawal with the actual panels',async t=>{
  const fixture=buildIssue2MfaBrowserFixture({navigation:true});
  const source=fixture.html.match(/<script>([\s\S]*?)<\/script>/)[1];
  assert.equal(fixture.sourcePins.length,9);assert.match(fixture.html,/connect-src 'none'/);
  assert.doesNotMatch(source,/^\s*import\s|\bfetch\s*\(|httpsCallable\s*\(|initializeApp\s*\(/m);
  for(const action of ['grant','revokePayroll','deny','missing','reopen','pending']){
    await t.test(action,async()=>{
      const payroll=['revokePayroll','deny','pending'].includes(action);
      const mode=payroll?'payroll':'first',f=adminScenario(mode);
      const document=documentFixture(),watches=new Set(),controls=new Map();
      for(const [,id] of fixture.html.matchAll(/ id="([\w-]+)"/g)){
        const el=document.createElement('div'),classes=new Set();
        el.classList={contains:n=>classes.has(n),toggle:(n,b)=>b?classes.add(n):classes.delete(n)};
        controls.set(id,el);
      }
      const find=(tag,text)=>flatten(document.body).find(el=>el.tag===tag&&(text===undefined||el.textContent===text));
      document.getElementById=id=>controls.get(id);document.querySelector=tag=>find(tag);
      const ctx=vm.createContext({document,structuredClone,crypto,URL,location:{href:'https://example.invalid/'},
        setInterval(fn){watches.add(fn);return fn;},clearInterval(fn){watches.delete(fn);},
        syntheticProjectCall:(...args)=>f.invoke(...structuredClone(args))});
      ctx.window=ctx;vm.runInContext(source,ctx);
      const page=ctx.issue2ProjectFixture;await page.open(mode);
      const button=controls.get(payroll?'project-payroll-read-button':'project-access-admin-button');
      assert.equal(button.hidden,false);
      const pending=button.onclick();await tick();
      assert.ok(find('input'));
      if(action==='pending'){page.deny();await pending;}
      else {
        find('input').value='Synthetic-password!';
        await find('button','Verify password and send code').emit('click');
        flatten(document.body).find(e=>e.type==='text').value='123456';
        await find('button','Verify code').emit('click');await pending;
        if(payroll){
          assert.ok(find('dd','Synthetic worker'));
          assert.equal(f.effects[0][1].action,'payroll.viewed');
        }else assert.equal(find('select').value,'target');
        if(action==='grant'){
          find('textarea').value='Synthetic assignment';find('input').checked=true;
          await find('button','Save approved access').emit('click');
          assert.equal(f.effects[0][1].accessVersion,1);
          assert.deepEqual(f.effects[0][1].approvedMemberUids,['target']);
        }else await page[action]();
      }
      for(const watch of [...watches])watch();
      await tick();
      assert.equal(!!find('dialog'),false);assert.equal(watches.size,0);
      assert.equal(page.closed(),['missing','deny','pending'].includes(action));
      assert.equal(f.calls.length,['grant','revokePayroll','deny'].includes(action)?1:0);
      assert.equal(!!find('dd','Synthetic worker'),false);
      if(payroll)assert.equal(button.hidden,true);
    });
  }
});
test('actual page payroll and access entry points stop before data access when verification is declined',async()=>{
  const page=fs.readFileSync(new URL('../projects.html',import.meta.url),'utf8');
  for(const name of ['openCurrentProjectPayroll','openCurrentProjectAccess']){
    const start=page.indexOf('  async function '+name+'(');assert.ok(start>0);const tail=page.slice(start);const end=/^  }\r?$/m.exec(tail);
    const body=tail.slice(0,end.index+end[0].length);let effects=0;
    const user={uid:'admin',emailVerified:true},project={id:'job',accessVersion:1,status:'active',
      accessPolicyVersion:'admin-approved-v1',approvedMemberUids:['admin'],approvedAccess:{admin:{approvedBy:'admin',permissions:['payrollRead']}}};
    let prompts=0;
    const context=vm.createContext({currentUser:user,auth:{currentUser:user},currentProject:project,employeeCenterAuthGeneration:1,
      projectNavigationGeneration:1,canViewProjectPayroll,canApproveProjectAccess,currentUserProfile:{id:'admin',uid:'admin',role:'admin',accessLevel:'admin',disabled:false},
      isAdminRole:()=>true,projectMfaVerification:{verify:async()=>{prompts++;return false;}},document:{},
      openProjectPayrollPanel:()=>effects++,openProjectAccessPanel:()=>effects++,getDocs:()=>effects++,getDoc:()=>effects++});
    await new vm.Script(body+'\n'+name+'()').runInContext(context);assert.equal(prompts,1);assert.equal(effects,0);
  }
  assert.match(page,/PAL_DOCUMENT_MFA_CHALLENGE_ENABLED = false/);
  assert.match(page,/onAuthStateChanged\(auth,[\s\S]*?projectMfaVerification\.cancel\(\)/);
  assert.match(page,/function showView\(id\) \{\s+projectMfaVerification\.cancel\(\)/);
});
test('a reopened project or changed grant retires earlier approval and payroll work',async()=>{
  const page=fs.readFileSync(new URL('../projects.html',import.meta.url),'utf8');
  for(const name of ['openCurrentProjectPayroll','openCurrentProjectAccess']){
    const caller=page.slice(page.indexOf('  async function '+name+'(')).split(/\r?\n  }/)[0]+'\n  }';
    for (const change of name.endsWith('Payroll') ? ['reopen','new-grant','withdraw'] : ['reopen']){
      const user={uid:'admin',emailVerified:true},gate=deferred();
      let calls=0,started=false;
      const context=vm.createContext({currentUser:user,auth:{currentUser:user},currentProject:{id:'job',status:'active',
        accessPolicyVersion:'admin-approved-v1',accessVersion:1,approvedMemberUids:['admin'],
        approvedAccess:{admin:{approvedBy:'admin',permissions:['payrollRead']}}},
        currentUserProfile:{id:'admin',uid:'admin',role:'admin',accessLevel:'admin',disabled:false},
        employeeCenterAuthGeneration:3,projectNavigationGeneration:2,canApproveProjectAccess,canViewProjectPayroll,
        projectMfaVerification:{verify:async()=>{started=true;return gate.promise;}},
        openProjectPayrollPanel:()=>calls++,openProjectAccessPanel:()=>calls++,getDocs:()=>calls++,getDoc:()=>calls++,
        document:{},db:{},doc:()=>{},collection:()=>{},toast:()=>calls++});
      const result=vm.runInContext(caller+'\n'+name+'()',context);
      assert.ok(started);
      if(change==='reopen') context.projectNavigationGeneration++;
      if(change==='new-grant') context.currentProject.accessVersion++;
      if(change==='withdraw') context.currentProject.approvedMemberUids=[];
      gate.resolve(true);await result;
      assert.equal(calls,0,change);
    }
  }
});
test('legacy admin status and stale profiles cannot open the project roster or trigger phone checks',async()=>{
  const page=fs.readFileSync(new URL('../projects.html',import.meta.url),'utf8');
  const body=page.match(/  async function openCurrentProjectAccess\(\) \{[\s\S]*?^  }/m)[0];
  assert.match(page,/accessButton.hidden = !canApproveProjectAccess\(auth.currentUser, currentUserProfile\)/);
  for(const mode of ['employee','flags','mismatch','disabled','unverified','stale','legacy-document','revoked-during-check']){
    let reads=0,prompts=0;
    const user={uid:'person',emailVerified:mode!=='unverified'};
    const profile={id:mode==='legacy-document'?'old':'person',uid:mode==='stale'?'old':'person',role:'admin',accessLevel:'admin',disabled:mode==='disabled'};
    if(mode==='employee'||mode==='flags')profile.role=profile.accessLevel='employee';
    if(mode==='flags')profile.isAdmin=profile.admin=true;
    if(mode==='mismatch')profile.accessLevel='office';
    const ctx=vm.createContext({currentUser:user,auth:{currentUser:user},currentUserProfile:profile,
      projectNavigationGeneration:1,canApproveProjectAccess,isAdminRole:()=>true,currentProject:{id:'job'},employeeCenterAuthGeneration:1,
      projectMfaVerification:{verify:async()=>{prompts++;if(mode==='revoked-during-check')profile.role='employee';return true;}},
      db:{},collection:()=>({}),doc:()=>({}),getDocs:()=>reads++,getDoc:()=>reads++,toast:()=>{}});
    await vm.runInContext(body+'\nopenCurrentProjectAccess()',ctx);
    assert.equal(reads,0);assert.equal(prompts,mode==='revoked-during-check'?1:0);
  }
});
