import test from 'node:test';import assert from 'node:assert/strict';import fs from 'node:fs';
import {createEmployeePhoneSetup,readEmployeeMfaSetupProfile,normalizeUsMobile} from '../assets/js/security/employee-phone-setup.js';
test('US mobile entry adds the country code once, accepts familiar formatting and rejects malformed or foreign input',()=>{
 for(const value of ['2025550123','(202) 555-0123','202 555 0123','202-555-0123','202.555.0123','12025550123','+1 202 555 0123','+12025550123'])assert.equal(normalizeUsMobile(value),'+12025550123');
 for(const value of ['+2025550123','+4402025550123','202555012','20255501234','(2025550123','2025550123 x9','202555abc3','++12025550123','+11 202 555 0123',42,null])assert.equal(normalizeUsMobile(value),null);
});
const tick=()=>new Promise(r=>setImmediate(r));
const deferred=()=>{let resolve;const promise=new Promise(r=>{resolve=r;});return {promise,resolve};};
class Element{
 constructor(tag,document){Object.assign(this,{tag,document,children:[],events:{},style:{},value:'',open:false,hidden:false,disabled:false,textContent:''});}
 append(...items){for(const x of items){x.parent=this;this.children.push(x);}}
 setAttribute(k,v){this[k]=v;}addEventListener(k,f){(this.events[k]??=[]).push(f);}
 async emit(k){for(const f of this.events[k]||[])await f({preventDefault(){}});}
 get isConnected(){return this===this.document.body||!!this.parent?.isConnected;}
 showModal(){this.open=true;}close(){this.open=false;void this.emit('close');}
 remove(){if(this.parent)this.parent.children=this.parent.children.filter(x=>x!==this);this.parent=null;}focus(){}
}
const flatten=x=>[x,...x.children.flatMap(flatten)];
function fixture(){
 const document={createElement:tag=>new Element(tag,document)};document.body=new Element('body',document);
 const app={options:{projectId:'pal-safety-hub-staging'}},user={uid:'person',email:'person@example.invalid',emailVerified:true},auth={name:'PAL',app,currentUser:user};
 const profile={uid:user.uid,email:user.email,role:'employee',accessLevel:'employee',admin:false,isAdmin:false,disabled:false};
 const s={enabled:true,current:true,factors:[],passwordGate:null,sendGate:null,enrollGate:null,sendError:false,signOutError:false},calls=[];
 const now=()=>2100000000;let watch,host;
 class PhoneAuthProvider{
  constructor(a){assert.equal(a,auth);}
  async verifyPhoneNumber(options){calls.push('sms');assert.equal(options.phoneNumber,'+12025550123');if(s.sendGate)await s.sendGate.promise;if(s.sendError)throw Error('PRIVATE_PROVIDER_DETAIL');return 'session';}
  static credential(id,code){assert.equal(id,'session');assert.equal(code,'123456');return {opaque:true};}
 }
 const sdk={PhoneAuthProvider,PhoneMultiFactorGenerator:{assertion:()=>({opaque:true})},EmailAuthProvider:{credential(email,password){assert.equal(email,user.email);assert.equal(password,'Synthetic-password!');return {opaque:true};}},
  async reload(){calls.push('reload');},async reauthenticateWithCredential(){calls.push('password');if(s.passwordGate)await s.passwordGate.promise;return {user,operationType:'reauthenticate'};},
  async getIdTokenResult(){return {claims:{auth_time:now(),firebase:{sign_in_provider:'password'}}};},getMultiFactorResolver(){throw Error('NO_CHALLENGE_EXPECTED');},
  multiFactor:()=>({enrolledFactors:s.factors,getSession:async()=>({opaque:true}),enroll:async()=>{calls.push('enroll');if(s.enrollGate)await s.enrollGate.promise;s.factors=[{uid:'factor',factorId:'phone',phoneNumber:'+12025550123'}];}}),
  async signOut(){calls.push('sign-out');if(s.signOutError)throw Error('PRIVATE_PROVIDER_DETAIL');auth.currentUser=null;host.accountChanged();},
  RecaptchaVerifier:class{constructor(){calls.push('verifier');}clear(){calls.push('clear');}}};
 host=createEmployeePhoneSetup({app,auth,sdk,document,enabled:()=>s.enabled,now,readOwnProfile:async()=>{calls.push('profile');return {...profile};},schedule:f=>{watch=f;return 1;},unschedule:()=>{watch=null;}});
 const find=(tag,text)=>flatten(document.body).find(e=>e.tag===tag&&(text===undefined||e.textContent===text));
 const input=type=>flatten(document.body).find(e=>e.tag==='input'&&e.type===type);
 const setup=()=>host.setup({current:()=>s.current});
 const open=async()=>{const promise=setup();await tick();assert.ok(find('dialog')?.open);return {promise};};
 const send=async()=>{input('tel').value='2025550123';input('password').value='Synthetic-password!';await find('button','Verify password and send setup code').emit('click');};
 const confirm=async()=>{input('text').value='123456';await find('button','Confirm phone and sign out').emit('click');};
 return {s,calls,host,profile,app,user,auth,document,find,input,setup,open,send,confirm,watch:()=>watch?.()};
}
test('inactive, foreign-project, unverified, privileged or disabled profiles never send or enroll',async()=>{
 for(const alter of [f=>f.s.enabled=false,f=>f.app.options.projectId='production',f=>f.user.emailVerified=false,
  f=>f.profile.role='admin',f=>f.profile.admin=true,f=>f.profile.disabled=true,f=>f.profile.accountState='pending',f=>f.profile.email='other@example.invalid',f=>f.s.factors=[{uid:'old',factorId:'phone'}]]){
  const f=fixture();alter(f);assert.equal(await f.setup(),'not-completed');assert.ok(!f.calls.includes('sms'));assert.ok(!f.calls.includes('enroll'));assert.equal(f.document.body.children.length,0);
 }
});
test('explicit password and phone possession enroll exactly one factor, preserve Employee role and sign out',async()=>{
 const f=fixture(),{promise}=await f.open();assert.ok(!f.calls.includes('sms'));const baseline=structuredClone(f.profile);
 await f.send();assert.equal(f.input('password').value,'');assert.equal(f.input('tel').value,'');assert.equal(f.calls.filter(x=>x==='sms').length,1);assert.ok(!f.calls.includes('enroll'));
 await f.confirm();assert.equal(await promise,'enrolled-sign-in-required');assert.equal(f.auth.currentUser,null);assert.deepEqual(f.profile,baseline);
 assert.equal(f.calls.filter(x=>x==='enroll').length,1);assert.equal(f.calls.filter(x=>x==='sign-out').length,1);assert.equal(f.calls.filter(x=>x==='clear').length,1);assert.equal(f.document.body.children.length,0);
});
test('cancellation during password or SMS cannot continue to enrollment or restart uncertain work',async()=>{
 for(const phase of ['passwordGate','sendGate']){
  const f=fixture(),{promise}=await f.open();f.s[phase]=deferred();const pending=f.send();await tick();f.host.cancel();assert.equal(await promise,'not-completed');f.s[phase].resolve();await pending;
  assert.ok(!f.calls.includes('enroll'));assert.ok(!f.calls.includes('sign-out'));assert.equal(await f.setup(),'not-completed');if(phase==='passwordGate')assert.ok(!f.calls.includes('sms'));
 }
});
test('late enrollment after account switch cannot sign out the different account or return success',async()=>{
 const f=fixture(),{promise}=await f.open();await f.send();f.s.enrollGate=deferred();const pending=f.confirm();await tick();
 const other={uid:'other'};f.auth.currentUser=other;f.host.accountChanged();assert.equal(await promise,'not-completed');f.s.enrollGate.resolve();await pending;
 assert.equal(f.auth.currentUser,other);assert.ok(!f.calls.includes('sign-out'));assert.equal(await f.setup(),'not-completed');
});
test('changed profile before enrollment denies; uncertain send or failed signout never claims completion or retries',async()=>{
 for(const mode of ['profile','send','signout']){
  const f=fixture(),{promise}=await f.open();if(mode==='send')f.s.sendError=true;await f.send();
  if(mode==='profile'){f.profile.accessLevel='admin';await f.confirm();}if(mode==='signout'){f.s.signOutError=true;await f.confirm();}
  const expected=mode==='signout'?'Your phone was added, but sign-out was not confirmed. Close this window and sign out manually. Do not add your phone again.':'Phone setup was not confirmed. No access was granted. Close this window and reload before trying again.';
  assert.equal(f.find('p',expected).textContent,expected);
  assert.doesNotMatch(flatten(f.document.body).map(e=>e.textContent).join(' '),/PRIVATE_PROVIDER_DETAIL|Synthetic-password|123456/);
  await f.find('button','Cancel').emit('click');assert.equal(await promise,mode==='signout'?'sign-out-unconfirmed':'not-completed');assert.equal(f.calls.filter(x=>x==='sms').length,1);
  assert.equal(f.calls.filter(x=>x==='enroll').length,mode==='signout'?1:0);assert.equal(await f.setup(),'not-completed');
 }
});
test('repeated clicks and invalid local fields never duplicate a provider operation',async()=>{
 const f=fixture(),{promise}=await f.open();f.input('tel').value='bad';f.input('password').value='Synthetic-password!';await f.find('button','Verify password and send setup code').emit('click');assert.ok(!f.calls.includes('password'));
 f.s.sendGate=deferred();const pending=f.send();await tick();await f.find('button','Verify password and send setup code').emit('click');f.s.sendGate.resolve();await pending;await f.confirm();
 assert.equal(await promise,'enrolled-sign-in-required');assert.equal(f.calls.filter(x=>x==='password').length,1);assert.equal(f.calls.filter(x=>x==='sms').length,1);
});
test('masked profile reader admits only the signed-in Staging account and rejects extra fields, redirects and oversized output',async()=>{
 const app={options:{projectId:'pal-safety-hub-staging'}},user={uid:'person',emailVerified:true},auth={app,currentUser:user};
 const raw={name:'projects/pal-safety-hub-staging/databases/(default)/documents/users/person',fields:{uid:{stringValue:'person'},role:{stringValue:'employee'},admin:{booleanValue:false}}};let calls=0;
 const sdk={getIdToken:async()=> 'synthetic-token'};
 const run=(body=raw,status=200)=>readEmployeeMfaSetupProfile({app,auth,user,sdk,fetch:async(url,options)=>{calls++;assert.match(url,/\/users\/person\?mask.fieldPaths=uid&/);assert.ok(!url.includes('synthetic-token'));assert.equal(options.redirect,'error');assert.equal(options.credentials,'omit');assert.equal(options.headers.Authorization,'Bearer synthetic-token');return new Response(JSON.stringify(body),{status});}});
 assert.deepEqual(await run(),{uid:'person',role:'employee',admin:false});
 const get=sdk.getIdToken;for(const value of [null,'','bad token']){const n=calls;sdk.getIdToken=async()=>value;await assert.rejects(run());assert.equal(calls,n);}sdk.getIdToken=get;
 await assert.rejects(run({...raw,fields:{...raw.fields,ssn:{stringValue:'forbidden'}}}));await assert.rejects(run({...raw,name:raw.name.replace('/person','/other')}));
 await assert.rejects(run(raw,403));await assert.rejects(run({padding:'x'.repeat(17000)}));auth.currentUser={uid:'other'};const previous=calls;await assert.rejects(run());assert.equal(calls,previous);
 auth.currentUser=user;user.uid=undefined;await assert.rejects(run());assert.equal(calls,previous);
 user.uid='person:one';const result=await readEmployeeMfaSetupProfile({app,auth,user,sdk,fetch:async url=>{assert.match(url,/\/users\/person%3Aone\?/);return new Response(JSON.stringify({...raw,name:raw.name.replace('/person','/person:one')}));}});assert.equal(result.role,'employee');
});
test('actual page offers only inactive Staging self-service, preserves privileged policies and cancels on account/navigation changes',()=>{
 const page=fs.readFileSync(new URL('../projects.html',import.meta.url),'utf8');assert.match(page,/PAL_DOCUMENT_MFA_CHALLENGE_ENABLED = false/);
 assert.match(page,/window.openOwnPhoneSetup = async/);assert.match(page,/currentUserProfile.admin===false && currentUserProfile.isAdmin===false/);
 assert.match(page,/employeePhoneSetup.accountChanged\(\)/);assert.match(page,/pagehide',\(\)=>employeePhoneSetup.cancel\(\)/);
 const source=fs.readFileSync(new URL('../assets/js/security/employee-phone-setup.js',import.meta.url),'utf8');
 assert.doesNotMatch(source,/setDoc\(|updateDoc\(|approveAccess\(|requireInitialSmsSetup\(|verifyInitialSetupProvenance|unenroll\(/);
});
