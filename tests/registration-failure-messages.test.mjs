// Actual page registration functions; injected Auth/database/DOM only.
// No SDK, browser, network, credentials or account creation.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import vm from 'node:vm';
const sources=[['current source',fs.readFileSync(new URL('../projects.html',import.meta.url),'utf8')]];
if(process.env.PAL_SIGNUP_CANDIDATE) sources.push(['narrow Staging candidate',fs.readFileSync(process.env.PAL_SIGNUP_CANDIDATE,'utf8')]);
for(const [label,page] of sources){
  const a=page.indexOf('  async function doRegister()'),b=page.indexOf('  async function doLogout()',a);
  assert.ok(a>=0&&b>a);
  const source=page.slice(a,b);
  function fixture({failAt,code,staging=true,deferred}={}){
    const nodes={
      'reg-name':{value:'Synthetic User'},'reg-email':{value:'synthetic@example.invalid'},
      'reg-password':{value:'SYNTHETIC-NOT-A-CREDENTIAL'},'reg-btn':{disabled:false},
      'reg-error':{textContent:'',classList:{remove(){},add(){}}}
    };
    const calls=[],pending=[],warnings=[];
    const user={uid:'synthetic-uid'};
    const port=async(name,value)=>{calls.push([name,value]);if(failAt===name)throw {code,message:'SECRET-MESSAGE',customData:{password:'SECRET-PASSWORD',token:'SECRET-TOKEN'}};};
    const ctx=vm.createContext({document:{getElementById:id=>nodes[id]},PAL_IS_STAGING:staging,auth:{},db:{},
      cleanAccessText:value=>value.trim().toLowerCase(),serverTimestamp:()=> 'synthetic-server-time',doc:(_db,...parts)=>parts.join('/'),
      createUserWithEmailAndPassword:async()=>{await port('create');if(deferred)await deferred;return {user};},
      updateProfile:async(_user,payload)=>port('name',payload),setDoc:async(path,payload)=>port('profile',{path,payload}),
      sendEmailVerification:async()=>port('email'),showVerificationPending:(_user,message)=>pending.push(message),
      showError:(el,message)=>{el.textContent=message;},console:{warn:(...args)=>warnings.push(args)},verificationResendAvailableAt:0});
    vm.runInContext(source,ctx);
    return {ctx,nodes,calls,pending,warnings,run:()=>ctx.doRegister()};
  }
  test(label+': displays only recognized code and safe fixed text',async()=>{
    const f=fixture({failAt:'create',code:'auth/admin-restricted-operation'});await f.run();
    assert.match(f.nodes['reg-error'].textContent,/administrator must arrange/);
    assert.match(f.nodes['reg-error'].textContent,/registration\/account\/auth\/admin-restricted-operation/);
    assert.doesNotMatch(JSON.stringify([f.nodes,f.warnings]),/SECRET-/);
    assert.deepEqual(f.calls.map(x=>x[0]),['create']);assert.equal(f.pending.length,0);
    assert.equal(f.nodes['reg-password'].value,'');
  });
  test(label+': unknown and prototype-key errors cannot inject provider data',async()=>{
    for(const code of ['<img src=x onerror=SECRET-TOKEN>','toString','__proto__',null]){
      const f=fixture({failAt:'create',code});await f.run();
      assert.match(f.nodes['reg-error'].textContent,/result could not be confirmed/);
      assert.match(f.nodes['reg-error'].textContent,/registration\/account\/unknown/);
      assert.doesNotMatch(f.nodes['reg-error'].textContent,/SECRET-|<img|toString|__proto__/);
    }
  });
  test(label+': display-name failure identifies partial account and stops',async()=>{
    const f=fixture({failAt:'name',code:'auth/internal-error'});await f.run();await f.run();
    assert.deepEqual(f.calls.map(x=>x[0]),['create','name']);assert.equal(f.pending.length,0);
    assert.match(f.nodes['reg-error'].textContent,/account was created, but PAL profile setup did not finish/);
    assert.match(f.nodes['reg-error'].textContent,/registration\/display-name\/auth\/internal-error/);
    assert.equal(f.nodes['reg-btn'].disabled,true);assert.equal(f.nodes['reg-password'].value,'');
  });
  test(label+': profile denial neither sends mail nor repeats account creation',async()=>{
    const f=fixture({failAt:'profile',code:'permission-denied'});await f.run();await f.run();
    assert.deepEqual(f.calls.map(x=>x[0]),['create','name','profile']);assert.equal(f.pending.length,0);
    assert.match(f.nodes['reg-error'].textContent,/Do not register again/);
    assert.match(f.nodes['reg-error'].textContent,/registration\/profile\/permission-denied/);
  });
  test(label+': repeated submit while pending makes only one request',async()=>{
    let resolve;const deferred=new Promise(r=>{resolve=r;});const f=fixture({deferred});
    const first=f.run();await f.run();assert.equal(f.calls.length,1);resolve();await first;
    assert.deepEqual(f.calls.map(x=>x[0]),['create','name','profile','email']);
  });
  test(label+': successful flow preserves employee profile and verification order',async()=>{
    for(const staging of [true,false]){
      const f=fixture({staging});await f.run();
      assert.deepEqual(f.calls.map(x=>x[0]),['create','name','profile','email']);
      const profile=JSON.parse(JSON.stringify(f.calls[2][1]));
      assert.equal(profile.path,'users/synthetic-uid');
      assert.deepEqual(profile.payload,{uid:'synthetic-uid',email:'synthetic@example.invalid',name:'Synthetic User',
        role:'employee',accessLevel:'employee',admin:false,isAdmin:false,disabled:false,
        registrationProvenance:'self-service-v1',createdAt:'synthetic-server-time'});
      assert.equal(f.pending.length,1);assert.match(f.pending[0],/Check your email/);
      assert.equal(f.nodes['reg-password'].value,'');assert.equal(f.nodes['reg-btn'].disabled,true);
    }
  });
  test(label+': verification failure preserves separate recovery without leaking error',async()=>{
    const f=fixture({failAt:'email',code:'SECRET-TOKEN'});await f.run();
    assert.equal(f.pending.length,1);assert.match(f.pending[0],/Resend Verification Email/);
    assert.doesNotMatch(JSON.stringify([f.pending,f.warnings]),/SECRET-/);
    assert.deepEqual(f.calls.map(x=>x[0]),['create','name','profile','email']);
    assert.equal(f.nodes['reg-password'].value,'');
  });
  test(label+': validation does not dispatch; uncertain errors do not claim absence',async()=>{
    const f=fixture();f.nodes['reg-email'].value='';await f.run();assert.equal(f.calls.length,0);
    for(const code of ['auth/network-request-failed','auth/timeout']){
      const failed=fixture({failAt:'create',code});await failed.run();
      assert.match(failed.nodes['reg-error'].textContent,/result could not be confirmed/);
      assert.equal(failed.calls.length,1);assert.equal(failed.pending.length,0);
    }
  });
}
