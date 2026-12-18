import {createPrivilegedSmsMfaSdkAdapter} from './privileged-sms-mfa-sdk-adapter.js';
import {createPrivilegedSmsFirstFactorProvider} from './privileged-sms-first-factor.js';

// Collect a US national number. Only the SDK needs international formatting.
export function normalizeUsMobile(value){
  if(typeof value!=='string'||value.length>40)return null;
  const match=/^(?:(?:\+1|1)[ .-]?)?(?:\(([2-9]\d{2})\)|([2-9]\d{2}))[ .-]?(\d{3})[ .-]?(\d{4})$/.exec(value.trim());
  return match ? '+1'+(match[1]||match[2])+match[3]+match[4] : null;
}

export async function readEmployeeMfaSetupProfile({app,auth,user,sdk,fetch:request}){
  const keys=['uid','email','role','accessLevel','disabled','admin','isAdmin','status','accountState'];
  const current=()=>app?.options?.projectId==='pal-safety-hub-staging'&&auth?.app===app
    &&auth.currentUser===user&&user?.emailVerified===true&&typeof user.uid==='string'&&/^[A-Za-z0-9:_-]{1,128}$/.test(user.uid);
  if(!current())throw Error('SETUP_UNAVAILABLE');
  const token=await sdk.getIdToken(user,true);
  if(!current()||typeof token!=='string'||!token||/\s/.test(token))throw Error('SETUP_UNAVAILABLE');
  const prefix='projects/pal-safety-hub-staging/databases/(default)/documents/users/',name=prefix+user.uid;
  const controller=new AbortController(),timer=setTimeout(()=>controller.abort(),20000);
  try{
    const response=await request('https://firestore.googleapis.com/v1/'+prefix+encodeURIComponent(user.uid)+'?'+keys.map(k=>'mask.fieldPaths='+k).join('&'),
      {method:'GET',headers:{Authorization:'Bearer '+token},cache:'no-store',credentials:'omit',redirect:'error',signal:controller.signal});
    if(!current()||response.status!==200)throw Error('SETUP_UNAVAILABLE');
    const reader=response.body.getReader();let size=0;const chunks=[];
    for(;;){const {done,value}=await reader.read();if(done)break;size+=value.byteLength;if(size>16384){await reader.cancel();throw Error('SETUP_UNAVAILABLE');}chunks.push(value);}
    if(!current())throw Error('SETUP_UNAVAILABLE');const joined=new Uint8Array(size);let offset=0;for(const chunk of chunks){joined.set(chunk,offset);offset+=chunk.length;}
    const raw=JSON.parse(new TextDecoder().decode(joined));
    if(raw.name!==name||!raw.fields||Object.keys(raw.fields).some(k=>!keys.includes(k)))throw Error('SETUP_UNAVAILABLE');
    const result={};for(const [k,v]of Object.entries(raw.fields)){
      const type=['disabled','admin','isAdmin'].includes(k)?'booleanValue':'stringValue';
      if(!v||Object.keys(v).length!==1||typeof v[type]!==(['disabled','admin','isAdmin'].includes(k)?'boolean':'string'))throw Error('SETUP_UNAVAILABLE');result[k]=v[type];
    }
    return result;
  }finally{clearTimeout(timer);}
}

// Self-service addition of a phone factor to an active Employee account only.
// This is not privileged-role eligibility, invitation completion, recovery,
// never-enrolled provenance or a role grant. Existing privileged policies stay
// unchanged. Firebase must verify the user's password and phone possession.
export function createEmployeePhoneSetup({app,auth,sdk,document,enabled,readOwnProfile,
  now=()=>Math.floor(Date.now()/1000),schedule=setInterval,unschedule=clearInterval}={}){
  let active=null,uncertain=false;
  const allowed=()=>enabled()===true&&app?.options?.projectId==='pal-safety-hub-staging'&&auth?.app===app;
  const emptyFactors=user=>Array.isArray(sdk.multiFactor(user).enrolledFactors)&&sdk.multiFactor(user).enrolledFactors.length===0;
  async function setup({current}={}){
    if(active||uncertain||typeof current!=='function')return 'not-completed';
    const user=auth?.currentUser;
    const flow={canceled:false,busy:false,adapter:null,dialog:null,finish:null,signingOut:false,enrolled:false};active=flow;
    const owned=()=>{try{return active===flow&&!flow.canceled&&allowed()&&current()===true&&auth.currentUser===user&&user?.emailVerified===true;}catch{return false;}};
    const employee=async()=>{
      if(!owned()||!emptyFactors(user))throw Error('SETUP_UNAVAILABLE');
      const p=await readOwnProfile(user);
      if(!owned()||!emptyFactors(user)||p?.uid!==user.uid||p.email!==user.email
        ||p.role!=='employee'||p.accessLevel!=='employee'||p.disabled!==false
        ||p.admin!==false||p.isAdmin!==false||(p.status!==undefined&&p.status!=='active')
        ||(p.accountState!==undefined&&p.accountState!=='active'))throw Error('SETUP_UNAVAILABLE');
      return {uid:user.uid,setupOnly:true};
    };
    let timer,password,phone,code;
    const wipe=()=>{for(const field of [password,phone,code])if(field)field.value='';};
    const complete=value=>{const resolve=flow.finish;flow.finish=null;resolve?.(value);};
    async function retire(){
      flow.canceled=true;wipe();flow.verificationId=null;flow.expiresAt=null;if(flow.busy)uncertain=true;
      try{await flow.adapter?.clearTransient({flowId:0});}catch{uncertain=true;}
    }
    try{
      if(!owned())return 'not-completed';await sdk.reload(user);if(!owned())return 'not-completed';
      await employee();if(!owned())return 'not-completed';
      const d=document.createElement('dialog');flow.dialog=d;
      d.setAttribute('aria-label','Set up phone verification');
      d.style.cssText='box-sizing:border-box;width:min(96vw,460px);max-height:85vh;overflow:auto;overflow-wrap:anywhere;padding:12px;border:1px solid #bbc7d4;border-radius:12px;color:#18324c';
      const h=document.createElement('h2');h.textContent='Set up phone verification';
      const note=document.createElement('p');note.textContent='Add your phone to protect your PAL sign-in. This does not give you project or administrator access. You will sign out after setup and then sign in with your phone code.';
      const field=(label,type)=>{const row=document.createElement('label');row.textContent=label;row.style.cssText='display:block;margin:12px 0';const input=document.createElement('input');input.type=type;input.style.cssText='display:block;width:100%;box-sizing:border-box';row.append(input);d.append(row);return {row,input};};
      d.append(h,note);
      phone=field('Your US mobile number','tel').input;phone.autocomplete='tel-national';phone.placeholder='(202) 555-0123';phone.maxLength=40;
      const help=document.createElement('small');help.id='phone-setup-format';help.textContent='Enter 10 digits, including the area code.';phone.setAttribute('aria-describedby',help.id);d.append(help);
      password=field('Current password','password').input;password.autocomplete='current-password';
      const send=document.createElement('button');send.type='button';send.textContent='Verify password and send setup code';
      const host=document.createElement('div');
      const codeField=field('Setup verification code','text');code=codeField.input;code.inputMode='numeric';code.maxLength=6;code.autocomplete='one-time-code';codeField.row.hidden=true;codeField.row.style.display='none';
      const confirm=document.createElement('button');confirm.type='button';confirm.textContent='Confirm phone and sign out';confirm.hidden=true;
      const status=document.createElement('p');status.setAttribute('role','status');status.setAttribute('aria-live','polite');
      const close=document.createElement('button');close.type='button';close.textContent='Cancel';
      d.append(send,host,codeField.row,confirm,status,close);
      let pendingCredential=null;
      const firstFactor=createPrivilegedSmsFirstFactorProvider({auth,sdk,now,acquireCredential:async()=>{
        if(!owned())throw Error('SETUP_UNAVAILABLE');const result=pendingCredential;pendingCredential=null;return result;
      }});
      const adapter=createPrivilegedSmsMfaSdkAdapter({auth,sdk,now,setupEligibility:employee,reauthenticateFirstFactor:firstFactor,
        verifierFactory:()=>{if(!owned()||!d.open||!host.isConnected)throw Error('SETUP_UNAVAILABLE');return new sdk.RecaptchaVerifier(auth,host,{size:'compact'});}});flow.adapter=adapter;
      const fail=()=>{uncertain=true;wipe();send.disabled=true;confirm.disabled=true;phone.disabled=true;password.disabled=true;code.disabled=true;
        status.textContent=flow.enrolled
          ? 'Your phone was added, but sign-out was not confirmed. Close this window and sign out manually. Do not add your phone again.'
          : 'Phone setup was not confirmed. No access was granted. Close this window and reload before trying again.';};
      send.addEventListener('click',async()=>{
        if(!owned()||!d.open||flow.busy||send.disabled)return;
        let number=normalizeUsMobile(phone.value);
        if(!number){status.textContent='Enter your 10-digit US mobile number, including the area code.';phone.focus();return;}
        let secret=password.value;password.value='';
        if(!secret){status.textContent='Enter your current password.';password.focus();return;}
        flow.busy=true;send.disabled=true;phone.disabled=true;password.disabled=true;
        try{
          pendingCredential=sdk.EmailAuthProvider.credential(user.email,secret);secret=null;
          await adapter.readSetupEligibility(user,{flowId:0});
          if(!owned())throw Error('SETUP_UNAVAILABLE');await adapter.reauthenticateFirstFactor(user,{flowId:0});
          if(!owned())throw Error('SETUP_UNAVAILABLE');await employee();
          if(!owned())throw Error('SETUP_UNAVAILABLE');const sent=await adapter.sendEnrollmentCode({session:user,phoneNumber:number,flowId:0});
          if(!owned()||!d.open)throw Error('SETUP_UNAVAILABLE');
          flow.verificationId=sent.verificationId;flow.expiresAt=sent.expiresAt;phone.value='';codeField.row.hidden=false;codeField.row.style.display='block';confirm.hidden=false;
          status.textContent='Enter the code sent to your phone. Your access permissions have not changed.';code.focus();
        }catch{if(!flow.canceled)fail();}
        finally{secret=null;number=null;pendingCredential=null;flow.busy=false;if(flow.canceled)await retire();}
      });
      confirm.addEventListener('click',async()=>{
        if(!owned()||!d.open||flow.busy||confirm.disabled||confirm.hidden)return;
        let value=code.value;code.value='';
        if(!/^\d{6}$/.test(value)){status.textContent='Enter the six-digit setup code.';return;}
        flow.busy=true;confirm.disabled=true;code.disabled=true;
        try{
          if(!Number.isSafeInteger(flow.expiresAt)||now()>=flow.expiresAt)throw Error('SETUP_EXPIRED');
          await employee();if(!owned())throw Error('SETUP_UNAVAILABLE');
          await adapter.finishEnrollment({session:user,verificationId:flow.verificationId,smsCode:value,flowId:0});value=null;
          if(!owned()||!d.open)throw Error('SETUP_UNAVAILABLE');flow.enrolled=true;flow.signingOut=true;
          await adapter.signOutAfterEnrollment(user,{flowId:0});
          if(active!==flow||flow.canceled||auth.currentUser!==null)throw Error('SETUP_UNAVAILABLE');
          complete('enrolled-sign-in-required');
        }catch{if(!flow.canceled)fail();}
        finally{value=null;flow.signingOut=false;flow.busy=false;if(flow.canceled)await retire();}
      });
      const cancel=()=>{void retire();complete(flow.enrolled?'sign-out-unconfirmed':'not-completed');};
      close.addEventListener('click',cancel);d.addEventListener('cancel',e=>{e.preventDefault();cancel();});d.addEventListener('close',cancel);
      const result=new Promise(resolve=>{flow.finish=resolve;});document.body.append(d);d.showModal();
      timer=schedule(()=>{if(flow.signingOut&&flow.enrolled&&auth.currentUser===null)return;if(!owned())cancel();},250);
      return await result;
    }catch{return 'not-completed';}
    finally{if(timer!==undefined)unschedule(timer);await retire();if(flow.dialog?.open)flow.dialog.close();flow.dialog?.remove();if(active===flow)active=null;}
  }
  return Object.freeze({setup,accountChanged(){if(active?.signingOut&&active.enrolled&&auth.currentUser===null)return;this.cancel();},
    cancel(){if(active){active.canceled=true;if(active.busy)uncertain=true;const done=active.finish;active.finish=null;done?.('not-completed');}}});
}
