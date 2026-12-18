let currentUser,currentUserProfile,auth,currentProject,employeeCenterAuthGeneration=0,projectMfaVerification,projectNavigationGeneration=0;
const db={},sampleApp={options:{projectId:'pal-safety-hub-staging'}};
let sampleCalls=[],sampleFresh=false,sampleMode='normal',sampleFactors=[],sampleWrites=[];
const clock=()=>2100000000;
function isAdminRole(){return currentUser?.uid==='admin';}
function doc(_db,name,id){return {name,id};}
function collection(_db,name){return {name};}
function toast(message){document.getElementById('sample-status').textContent=message;}
function loadProjects(){sampleCalls.push('refresh-projects');}
async function getDocs(){
  sampleCalls.push('list-users');
  const target={uid:'target',email:'target@example.invalid',name:'Synthetic person',role:'employee',accessLevel:'employee',disabled:sampleMode==='inactive'};
  return {docs:[{id:'other',data:()=>({...target,name:'Mismatched synthetic row'})},{id:'target',data:()=>target}]};
}
async function getDoc(){sampleCalls.push('read-project');return {exists:()=>true,data:()=>structuredClone(currentProject)};}
const sampleRecords={
  async list(){sampleCalls.push('read-payroll');return [{formTitle:'Synthetic payroll',documentData:{date:'2026-12-07',workerName:'Synthetic worker',timeIn:'07:00'}}];},
  async approveAccess(...args){sampleCalls.push('approve-access');sampleWrites.push(args);return {ok:true};}
};
let protectedRecords=sampleRecords;
function resetIdentitySample(mode='normal'){
  if(document.querySelector('dialog'))throw Error('Close dialogs before resetting the fixture');
  sampleMode=mode;sampleCalls=[];sampleWrites=[];sampleFresh=false;employeeCenterAuthGeneration++;
  currentUser={uid:'admin',email:'admin@example.invalid',emailVerified:true};
  currentUserProfile={id:currentUser.uid,uid:currentUser.uid,role:'admin',accessLevel:'admin',disabled:false};
  auth={app:sampleApp,name:'PAL',currentUser};
  // Only the payroll scenarios present a payroll grant to the client. In
  // 'unassigned' the service has no matching grant and must deny the read.
  const rosterCase=['forms','inactive','demoted'].includes(mode);
  currentProject={id:'job',name:'Synthetic project',status:'active',accessVersion:4,
    accessPolicyVersion:'admin-approved-v1',approvedMemberUids:rosterCase?[]:['admin'],
    approvedAccess:rosterCase?{}:{admin:{approvedBy:'admin',permissions:['payrollRead']}}};
  if(mode==='first')currentProject={id:'job',name:'Synthetic project',status:'active',memberUids:['target']};
  if(sampleMode==='inactive'){
    currentProject.approvedMemberUids.push('target');
    currentProject.approvedAccess.target={approvedBy:'admin',permissions:['formsRead']};
  }
  sampleFactors=mode==='no-factor'?[]:[{uid:'factor',factorId:'phone',phoneNumber:'+12025550123'}];
  class PhoneAuthProvider{
    constructor(expected){if(expected!==auth)throw Error('Wrong Auth');}
    async verifyPhoneNumber(){sampleCalls.push('sms');if(sampleMode==='send-error')throw Error('PRIVATE_PROVIDER_DETAIL');return 'synthetic-session';}
    static credential(id,code){if(id!=='synthetic-session'||code!=='123456')throw Error('Wrong synthetic code');return {opaque:true};}
  }
  const sdk={PhoneAuthProvider,PhoneMultiFactorGenerator:{assertion:()=>({opaque:true})},
    EmailAuthProvider:{credential(email,password){if(email!==currentUser.email||password!=='Synthetic-password!')throw Error('Wrong synthetic password');return {opaque:true};}},
    async reauthenticateWithCredential(user){if(user!==auth.currentUser)throw Error('Changed user');sampleCalls.push('password');throw {code:'auth/multi-factor-auth-required',customData:{appName:'PAL',operationType:'reauthenticate'}};},
    async reload(){sampleCalls.push('reload');},
    async getIdTokenResult(user){sampleCalls.push('token');return {claims:{sub:user.uid,email:user.email,email_verified:true,auth_time:clock()-(sampleFresh?1:400),iat:clock(),exp:clock()+3600,firebase:{sign_in_second_factor:'phone',second_factor_identifier:'factor'}}};},
    multiFactor:()=>({enrolledFactors:sampleFactors}),signOut:async()=>{throw Error('Automatic sign-out forbidden');},
    RecaptchaVerifier:class{constructor(){sampleCalls.push('verifier');}clear(){sampleCalls.push('clear');}},
    getMultiFactorResolver(){return {session:{opaque:true},hints:sampleFactors,async resolveSignIn(){sampleCalls.push('resolve');sampleFresh=true;return {user:auth.currentUser,operationType:'reauthenticate'};}};}
  };
  if(typeof window.syntheticProjectCall==='function'){
    // Only the isolated workflow runner installs this in-memory test function.
    protectedRecords=createProjectRecordClient({
      currentUid:()=>currentUser?.uid===auth.currentUser?.uid?currentUser.uid:null,
      currentSession:()=>employeeCenterAuthGeneration,
      randomBytes:count=>crypto.getRandomValues(new Uint8Array(count)),
      async invoke(name,data){
        const token=(await sdk.getIdTokenResult(currentUser)).claims;
        const result=await window.syntheticProjectCall(name,data,token);
        if(result.denied)throw Object.assign(Error('Access denied'),{code:'functions/permission-denied'});
        return result.value;
      }
    });
  }
  projectMfaVerification=createProjectMfaVerification({app:sampleApp,auth,sdk,document,enabled:()=>true,now:clock});
  document.getElementById('sample-status').textContent='';
}
document.getElementById('sample-payroll').addEventListener('click',openCurrentProjectPayroll);
document.getElementById('sample-access').addEventListener('click',openCurrentProjectAccess);
window.issue2MfaFixture={reset:resetIdentitySample,calls:()=>[...sampleCalls],writes:()=>structuredClone(sampleWrites),
  expire(){sampleFresh=false;},
  changeAccount(){employeeCenterAuthGeneration++;currentUser={uid:'other',email:'other@example.invalid',emailVerified:true};auth.currentUser=currentUser;projectMfaVerification.cancel();}};
resetIdentitySample();window.sampleReady=true;
