import assert from 'node:assert/strict';
import {verifyProjectActor} from '../functions/project-record-auth.js';
import {createProjectRecordService} from '../functions/project-record-service.js';

const now = 2100000000;
// Shared by the policy checks and offline browser. The actual service decides
// access. Only the accounts, token claims, snapshots and write sink are synthetic.
export function projectServiceFixture(role, permissions = [], {uid='person', target='crew', version=0} = {}) {
  const effects=[], reads=[];
  const rows={
    ['users/'+uid]:{uid,email:uid+'@example.invalid',role,accessLevel:role,admin:true,isAdmin:true,disabled:false},
    ['users/'+target]:{uid:target,role:'employee',accessLevel:'employee',disabled:false},
    'projects/job':{status:'active',...(version||permissions.length?{
      accessPolicyVersion:'admin-approved-v1',accessVersion:version||1,
      approvedMemberUids:permissions.length?[uid]:[],
      approvedAccess:permissions.length?{[uid]:{approvedBy:'admin',permissions}}:{}
    }:{})}
  };
  const ref=path=>({path,doc:id=>ref(path+'/'+id),collection:name=>ref(path+'/'+name),
    orderBy(){return this;},where(){return this;},limit(){return this;}});
  const forms=[];
  const db={collection:ref,collectionGroup:ref,runTransaction:async fn=>{
    const writes=[];
    const result=await fn({
      async get({path}){
        reads.push(path);
        if(path==='projects/job/fieldForms')return {docs:forms};
        if(path==='timeCorrections')return {docs:[]};
        return {exists:Object.hasOwn(rows,path),data:()=>rows[path]};
      },
      create:(r,v)=>writes.push([r.path,v]),update:(r,v)=>writes.push([r.path,v])
    });
    effects.push(...writes);
    return result;
  }};
  return {service:createProjectRecordService({db,timestamp:()=>now,documentId:()=>'id'}),effects,reads,rows,forms};
}

export function adminScenario(mode) {
  const f=projectServiceFixture(mode==='demoted'?'employee':'admin',mode==='payroll'?['payrollRead']:[],
    {uid:'admin',target:'target',version:mode==='first'?0:4});
  if(mode==='inactive'){
    f.rows['users/target'].disabled=true;
    f.rows['projects/job'].approvedAccess.target={permissions:['formsRead'],approvedBy:'admin'};
    f.rows['projects/job'].approvedMemberUids.push('target');
  }
  f.forms.push({id:'pay',data:()=>({formKey:'daily-payroll',formTitle:'Synthetic payroll',
    documentData:{workerName:'Synthetic worker'}})});
  const calls=[];
  const authApi={async getUser(uid){
    assert.ok(['admin','target'].includes(uid));
    return {uid,email:uid+'@example.invalid',emailVerified:true,disabled:f.rows['users/'+uid].disabled,
      tokensValidAfterTime:new Date((now-600)*1000).toISOString(),
      multiFactor:{enrolledFactors:[{factorId:'phone',uid:'factor'}]}};
  }};
  async function invoke(name,data,token){
    assert.equal(calls.length,0);
    assert.equal(data.projectId,'job');
    assert.equal(token.sub,'admin');
    const approval=name==='manageProjectRecordV1';
    if(approval){
      assert.equal(data.action,'approveAccess');
      assert.equal(data.targetUid,'target');
      assert.equal(data.expectedVersion,mode==='first'?0:4);
    }else{
      assert.equal(name,'listProjectRecordsV1');
      assert.deepEqual(data,{projectId:'job',kind:'fieldForms',payroll:true,after:null});
    }
    calls.push(name);
    try {
      const actor=await verifyProjectActor({auth:{uid:'admin',token},data},authApi,now);
      return {value:await f.service[approval?'mutate':'list'](actor,data)};
    } catch(error){
      if(error.code!=='permission-denied')throw error;
      return {denied:true};
    }
  }
  return {...f,calls,invoke};
}
