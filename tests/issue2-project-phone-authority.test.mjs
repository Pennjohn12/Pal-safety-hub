import assert from 'node:assert/strict';
import test from 'node:test';
import {createHash} from 'node:crypto';
import {createProjectCrewService} from '../functions/project-crew-service.js';
import {verifyProjectActor} from '../functions/project-record-auth.js';
import {projectServiceFixture as fixture} from './issue2-project-service-fixture.mjs';

const now=2100000000, uid='person', email='person@example.invalid', enrolledId='dHlwZSs/A+I=';
const approve={action:'approveAccess',projectId:'job',requestId:'a'.repeat(32),targetUid:'crew',
  permissions:['formsRead'],reason:'Crew assignment',expectedVersion:0};
const payroll={projectId:'job',kind:'fieldForms',payroll:true};
const phone={uid:enrolledId,factorId:'phone'};
const denied=error=>error.code==='permission-denied';

test('crew payroll counts only confirmed disclosures and requires an audit commit',async()=>{
  const f=fixture('office',['crewManage','payrollRead']);
  const data={projectId:'job',payroll:true};
  const link='a'.repeat(48), logs=[];
  const rows=['0123','2345','123456789','9999'].map((last4Ssn,i)=>({
    id:String(i),data:()=>({last4Ssn,confirmedFormKeys:i===3?['safety']:['payroll']})
  }));
  const ref=path=>({path,doc:id=>ref(path+'/'+id),collection:k=>ref(path+'/'+k),
    where(k,op,value){assert.deepEqual([k,op,value],['projectId','==','job']);return this;},limit(){return this;}});
  const names=['payroll','safety'];
  const docs=names.map((key,i)=>({id:i?'other':link,ref:ref(key),
    data:()=>({projectId:'job',securityVersion:1,forms:[{key,title:key}]})}));
  let rejectCommit=false;
  const db={collection:ref,async runTransaction(run){
    const writes=[];
    const result=await run({
      async get({path}){
        if(path==='dailyAccessSessions')return {docs};
        if(path.endsWith('/submissions'))return {docs:rows};
        if(path.endsWith('/timeCorrections'))return {docs:[]};
        return {exists:Object.hasOwn(f.rows,path),data:()=>f.rows[path]};
      },
      create:(target,value)=>writes.push([target.path,value])
    });
    if(rejectCommit&&writes.length)throw Error('audit unavailable');
    logs.push(...writes);
    return result;
  }};
  const service=createProjectCrewService({db,records:f.service,timestamp:()=>now});
  const verified=await actor(data);
  const ordinary=await service.list(verified,{projectId:'job'});
  assert.ok(ordinary.sessions.every(s=>s.submissions.every(r=>!Object.hasOwn(r,'last4Ssn'))));
  await assert.rejects(service.list(await actor(data,{age:600}),data),denied);
  assert.equal(logs.length,0);
  const {sessions}=await service.list(verified,data);
  assert.deepEqual(sessions[0].submissions.map(r=>r.last4Ssn),['0123','2345',undefined,undefined]);
  assert.ok(sessions[1].submissions.every(r=>!Object.hasOwn(r,'last4Ssn')));
  assert.equal(logs.length,1);
  assert.match(logs[0][0],/^projectSecurityOperations\/payroll_read_[0-9a-f-]{36}$/);
  assert.deepEqual(logs[0][1],{actorUid:uid,projectId:'job',action:'payroll.viewed',source:'crew',createdAt:now,
    viewed:[{sessionHash:createHash('sha256').update(link).digest('hex'),count:2}]});
  rejectCommit=true;
  await assert.rejects(service.list(verified,data),/audit unavailable/);
  f.rows['projects/job'].approvedAccess[uid].permissions=['crewManage'];
  await assert.rejects(service.list(verified,data),denied);
  assert.equal(logs.length,1);
});

async function actor(data,{factors=[phone],type='phone',id=enrolledId,age=1}={}){
  const user={uid,email,emailVerified:true,disabled:false,tokensValidAfterTime:new Date((now-600)*1000).toISOString(),
    multiFactor:{enrolledFactors:factors}};
  const token={sub:uid,email,email_verified:true,auth_time:now-age,iat:now,exp:now+300,
    firebase:{sign_in_second_factor:type,second_factor_identifier:id}};
  return verifyProjectActor({auth:{uid,token},data},{getUser:async key=>{
    if(key===uid)return user;
    assert.equal(key,'crew');return {uid:key,emailVerified:true,disabled:false};
  }},now);
}

test('fresh phone verification and legacy flags never make an employee a project approver',async()=>{
  const who=await actor(approve);assert.equal(who.freshMfa,true);
  const f=fixture('employee',['projectManage']);
  await assert.rejects(f.service.mutate(who,approve),denied);
  assert.deepEqual(f.effects,[]);
});

test('an explicit admin can approve forms after phone verification, without implicit payroll access',async()=>{
  const f=fixture('admin');
  await f.service.mutate(await actor(approve),approve);
  assert.deepEqual(f.effects[0][1].approvedAccess.crew.permissions,['formsRead']);
  assert.equal(f.effects[1][1].actorUid,uid);
  await assert.rejects(f.service.list(await actor(payroll),payroll),denied);
  assert.ok(!f.reads.includes('projects/job/fieldForms'));
});

test('a current single phone and payroll grant permit the read and attribute the audit to the actor',async()=>{
  const f=fixture('employee',['payrollRead']);
  assert.deepEqual(await f.service.list(await actor(payroll,{age:300}),payroll),{rows:[],after:null});
  assert.equal(f.effects.length,1);assert.equal(f.effects[0][1].action,'payroll.viewed');
  assert.equal(f.effects[0][1].actorUid,uid);
});

test('stale, absent, non-phone, malformed and changed enrollments cannot authorize either operation',async()=>{
  for(const sample of [{age:301},{factors:[]},{factors:[phone,{...phone,uid:'other'}]},
    {id:'different'},{id:'',factors:[{...phone,uid:''}]},{id:'bad id',factors:[{...phone,uid:'bad id'}]},
    {type:'totp',factors:[{...phone,factorId:'totp'}]},{factors:[{...phone,factorId:'totp'}]}]){
    const f=fixture('admin',['payrollRead']);
    await assert.rejects(f.service.list(await actor(payroll,sample),payroll),denied);
    assert.deepEqual(f.reads,[]);
    await assert.rejects(f.service.mutate(await actor(approve,sample),approve),denied);
    assert.deepEqual(f.effects,[]);
  }
});
