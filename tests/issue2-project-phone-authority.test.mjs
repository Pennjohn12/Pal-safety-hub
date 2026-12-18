import assert from 'node:assert/strict';
import test from 'node:test';
import {verifyProjectActor} from '../functions/project-record-auth.js';
import {projectServiceFixture as fixture} from './issue2-project-service-fixture.mjs';

const now=2100000000, uid='person', email='person@example.invalid', enrolledId='dHlwZSs/A+I=';
const approve={action:'approveAccess',projectId:'job',requestId:'a'.repeat(32),targetUid:'crew',
  permissions:['formsRead'],reason:'Crew assignment',expectedVersion:0};
const payroll={projectId:'job',kind:'fieldForms',payroll:true};
const phone={uid:enrolledId,factorId:'phone'};
const denied=error=>error.code==='permission-denied';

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
