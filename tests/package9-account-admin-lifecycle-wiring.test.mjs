import test from 'node:test';
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
const workflow = require('../functions-account-admin/account-admin-workflow.js');
const { createAccountAdminTransactionAdapter } = require('../functions-account-admin/account-admin-transaction-adapter.js');
const DELETE = '__DELETE_FIELD__';
const clone = value => value == null ? value : structuredClone(value);

function harness({ targetRole = 'employee', targetState = 'active', targetDisabled = false,
  targetFactors = [] } = {}) {
  const docs = new Map([
    ['users/admin-1', { uid: 'admin-1', email: 'admin@example.invalid', role: 'admin', accessLevel: 'admin',
      admin: true, isAdmin: true, disabled: false, accountState: 'active' }],
    ['users/target-1', { uid: 'target-1', email: 'target@example.invalid', role: targetRole,
      accessLevel: targetRole, admin: targetRole === 'admin', isAdmin: targetRole === 'admin',
      disabled: targetDisabled, accountState: targetState, accountAdminVersion: 0 }]
  ]);
  const authUsers = new Map([
    ['admin-1', { uid: 'admin-1', email: 'admin@example.invalid', emailVerified: true, disabled: false,
      tokensValidAfterTime: new Date(0).toISOString(),
      multiFactor: { enrolledFactors: [{ uid: 'actor-factor', factorId: 'totp', displayName: 'secret actor factor' }] } }],
    ['target-1', { uid: 'target-1', email: 'target@example.invalid', emailVerified: true,
      disabled: targetDisabled, multiFactor: { enrolledFactors: clone(targetFactors) } }]
  ]);
  const ref = (collection, id) => ({ collection, id, key: `${collection}/${id}`, get: async () => snap(docs, `${collection}/${id}`) });
  const db = {
    collection: collection => ({ doc: id => ref(collection, id), limit: limit => ({ collection, limit, query: true }) }),
    runTransaction: async callback => {
      const draft = new Map([...docs].map(([key, value]) => [key, clone(value)]));
      const tx = {
        get: async item => item.query ? { size: [...draft.keys()].filter(key => key.startsWith(`${item.collection}/`)).length,
          docs: [...draft.entries()].filter(([key]) => key.startsWith(`${item.collection}/`))
            .map(([, value]) => ({ data: () => clone(value) })) } : snap(draft, item.key),
        update: (item, patch) => {
          const current = clone(draft.get(item.key) || {});
          for (const [key, value] of Object.entries(patch)) {
            if (value === DELETE) delete current[key]; else current[key] = clone(value);
          }
          draft.set(item.key, current);
        },
        create: (item, value) => { if (draft.has(item.key)) throw new Error('create conflict'); draft.set(item.key, clone(value)); }
      };
      const result = await callback(tx);
      docs.clear(); for (const [key, value] of draft) docs.set(key, value);
      return result;
    }
  };
  const calls = { update: 0, revoke: 0, finish: 0 };
  let failNextRevoke = false;
  let beforeFinish = null;
  const authApi = { getUser: async uid => clone(authUsers.get(uid)) };
  const adapter = createAccountAdminTransactionAdapter({ db, authApi,
    fieldValue: { serverTimestamp: () => 'T', delete: () => DELETE }, bootstrapEmails: new Set(),
    cleanEmail: value => String(value || '').trim().toLowerCase() });
  const actor = { uid: 'admin-1', email: 'admin@example.invalid' };
  const privilegedEvidence = { uid: 'admin-1', email: 'admin@example.invalid', role: 'admin',
    factorType: 'totp', factorUid: 'actor-factor', authTime: 100, ageSeconds: 60 };
  const auth = { uid: 'admin-1', token: { email: 'admin@example.invalid', email_verified: true } };
  const coordinate = workflow.createAccountAdminCoordinator({
    prepare: (authContext, data, action) => adapter.begin(authContext, data, action, actor, privilegedEvidence),
    updateAuth: async (uid, update) => { calls.update += 1; Object.assign(authUsers.get(uid), update); },
    revokeTokens: async () => { calls.revoke += 1; if (failNextRevoke) { failNextRevoke = false; throw new Error('synthetic revoke failure'); } },
    finish: async (context, state) => { calls.finish += 1;
      if (beforeFinish) { const hook = beforeFinish; beforeFinish = null; await hook(); }
      return adapter.finish(context, state); }
  });
  return { db, docs, authUsers, calls, auth, coordinate, privilegedEvidence,
    failRevoke: () => { failNextRevoke = true; }, setBeforeFinish: hook => { beforeFinish = hook; } };
}

function snap(map, key) {
  return { exists: map.has(key), data: () => clone(map.get(key)) };
}
function request(overrides = {}) {
  return { targetUid: 'target-1', nextRole: 'admin', reason: 'PAL exact privileged lifecycle change',
    idempotencyKey: 'PAL_P9_LIFECYCLE_123', ...overrides };
}

test('Issue 2: even an authenticated administrator cannot approve their own account change', async () => {
  const h = harness();
  const before = clone(h.docs);
  await assert.rejects(h.coordinate({ auth: h.auth, data: request({ targetUid: 'admin-1', nextRole: 'office' }),
    action: 'assign-role' }), /Self administration/);
  assert.deepEqual(h.docs, before);
  assert.deepEqual(h.calls, { update: 0, revoke: 0, finish: 0 });
});

test('Issue 2: separate approval of a phone-enrolled self-service account enables audited project management', async () => {
  const { registrationProfile } = require('../functions-account-admin/account-access-policy.js');
  const { createProjectRecordService } = require('../functions/project-record-service.js');
  const { verifyProjectActor } = require('../functions/project-record-auth.js');
  const phone = { uid: 'phone-factor', factorId: 'phone' };
  const h = harness({ targetFactors: [phone] });
  const user = h.authUsers.get('target-1');
  user.tokensValidAfterTime = new Date(0).toISOString();
  h.docs.set('users/target-1', registrationProfile(user));
  h.docs.set('projects/job', { status: 'active', accessVersion: 0 });
  h.docs.set('users/worker', registrationProfile({ uid: 'worker', email: 'worker@example.invalid' }));
  h.authUsers.set('worker', { uid: 'worker', emailVerified: true, disabled: false });
  const service = createProjectRecordService({ db: h.db, timestamp: () => 'T' });
  const grant = { action: 'approveAccess', projectId: 'job', requestId: 'a'.repeat(32),
    targetUid: 'worker', permissions: ['formsRead'], reason: 'Assign crew to job', expectedVersion: 0 };
  const actor = (data, time) => verifyProjectActor({ data, auth: { uid: user.uid,
    token: { email: user.email, email_verified: true, auth_time: time, iat: time,
      firebase: { sign_in_second_factor: 'phone', second_factor_identifier: phone.uid } } } },
    { getUser: async uid => clone(h.authUsers.get(uid)) }, 500);
  const denied = error => error.code === 'permission-denied';
  await assert.rejects(service.mutate(await actor(grant, 400), grant), denied);
  h.setBeforeFinish(() => {
    assert.equal(h.docs.get('users/target-1').disabled, true);
    assert.equal(h.calls.revoke, 1);
    user.tokensValidAfterTime = new Date(450000).toISOString();
  });
  await h.coordinate({ auth: h.auth, data: request(), action: 'assign-role' });
  const profile = h.docs.get('users/target-1');
  assert.equal(profile.role, 'admin');
  assert.equal(profile.accessLevel, 'admin');
  assert.equal(profile.accountState, 'active');
  const events = prefix => [...h.docs].filter(([key]) => key.startsWith(prefix + '/')).map(([, value]) => value);
  const changes = events('accountAdminAudit');
  assert.equal(changes.length, 1);
  assert.deepEqual([changes[0].actorUid, changes[0].targetUid, changes[0].oldRole, changes[0].newRole],
    ['admin-1', 'target-1', 'employee', 'admin']);
  await assert.rejects(actor(grant, 400), denied);
  assert.equal(events('projectSecurityOperations').length, 0);
  const verified = await actor(grant, 499);
  await service.mutate(verified, grant);
  const grants = h.docs.get('projects/job').approvedAccess;
  assert.deepEqual(Object.keys(grants), ['worker']);
  assert.deepEqual(grants.worker.permissions, ['formsRead']);
  assert.equal(grants.worker.approvedBy, user.uid);
  await assert.rejects(service.list(verified, { projectId: 'job', kind: 'fieldForms', payroll: true }), denied);
  const remove = { ...grant, permissions: [], requestId: 'b'.repeat(32), expectedVersion: 1, reason: 'Reassign crew' };
  await service.mutate(await actor(remove, 499), remove);
  assert.deepEqual(h.docs.get('projects/job').approvedMemberUids, []);
  assert.deepEqual(events('projectSecurityOperations').map(event => [event.actorUid, event.recordId]),
    [['target-1', 'worker'], ['target-1', 'worker']]);
});

test('real assign-role prepare, recovery and completed replay follow the policy plan', async () => {
  const h = harness({ targetFactors: [{ uid: 'target-factor', factorId: 'phone', phoneNumber: '+15555550123' }] });
  h.failRevoke();
  await assert.rejects(h.coordinate({ auth: h.auth, data: request(), action: 'assign-role' }), /revoke failure/);
  assert.equal(h.docs.get('users/target-1').accountState, 'role-change-pending');
  assert.deepEqual(h.calls, { update: 0, revoke: 1, finish: 0 });
  await h.coordinate({ auth: h.auth, data: request(), action: 'assign-role' });
  assert.equal(h.docs.get('users/target-1').role, 'admin');
  assert.deepEqual(h.calls, { update: 0, revoke: 2, finish: 1 });
  const replay = await h.coordinate({ auth: h.auth, data: request(), action: 'assign-role' });
  assert.equal(replay.duplicate, true);
  assert.deepEqual(h.calls, { update: 0, revoke: 2, finish: 1 });
  assert.doesNotMatch(JSON.stringify([...h.docs.entries()]), /\+15555550123|actor-factor|target-factor|secret actor factor/);
});

test('real disable and re-enable recovery do not repeat an already applied Auth update', async () => {
  const h = harness();
  const disable = request({ nextRole: '', idempotencyKey: 'PAL_P9_DISABLE_123' });
  h.failRevoke();
  await assert.rejects(h.coordinate({ auth: h.auth, data: disable, action: 'disable' }), /revoke failure/);
  assert.equal(h.authUsers.get('target-1').disabled, true);
  await h.coordinate({ auth: h.auth, data: disable, action: 'disable' });
  assert.deepEqual(h.calls, { update: 1, revoke: 2, finish: 1 });
  assert.equal(h.docs.get('users/target-1').accountState, 'disabled');

  const reenable = request({ nextRole: 'employee', idempotencyKey: 'PAL_P9_REENABLE_123' });
  h.failRevoke();
  await assert.rejects(h.coordinate({ auth: h.auth, data: reenable, action: 'reenable' }), /revoke failure/);
  assert.equal(h.authUsers.get('target-1').disabled, false);
  await h.coordinate({ auth: h.auth, data: reenable, action: 'reenable' });
  assert.deepEqual(h.calls, { update: 2, revoke: 4, finish: 2 });
  assert.equal(h.docs.get('users/target-1').accountState, 'active');
});

test('target promotion, actor factor drift and concurrent lock deny before external work or pending writes', async () => {
  const noTargetFactor = harness();
  await assert.rejects(noTargetFactor.coordinate({ auth: noTargetFactor.auth, data: request(),
    action: 'assign-role' }), /Privileged account change denied/);
  assert.deepEqual(noTargetFactor.calls, { update: 0, revoke: 0, finish: 0 });
  assert.equal(noTargetFactor.docs.get('users/target-1').accountState, 'active');

  const removedActorFactor = harness({ targetFactors: [{ uid: 'target-factor', factorId: 'totp' }] });
  removedActorFactor.authUsers.get('admin-1').multiFactor.enrolledFactors = [];
  await assert.rejects(removedActorFactor.coordinate({ auth: removedActorFactor.auth, data: request(),
    action: 'assign-role' }), /Privileged account change denied/);
  assert.deepEqual(removedActorFactor.calls, { update: 0, revoke: 0, finish: 0 });

  const locked = harness({ targetFactors: [{ uid: 'target-factor', factorId: 'totp' }] });
  locked.docs.get('users/target-1').accountAdminLock = { operationId: 'b'.repeat(64), version: 1 };
  await assert.rejects(locked.coordinate({ auth: locked.auth, data: request(), action: 'assign-role' }), /already active/);
  assert.deepEqual(locked.calls, { update: 0, revoke: 0, finish: 0 });
});

test('privileged target enrollment is revalidated immediately before activation', async () => {
  const mutations = [
    () => [],
    () => [{ uid: 'target-factor', factorId: 'webauthn' }],
    () => [{ uid: 'target-factor', factorId: 'totp' }, { uid: 'target-factor', factorId: 'phone' }],
    () => [{ uid: 'bad/factor', factorId: 'totp' }]
  ];
  for (const mutate of mutations) {
    const exactFactors = [{ uid: 'target-factor', factorId: 'totp' }];
    const h = harness({ targetFactors: exactFactors });
    h.setBeforeFinish(() => { h.authUsers.get('target-1').multiFactor.enrolledFactors = mutate(); });
    await assert.rejects(h.coordinate({ auth: h.auth, data: request(), action: 'assign-role' }), /target MFA/);
    const operationEntry = [...h.docs.entries()].find(([key]) => key.startsWith('accountAdminOperations/'));
    assert.equal(h.docs.get('users/target-1').accountState, 'role-change-pending');
    assert.equal(Boolean(h.docs.get('users/target-1').accountAdminLock), true);
    assert.equal(operationEntry[1].status, 'pending');
    assert.equal(operationEntry[1].result, undefined);
    assert.equal([...h.docs.keys()].some(key => key.startsWith('accountAdminAudit/')), false);
    h.authUsers.get('target-1').multiFactor.enrolledFactors = exactFactors;
    await h.coordinate({ auth: h.auth, data: request(), action: 'assign-role' });
    assert.equal(h.docs.get('users/target-1').role, 'admin');
    assert.equal([...h.docs.keys()].filter(key => key.startsWith('accountAdminAudit/')).length, 1);
  }
});

test('completed replay rejects malformed result operation or deterministic audit with zero external calls', async () => {
  const mutations = [
    (h, operation) => { operation.result.secret = 'factor-secret'; },
    (_h, operation) => { delete operation.result.action; },
    (_h, operation) => { operation.result.targetUid = 'other-target'; },
    (h, _operation, auditKey) => { h.docs.delete(auditKey); },
    (h, _operation, auditKey) => { h.docs.get(auditKey).extra = true; },
    (h, _operation, auditKey) => { h.docs.get(auditKey).actorUid = 'other-admin'; },
    (_h, operation) => { operation.extra = true; }
  ];
  for (const mutate of mutations) {
    const h = harness({ targetFactors: [{ uid: 'target-factor', factorId: 'totp' }] });
    await h.coordinate({ auth: h.auth, data: request(), action: 'assign-role' });
    const operationKey = [...h.docs.keys()].find(key => key.startsWith('accountAdminOperations/'));
    const auditKey = [...h.docs.keys()].find(key => key.startsWith('accountAdminAudit/'));
    mutate(h, h.docs.get(operationKey), auditKey);
    h.calls.update = 0; h.calls.revoke = 0; h.calls.finish = 0;
    await assert.rejects(h.coordinate({ auth: h.auth, data: request(), action: 'assign-role' }), /Completed account/);
    assert.deepEqual(h.calls, { update: 0, revoke: 0, finish: 0 });
  }
});
