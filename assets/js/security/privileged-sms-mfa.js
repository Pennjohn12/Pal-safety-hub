import {validPhoneEnrollmentId} from './privileged-sms-mfa-sdk-adapter.js';

// SMS MFA UI controller.
// Adapter contract: every transient SDK resource belongs to its flowId; clearTransient
// clears only that flow, including resources produced by an operation that finishes late.
// Cancel cannot undo an SMS already sent or a Firebase enrollment already committed.
// getRecoveryState is synchronous and local: 'ready' or 'reauthentication-required'.
// It reports availability, never authentication authority or permission to reset.
const PHONE = /^\+[1-9]\d{7,14}$/;
const MASKED_PHONE = /^\+?\d{0,3}[•*xX]{2,15}\d{0,4}$/;
const CODE = /^\d{6}$/;
const UID = /^[A-Za-z0-9:_-]{1,128}$/;
const METHODS = Object.freeze(['readSetupEligibility', 'reauthenticateFirstFactor',
  'sendEnrollmentCode', 'finishEnrollment', 'signOutAfterEnrollment', 'getChallengeResolver',
  'sendChallengeCode', 'resolveChallenge', 'clearTransient', 'getRecoveryState']);

function deny() {
  const error = new Error('Privileged SMS MFA setup is unavailable.');
  error.code = 'failed-precondition';
  throw error;
}
function exact(value, names) {
  if (!value || typeof value !== 'object' || Array.isArray(value)
    || Object.keys(value).sort().join('|') !== [...names].sort().join('|')) deny();
  return value;
}
function mask(phone) { return /\d{4}$/.test(phone) ? '•••'+phone.slice(-4) : null; }
function verification(value, now) {
  exact(value, ['verificationId', 'expiresAt']);
  if (typeof value.verificationId !== 'string' || !value.verificationId
    || value.verificationId.length > 256 || !Number.isSafeInteger(value.expiresAt)
    || value.expiresAt <= now || value.expiresAt > now + 600) deny();
  return value;
}

export function createPrivilegedSmsMfaController({ enabled = false, adapter, now = () => Math.floor(Date.now() / 1000) } = {}) {
  if (enabled !== true && enabled !== false) deny();
  if (typeof now !== 'function') deny();
  if (enabled && (!adapter || METHODS.some(name => typeof adapter[name] !== 'function'))) deny();
  let phase = enabled ? 'idle' : 'disabled';
  let pending = null;
  let maskedPhone = null;
  let revision = 0;
  const unresolved = new Set();
  const cleanupInFlight = new Map();
  let recoveryRequired = false;

  function recoveryState() {
    if (!enabled) return 'ready';
    if (recoveryRequired) return 'reauthentication-required';
    try {
      const state = adapter.getRecoveryState();
      if (state === 'reauthentication-required') {
        recoveryRequired = true; // A later port result cannot retract this boundary.
        return state;
      }
      return state === 'ready' ? state : 'blocked';
    } catch { return 'blocked'; }
  }
  function available() { if (recoveryState() !== 'ready') deny(); }

  async function cleanupFlow(flowId) {
    unresolved.add(flowId);
    if (!cleanupInFlight.has(flowId)) {
      const work = Promise.resolve().then(() => adapter.clearTransient({ flowId }))
        .then(() => { unresolved.delete(flowId); return true; }, () => false)
        .finally(() => cleanupInFlight.delete(flowId));
      cleanupInFlight.set(flowId, work);
    }
    return cleanupInFlight.get(flowId);
  }

  async function clear(next = enabled ? 'idle' : 'disabled') {
    const flowId = revision;
    const current = ++revision;
    pending = null;
    maskedPhone = null;
    phase = enabled ? 'clearing' : 'disabled';
    let cleaned = true;
    if (enabled) {
      unresolved.add(flowId);
      for (const owner of [...unresolved]) {
        if (!await cleanupFlow(owner)) cleaned = false;
      }
    }
    if (revision !== current) return false;
    phase = cleaned && unresolved.size === 0 ? next : 'blocked';
    return phase === next && recoveryState() === 'ready';
  }
  async function failed(startRevision) {
    if (revision === startRevision) await clear();
    else if (enabled) await cleanupFlow(startRevision);
    deny();
  }
  function current(startRevision) {
    available();
    if (revision !== startRevision || unresolved.size !== 0) deny();
  }
  function clock() { const value = now(); if (!Number.isSafeInteger(value) || value < 1) deny(); return value; }
  function idle() {
    available();
    if (!enabled || phase !== 'idle' || pending !== null || unresolved.size !== 0) deny();
  }
  function code(value) { if (typeof value !== 'string' || !CODE.test(value)) deny(); return value; }
  function view() {
    const recovery = recoveryState();
    const visiblePhase = unresolved.size !== 0
      && (recovery !== 'ready' || ['idle','sign-in-required','challenge-complete'].includes(phase)) ? 'blocked'
      : recovery !== 'ready' ? recovery : phase;
    return Object.freeze({ phase: visiblePhase,
      maskedPhone: ['blocked','reauthentication-required'].includes(visiblePhase) ? null : maskedPhone,
      codeRequired: visiblePhase === 'enrollment-code' || visiblePhase === 'challenge-code' });
  }

  return Object.freeze({
    view,
    async beginEnrollment(input) {
      idle();
      const startRevision=revision;
      phase='sending-enrollment';
      try {
        const {session,phoneNumber}=exact(input,['session','phoneNumber']);
        if (typeof phoneNumber !== 'string' || !PHONE.test(phoneNumber)) deny();
        const eligible = exact(await adapter.readSetupEligibility(session, { flowId: startRevision }),
          ['uid', 'role', 'emailVerified', 'firstFactorRecent', 'setupOnly']);
        current(startRevision);
        if (!UID.test(eligible.uid) || !['admin', 'office'].includes(eligible.role)
          || eligible.emailVerified !== true || eligible.firstFactorRecent !== true
          || eligible.setupOnly !== true) deny();
        const reauth = exact(await adapter.reauthenticateFirstFactor(session, { flowId: startRevision }),
          ['uid', 'emailVerified', 'firstFactorRecent']);
        current(startRevision);
        if (reauth.uid !== eligible.uid || reauth.emailVerified !== true
          || reauth.firstFactorRecent !== true) deny();
        const sent = verification(await adapter.sendEnrollmentCode({ session, phoneNumber,
          flowId: startRevision }), clock());
        current(startRevision);
        pending = { kind: 'enrollment', session, phoneNumber, verificationId: sent.verificationId,
          expiresAt: sent.expiresAt, uid: eligible.uid };
        maskedPhone = mask(phoneNumber);
        phase = 'enrollment-code';
        return view();
      } catch { return failed(startRevision); }
    },
    async confirmEnrollment(input) {
      available();
      if (phase !== 'enrollment-code' || pending?.kind !== 'enrollment' || unresolved.size !== 0) deny();
      const startRevision=revision,saved=pending;
      phase='verifying-enrollment';
      try {
        const {smsCode}=exact(input,['smsCode']);
        if (clock() >= saved.expiresAt) deny();
        const result = exact(await adapter.finishEnrollment({ session: saved.session,
          verificationId: saved.verificationId, smsCode: code(smsCode), flowId: startRevision }),
        ['uid', 'factorUid', 'factorId', 'phoneNumber']);
        current(startRevision);
        if (result.uid !== saved.uid || !UID.test(result.factorUid)
          || result.factorId !== 'phone' || result.phoneNumber !== saved.phoneNumber) deny();
        await adapter.signOutAfterEnrollment(saved.session, { flowId: startRevision });
        current(startRevision);
        const completedRevision = revision + 1;
        if (!await clear('sign-in-required') || revision !== completedRevision
          || unresolved.size !== 0) deny();
        return view();
      } catch { return failed(startRevision); }
    },
    async beginChallenge(input) {
      available();
      if (!enabled || !['idle', 'sign-in-required'].includes(phase) || pending !== null
        || unresolved.size !== 0) deny();
      const startRevision=revision;
      phase='sending-challenge';
      try {
        const {kind,error}=exact(input,['kind','error']);
        if (!['sign-in', 'fresh-reauth'].includes(kind)
          || error?.code !== 'auth/multi-factor-auth-required') deny();
        const resolver = exact(await adapter.getChallengeResolver(error, { flowId: startRevision, kind }),
          ['hints', 'session']);
        current(startRevision);
        if (!Array.isArray(resolver.hints) || resolver.hints.length !== 1) deny();
        const hint = exact(resolver.hints[0], ['uid', 'factorId', 'phoneNumber']);
        if (!validPhoneEnrollmentId(hint.uid) || hint.factorId !== 'phone'
          || typeof hint.phoneNumber !== 'string'
          || !(PHONE.test(hint.phoneNumber) || MASKED_PHONE.test(hint.phoneNumber))) deny();
        const sent = verification(await adapter.sendChallengeCode({ resolver, hint,
          flowId: startRevision }), clock());
        current(startRevision);
        pending = { kind, resolver, hint, verificationId: sent.verificationId, expiresAt: sent.expiresAt };
        maskedPhone = mask(hint.phoneNumber);
        phase = 'challenge-code';
        return view();
      } catch { return failed(startRevision); }
    },
    async confirmChallenge(input) {
      available();
      if (phase !== 'challenge-code' || !['sign-in', 'fresh-reauth'].includes(pending?.kind)
        || unresolved.size !== 0) deny();
      const startRevision=revision,saved=pending;
      phase='verifying-challenge';
      try {
        const {smsCode}=exact(input,['smsCode']);
        if (clock() >= saved.expiresAt) deny();
        const kind = saved.kind;
        const result = exact(await adapter.resolveChallenge({ resolver: saved.resolver, hint: saved.hint,
          verificationId: saved.verificationId, smsCode: code(smsCode), flowId: startRevision }),
          ['factorUid', 'factorId']);
        current(startRevision);
        if (result.factorUid !== saved.hint.uid || result.factorId !== 'phone') deny();
        const completedRevision = revision + 1;
        if (!await clear('challenge-complete') || revision !== completedRevision
          || unresolved.size !== 0) deny();
        return Object.freeze({ status: 'CHALLENGE_COMPLETE', kind });
      } catch { return failed(startRevision); }
    },
    async cancel() { await clear(); return view(); },
    async accountChanged() { await clear(); return view(); }
  });
}
