'use strict';
const p = require('./project-record-policy');
// onCall verifies the ID token. Recheck current account state and revocation;
// a stale client role or an unverified email never grants project authority.
async function verifyProjectActor(request, authApi, nowSeconds = Math.floor(Date.now() / 1000)) {
  const auth = request?.auth, token = auth?.token;
  if (!auth?.uid || token?.email_verified !== true) p.fail('unauthenticated', 'Sign in with a verified PAL account.');
  p.id(auth.uid);
  const user = await authApi.getUser(auth.uid);
  const validAfter = Math.floor(Date.parse(user.tokensValidAfterTime) / 1000);
  if (user.uid !== auth.uid || user.disabled !== false || user.emailVerified !== true
    || typeof token.email !== 'string' || !token.email || user.email !== token.email
    || !Number.isSafeInteger(token.auth_time) || !Number.isSafeInteger(token.iat)
    || !Number.isFinite(validAfter) || token.auth_time < validAfter
    || token.iat < token.auth_time || token.iat > nowSeconds + 30 || token.auth_time > nowSeconds + 30) {
    p.fail('permission-denied', 'Sign in again with your active PAL account.');
  }
  // Only a recent phone challenge for the current enrollment qualifies for
  // protected actions. Project and payroll grants are checked independently.
  const factor = token.firebase, id = factor?.second_factor_identifier;
  const enrolled = user.multiFactor?.enrolledFactors;
  const freshMfa = nowSeconds - token.auth_time <= 300
    && factor?.sign_in_second_factor === 'phone'
    && typeof id === 'string' && id.length <= 128 && /^[A-Za-z0-9:_+/-]+={0,2}$/.test(id)
    && Array.isArray(enrolled) && enrolled.length === 1
    && enrolled[0]?.factorId === 'phone' && enrolled[0].uid === id;
  const actor = { uid: auth.uid, email: token.email, freshMfa };
  if (request.data?.action === 'approveAccess') {
    const targetUid = p.id(request.data.targetUid);
    actor.targetUid = targetUid;
    if (Array.isArray(request.data.permissions) && request.data.permissions.length === 0) actor.targetRevocation = true;
    else {
      const target = await authApi.getUser(targetUid);
      actor.targetVerified = target.uid === targetUid && target.disabled === false && target.emailVerified === true;
    }
  }
  return actor;
}
module.exports = { verifyProjectActor };
