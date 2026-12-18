// Firebase Web Auth bindings are supplied by the caller.
const PHONE = /^\+[1-9]\d{7,14}$/;
const UID = /^[A-Za-z0-9:_-]{1,128}$/;

// The second-factor identifier is an opaque enrollment ID, distinct from a user UID.
// Keep bounded, printable identifiers, including padded/base64 IDs, byte-for-byte.
export function validPhoneEnrollmentId(id) {
  return typeof id === 'string' && id.length <= 128 && /^[A-Za-z0-9:_+/-]+={0,2}$/.test(id);
}

function phoneLabel(value) {
  if (typeof value !== 'string' || value.length > 48) return null;
  if (PHONE.test(value)) return value;
  // Only normalize display punctuation in an obfuscated label. No displayed
  // value can ever become the SMS destination or be used to pick a factor.
  const compact = value.replace(/[ ()\u00a0\u202f.\u2010\u2011-]/g, '').replace(/[●•*xX]/g, '*');
  return /^\+?\d{0,3}\*{2,15}\d{0,4}$/.test(compact) ? compact : null;
}

function deny() {
  const error = new Error('Privileged SMS MFA setup is unavailable.');
  error.code = 'failed-precondition';
  throw error;
}
function sameUser(auth, user) { return auth.currentUser === user && user?.uid && UID.test(user.uid); }
function factorList(sdk, user) {
  const factors = sdk.multiFactor(user).enrolledFactors;
  if (!Array.isArray(factors)) deny();
  return factors;
}

export function createPrivilegedSmsMfaSdkAdapter({ auth, sdk, setupEligibility,
  reauthenticateFirstFactor, verifierFactory, now = () => Math.floor(Date.now() / 1000) } = {}) {
  if (!auth || typeof auth !== 'object' || typeof auth.name !== 'string'
    || auth.name.length < 1 || auth.name.length > 128 || /[\u0000-\u001f\u007f]/.test(auth.name)
    || !sdk || typeof sdk !== 'object'
    || !['multiFactor', 'getMultiFactorResolver', 'reload', 'signOut'].every(k => typeof sdk[k] === 'function')
    || typeof sdk.PhoneAuthProvider !== 'function'
    || typeof sdk.PhoneAuthProvider.credential !== 'function'
    || typeof sdk.PhoneMultiFactorGenerator?.assertion !== 'function'
    || typeof now !== 'function') deny();

  const flows = new Map();
  let lastFlowId = -1;
  let activeFlowId = null;
  let reauthRequired = false;
  // Fixed, local support references only. Never report SDK data or error text.
  let signInStep = 'PAL-01';
  const mark = (flow, step) => { if (flow.kind === 'sign-in') signInStep = step; };
  const trustedSetup = typeof setupEligibility === 'function' ? setupEligibility : async () => deny();
  const firstFactor = typeof reauthenticateFirstFactor === 'function'
    ? reauthenticateFirstFactor : async () => deny();
  const makeVerifier = typeof verifierFactory === 'function' ? verifierFactory : async () => deny();

  function start(flowId, kind, user = null) {
    if (!Number.isSafeInteger(flowId) || flowId <= lastFlowId
      || activeFlowId !== null || flows.size !== 0
      || reauthRequired) deny();
    const flow = { id: flowId, kind, user, uid: user?.uid || null, busy: false,
      canceled: false, verifier: null, verificationId: null, session: null,
      resolver: null, hint: null, projectedResolver: null, projectedHint: null,
      phoneNumber: null, enrolled: false };
    flows.set(flowId, flow);
    lastFlowId = flowId;
    activeFlowId = flowId;
    return flow;
  }
  function owned(flowId, kind) {
    const flow = flows.get(flowId);
    if (!flow || flow.kind !== kind || flow.canceled || activeFlowId !== flowId
      || reauthRequired) deny();
    if (flow.user && !sameUser(auth, flow.user)) deny();
    if (flow.kind === 'sign-in' && auth.currentUser !== null) deny();
    return flow;
  }
  async function effect(flow, work) {
    if (flow.busy) deny();
    flow.busy = true;
    try { return await work(); }
    finally { flow.busy = false; }
  }
  function expiry() {
    const seconds = now();
    if (!Number.isSafeInteger(seconds) || seconds < 1) deny();
    return seconds + 300;
  }
  async function verifier(flow) {
    const made = await makeVerifier({ auth, flowId: flow.id });
    if (!made || typeof made.clear !== 'function') deny();
    flow.verifier = made; // Even a late-created verifier remains owned by this flow.
    if (flow.canceled) deny();
    return made;
  }
  async function requestCode(provider, options, challenge) {
    let verificationId;
    try { verificationId = await provider.verifyPhoneNumber(options,challenge); }
    catch {
      // A missing acknowledgement cannot establish that no SMS was sent.
      // Clearing the verifier retires local resources, not this uncertainty.
      reauthRequired = true;
      deny();
    }
    if (typeof verificationId !== 'string' || !verificationId) {
      reauthRequired = true;
      deny();
    }
    return verificationId;
  }
  function bindHint(flow, resolver) {
    mark(flow,'PAL-03');
    const hints = resolver?.hints, session = resolver?.session;
    if (!Array.isArray(hints) || hints.length !== 1 || !session
      || typeof resolver.resolveSignIn !== 'function') deny();
    mark(flow,'PAL-04');
    const hint = hints[0], uid = hint?.uid;
    if (hint?.factorId !== 'phone' || !validPhoneEnrollmentId(uid)) deny();
    mark(flow,'PAL-05');
    const label = phoneLabel(hint.phoneNumber);
    if (!label) deny();
    flow.resolver = resolver;
    flow.session = session;
    flow.hint = hint;
    flow.projectedHint = Object.freeze({uid,factorId:'phone',phoneNumber:label});
    flow.projectedResolver = Object.freeze({hints:Object.freeze([flow.projectedHint]),
      session:Object.freeze({flowId:flow.id})});
    mark(flow,'PAL-06');
    return flow.projectedResolver;
  }
  function sameChallenge(flow) {
    const hints = flow.resolver.hints;
    return flow.resolver.session === flow.session && Array.isArray(hints) && hints.length === 1
      && hints[0] === flow.hint && flow.hint.uid === flow.projectedHint.uid
      && flow.hint.factorId === 'phone' && phoneLabel(flow.hint.phoneNumber) === flow.projectedHint.phoneNumber;
  }

  return Object.freeze({
    // Local observation only. No SDK call, identity, token or reset capability.
    getRecoveryState() { return reauthRequired ? 'reauthentication-required' : 'ready'; },
    getSignInStep() { return signInStep; },
    async readSetupEligibility(user, {flowId} = {}) {
      if (!sameUser(auth,user)) deny();
      const flow = start(flowId,'enrollment',user);
      return effect(flow, async () => {
        await sdk.reload(user);
        owned(flowId,'enrollment');
        if (factorList(sdk,user).length !== 0) deny();
        const result = await trustedSetup({auth,user,uid:user.uid,flowId});
        owned(flowId,'enrollment');
        if (!result || result.uid !== user.uid || result.setupOnly !== true) deny();
        return result;
      });
    },
    async reauthenticateFirstFactor(user, {flowId} = {}) {
      const flow = owned(flowId,'enrollment');
      if (flow.user !== user) deny();
      return effect(flow, async () => {
        const isOwned = () => {
          try { return owned(flowId,'enrollment') === flow; }
          catch { return false; }
        };
        const result = await firstFactor({auth,user,uid:flow.uid,flowId,isOwned});
        owned(flowId,'enrollment');
        if (result?.user !== user || result.operationType !== 'reauthenticate'
          || factorList(sdk,user).length !== 0 || user.emailVerified !== true) deny();
        return {uid:flow.uid,emailVerified:true,firstFactorRecent:true};
      });
    },
    async sendEnrollmentCode({session:user,phoneNumber,flowId} = {}) {
      const flow = owned(flowId,'enrollment');
      if (flow.user !== user || !PHONE.test(phoneNumber) || flow.verificationId
        || factorList(sdk,user).length !== 0) deny();
      return effect(flow, async () => {
        flow.phoneNumber = phoneNumber;
        flow.session = await sdk.multiFactor(user).getSession();
        owned(flowId,'enrollment');
        const challenge = await verifier(flow);
        owned(flowId,'enrollment');
        const provider = new sdk.PhoneAuthProvider(auth);
        const verificationId = await requestCode(provider,{phoneNumber,session:flow.session},challenge);
        owned(flowId,'enrollment');
        flow.verificationId = verificationId;
        return {verificationId,expiresAt:expiry()};
      });
    },
    async finishEnrollment({session:user,verificationId,smsCode,flowId} = {}) {
      const flow = owned(flowId,'enrollment');
      if (flow.user !== user || verificationId !== flow.verificationId
        || !/^\d{6}$/.test(smsCode) || factorList(sdk,user).length !== 0) deny();
      return effect(flow, async () => {
        const credential = sdk.PhoneAuthProvider.credential(verificationId,smsCode);
        const assertion = sdk.PhoneMultiFactorGenerator.assertion(credential);
        let invoked = false;
        try {
          invoked = true;
          await sdk.multiFactor(user).enroll(assertion);
          flow.enrolled = true;
        } catch { if (invoked) reauthRequired = true; deny(); }
        if (flow.canceled || !sameUser(auth,user)) {
          reauthRequired = true;
          // A committed enrollment cannot be rolled back. A different current user is never signed out.
          if (sameUser(auth,user)) { try { await sdk.signOut(auth); } catch { /* deny below */ } }
          deny();
        }
        const factors = factorList(sdk,user); // SDK 10.12.0 enroll reloads the user before resolving.
        if (factors.length !== 1 || factors[0].factorId !== 'phone'
          || !UID.test(factors[0].uid) || factors[0].phoneNumber !== flow.phoneNumber) {
          reauthRequired = true;
          deny();
        }
        return {uid:flow.uid,factorUid:factors[0].uid,factorId:'phone',phoneNumber:flow.phoneNumber};
      });
    },
    async signOutAfterEnrollment(user, {flowId} = {}) {
      const flow = owned(flowId,'enrollment');
      if (flow.user !== user || !flow.enrolled) deny();
      return effect(flow, async () => {
        if (!sameUser(auth,user)) { reauthRequired = true; deny(); }
        try { await sdk.signOut(auth); }
        catch { reauthRequired = true; deny(); }
        if (auth.currentUser !== null) { reauthRequired = true; deny(); }
      });
    },
    async getChallengeResolver(error, {flowId,kind} = {}) {
      if (kind === 'sign-in') signInStep = 'PAL-01';
      if (error?.code !== 'auth/multi-factor-auth-required'
        || !['sign-in','fresh-reauth'].includes(kind)) deny();
      const operation = kind === 'sign-in' ? 'signIn' : 'reauthenticate';
      if (error?.customData?.operationType !== operation
        || error?.customData?.appName !== auth.name) deny();
      const user = kind === 'fresh-reauth' ? auth.currentUser : null;
      if (kind === 'fresh-reauth' ? !sameUser(auth,user) : auth.currentUser !== null) deny();
      const flow = start(flowId,kind,user);
      return effect(flow, async () => {
        mark(flow,'PAL-02');
        const resolver = sdk.getMultiFactorResolver(auth,error);
        if (kind === 'fresh-reauth' && !sameUser(auth,user)) deny();
        if (kind === 'sign-in' && auth.currentUser !== null) deny();
        return bindHint(flow,resolver);
      });
    },
    async sendChallengeCode({resolver,hint,flowId} = {}) {
      const flow = flows.get(flowId);
      if (!flow || !['sign-in','fresh-reauth'].includes(flow.kind)) deny();
      owned(flowId,flow.kind);
      if (resolver !== flow.projectedResolver || hint !== flow.projectedHint
        || flow.verificationId) deny();
      return effect(flow, async () => {
        mark(flow,'PAL-07');
        const challenge = await verifier(flow);
        owned(flowId,flow.kind);
        mark(flow,'PAL-08');
        if (!sameChallenge(flow)
          || (flow.kind === 'sign-in' ? auth.currentUser !== null : !sameUser(auth,flow.user))) deny();
        mark(flow,'PAL-09');
        const provider = new sdk.PhoneAuthProvider(auth);
        mark(flow,'PAL-10');
        const verificationId = await requestCode(provider,
          {multiFactorHint:flow.hint,session:flow.session},challenge);
        mark(flow,'PAL-11');
        try {
          owned(flowId,flow.kind);
          if (verificationId.length > 4096 || !sameChallenge(flow)) deny();
          flow.verificationId = verificationId;
          // Keep the provider's opaque ID exclusively in this owned flow. The
          // controller needs only a short reference and its original resolver.
          return {verificationId:'challenge-'+flow.id,expiresAt:expiry()};
        } catch {
          // A text may already have gone out. Do not offer a replacement send.
          reauthRequired = true;
          deny();
        }
      });
    },
    async resolveChallenge({resolver,hint,verificationId,smsCode,flowId} = {}) {
      const flow = flows.get(flowId);
      if (!flow || !['sign-in','fresh-reauth'].includes(flow.kind)) deny();
      owned(flowId,flow.kind);
      if (resolver !== flow.projectedResolver || hint !== flow.projectedHint
        || !flow.verificationId || verificationId !== 'challenge-'+flow.id
        || !sameChallenge(flow) || !/^\d{6}$/.test(smsCode)) deny();
      return effect(flow, async () => {
        const credential = sdk.PhoneAuthProvider.credential(flow.verificationId,smsCode);
        const assertion = sdk.PhoneMultiFactorGenerator.assertion(credential);
        let result;
        try { result = await flow.resolver.resolveSignIn(assertion); }
        catch {
          // Rejection cannot prove that the Auth operation had no effect. Keep
          // the same one-way boundary as uncertain enrollment; cleanup/cancel
          // must not make this adapter eligible to start another mutation.
          reauthRequired = true;
          deny();
        }
        if (flow.canceled || activeFlowId !== flowId) { reauthRequired = true; deny(); }
        if (!result?.user || !UID.test(result.user.uid)
          || result.operationType !== (flow.kind === 'sign-in' ? 'signIn' : 'reauthenticate')
          || auth.currentUser !== result.user
          || (flow.kind === 'fresh-reauth' && result.user !== flow.user)) {
          reauthRequired = true;
          deny();
        }
        return {factorUid:flow.hint.uid,factorId:'phone'};
      });
    },
    async clearTransient({flowId} = {}) {
      const flow = flows.get(flowId);
      if (!flow) return;
      flow.canceled = true;
      if (flow.busy) deny(); // SDK send/enroll/resolve cannot be canceled or claimed settled.
      if (flow.verifier) flow.verifier.clear();
      flows.delete(flowId);
      if (activeFlowId === flowId) activeFlowId = null;
      flow.verifier = null;
      flow.resolver = flow.session = flow.hint = flow.projectedResolver = flow.projectedHint = null;
      flow.verificationId = flow.phoneNumber = null;
    }
  });
}
