import {createPrivilegedSmsMfaController} from './privileged-sms-mfa.js';
import {createPrivilegedSmsMfaSdkAdapter} from './privileged-sms-mfa-sdk-adapter.js';

// Only a current password sign-in with an actual MFA error can offer a challenge.
// The sign-in handler starts one request. Verification still requires the code.
// Auth's existing observer owns app entry; no fabricated UserCredential, local
// fresh-MFA claim, enrollment, automatic resend, storage or SDK import here.
export function createSensitiveDocumentMfaChallenge({app, auth, sdk,
  readActivationMode, captureContext, verifierFactory, publish, clearCode,
  now = () => Math.floor(Date.now() / 1000)} = {}) {
  if ([readActivationMode, captureContext, publish, clearCode, now].some(p => typeof p !== 'function')) {
    throw Error('Protected sign-in is unavailable.');
  }
  const messages = Object.freeze({
    idle: '', offered: 'Preparing phone verification…',
    sending: 'Requesting your code. Complete the security check below if prompted.',
    code: 'We sent a six-digit code to your phone. Enter it below to sign in.',
    incomplete: 'Enter all six digits from the text message.',
    verifying: 'Checking the code. Do not submit it again.',
    'awaiting-auth': 'Verification submitted. Wait for PAL to finish signing in.',
    blocked: 'We could not confirm verification. No automatic retry was made. Close this window before starting a new sign-in.',
    'send-uncertain': 'We could not confirm that a text was sent. Do not request another code. Contact your PAL administrator.',
    unavailable: 'We could not start phone verification. Contact your PAL administrator.',
    expired: 'This code is no longer valid. Cancel verification to return to sign-in.'
  });
  let phase = 'idle', flow = null, controller = null, adapter = null, busy = false, retired = false;
  const used = new WeakSet();
  const enabled = () => {
    try { return readActivationMode() === 'enabled' && app?.options?.projectId === 'pal-safety-hub-staging'
      && auth?.app === app && typeof auth.name === 'string' && auth.name.length > 0; } catch { return false; }
  };
  const current = saved => {
    try { return saved !== null && saved === flow && !retired && enabled() && saved.context.current() === true; }
    catch { return false; }
  };
  const emptyCode = () => {try { clearCode(); return true; } catch { return false; }};
  const enteringCode = () => phase === 'code' || phase === 'incomplete';
  function message() {
    if (phase !== 'unavailable' && phase !== 'send-uncertain') return messages[phase];
    const step = adapter?.getSignInStep() || 'PAL-01';
    return messages[phase] + ' Reference ' + step + '.';
  }
  const view = () => Object.freeze({phase, message: message(),
    visible: phase !== 'idle', canSend: phase === 'offered' && !busy,
    canVerify: enteringCode() && !busy, codeRequired: enteringCode()});
  function show(next) {phase = next; try { publish(view()); } catch { /* No authority comes from rendering. */ }}
  function recoveryBlocked() {
    try { return adapter !== null && adapter.getRecoveryState() !== 'ready'; } catch { return true; }
  }
  async function cleanup() {
    try { if (controller) await controller.cancel(); }
    catch { show('blocked'); return false; }
    if (busy || recoveryBlocked()) {show('blocked'); return false;}
    if (controller && controller.view().phase !== 'idle') {show('blocked'); return false;}
    return true;
  }
  async function retire(next = 'idle') {
    retired = true;
    if (flow) {flow.error = null; flow.context = null;} flow = null;
    const cleared = emptyCode();
    const clean = await cleanup();
    if (clean && cleared) {retired = false; show(next); return true;}
    show(next === 'send-uncertain' ? next : 'blocked'); return false;
  }
  function prepare() {
    if (controller) return;
    adapter = createPrivilegedSmsMfaSdkAdapter({auth, sdk, now,
      verifierFactory: async input => {
        const saved = flow;
        if (!current(saved) || auth.currentUser !== null) throw Error('Protected sign-in is unavailable.');
        const made = await verifierFactory(input);
        if (!current(saved) || auth.currentUser !== null) {
          retired = true;
          // Existing cancel marks the owned adapter flow canceled immediately.
          // Its busy-resource cleanup may defer; return the late verifier so the
          // adapter can own it, refuse SMS and clear it after its effect settles.
          await controller.cancel();
        }
        return made;
      }});
    // Enrollment/first-factor providers intentionally omitted: their existing
    // adapter defaults deny. No new identity or eligibility rule is supplied.
    controller = createPrivilegedSmsMfaController({enabled: true, adapter, now});
  }
  return Object.freeze({
    view,
    blocksPasswordLogin() {return busy || retired || phase !== 'idle';},
    offer(error) {
      if (busy || retired || phase !== 'idle' || !enabled()) return false;
      try {
        if (auth.currentUser !== null || !error || typeof error !== 'object' || used.has(error)
          || error.code !== 'auth/multi-factor-auth-required'
          || error.customData?.operationType !== 'signIn' || error.customData?.appName !== auth.name) return false;
        const context = captureContext();
        if (typeof context?.current !== 'function' || context.current() !== true || !emptyCode()) return false;
        flow = {context, error}; retired = false;
        if (!current(flow) || auth.currentUser !== null) {flow = null; return false;}
        used.add(error); show('offered'); return true;
      } catch {return false;}
    },
    async send() {
      if (busy || phase !== 'offered') return view();
      const saved = flow;
      if (!current(saved) || auth.currentUser !== null) {await retire(); return view();}
      busy = true; show('sending');
      let failure = 'idle';
      try {
        prepare();
        const error = saved.error; saved.error = null;
        await controller.beginChallenge({kind: 'sign-in', error});
        if (!current(saved) || auth.currentUser !== null) retired = true;
        else phase = 'code';
      } catch {
        if (current(saved) && auth.currentUser === null) failure = recoveryBlocked() ? 'send-uncertain' : 'unavailable';
        retired = true;
      }
      finally {
        busy = false;
        if (retired || !current(saved)) await retire(failure); else show(phase);
      }
      return view();
    },
    async verify(value) {
      if (busy || !enteringCode()) {emptyCode(); return view();}
      const saved = flow;
      // The code is supplied for this action only. Erase the input before any
      // SDK effect and never put it in view state, errors, receipts or storage.
      const cleared = emptyCode();
      if (!cleared || !current(saved) || auth.currentUser !== null) {await retire(); return view();}
      if (typeof value !== 'string' || !/^\d{6}$/.test(value)) {show('incomplete'); return view();}
      busy = true; show('verifying');
      let failure = 'idle';
      try {
        await controller.confirmChallenge({smsCode: value});
        value = null;
        if (!current(saved)) retired = true;
        // This is not permission to enter the app, nor proof of fresh MFA.
        // The normal Auth observer handles the actual signed-in user.
        else phase = 'awaiting-auth';
      } catch {
        if (current(saved) && auth.currentUser === null) failure = 'expired';
        retired = true;
      }
      finally {
        value = null; busy = false;
        if (retired || !current(saved)) await retire(failure); else show(phase);
      }
      return view();
    },
    async cancel() {if (!flow && !busy && phase === 'idle') return true; return retire();},
    async accountChanged() {if (!flow && !busy && phase === 'idle') return true; return retire();},
    async navigationChanged() {if (!flow && !busy && phase === 'idle') return true; return retire();}
  });
}
