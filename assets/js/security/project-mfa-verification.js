import {createPrivilegedSmsMfaController} from './privileged-sms-mfa.js';
import {createPrivilegedSmsMfaSdkAdapter,validPhoneEnrollmentId} from './privileged-sms-mfa-sdk-adapter.js';

// UI preparation only: the existing activation switch stays off until qualified.
// A successful result lets the caller make its original request; the server must
// independently verify current identity, MFA and project permissions every time.
// This never enrolls/replaces a factor, grants access or repeats a protected write.
export function createProjectMfaVerification({app, auth, sdk, document, enabled,
  now = () => Math.floor(Date.now() / 1000), schedule = setInterval,
  unschedule = clearInterval} = {}) {
  let active = null, recoveryRequired = false;
  const allowed = () => enabled() === true && app?.options?.projectId === 'pal-safety-hub-staging'
    && auth?.app === app;
  const phoneId = list => {
    if (!Array.isArray(list) || list.length !== 1 || list[0]?.factorId !== 'phone') return null;
    const id = list[0].uid;
    return validPhoneEnrollmentId(id) ? id : null;
  };
  function fresh(user, result, enrolledId) {
    const claims = result?.claims, factor = claims?.firebase, seconds = now();
    return Number.isSafeInteger(seconds) && seconds > 0 && enrolledId !== null
      && phoneId(sdk.multiFactor(user).enrolledFactors) === enrolledId
      && claims?.sub === user.uid && claims.email === user.email && claims.email_verified === true
      && Number.isSafeInteger(claims.auth_time) && Number.isSafeInteger(claims.iat)
      && Number.isSafeInteger(claims.exp) && claims.exp > seconds
      && claims.auth_time <= claims.iat && claims.iat <= seconds + 30
      && claims.auth_time <= seconds + 30 && seconds - claims.auth_time <= 240
      && factor?.sign_in_second_factor === 'phone'
      && factor.second_factor_identifier === enrolledId;
  }
  async function verify({current, purpose = 'this protected action'} = {}) {
    if (active || recoveryRequired || typeof current !== 'function') return false;
    const user = auth?.currentUser;
    const flow = {user, canceled:false, busy:false, controller:null, dialog:null,
      password:null, code:null, finish:null};
    function owned() {
      try {return active === flow && !flow.canceled && allowed() && current() === true
        && auth.currentUser === user && user?.emailVerified === true
        && typeof user.uid === 'string' && typeof user.email === 'string' && !!user.email;}
      catch {return false;}
    }
    active = flow;
    let watch;
    const wipe = () => {if (flow.password) flow.password.value = ''; if (flow.code) flow.code.value = '';};
    async function retire() {
      flow.canceled = true; wipe();
      if (flow.busy) recoveryRequired = true;
      try {
        if (flow.controller) {
          const state = await flow.controller.cancel();
          if (state.phase !== 'idle') recoveryRequired = true;
        }
      } catch {recoveryRequired = true;}
    }
    function finish(value) {
      if (!flow.finish) return;
      const resolve = flow.finish; flow.finish = null;
      resolve(value === true && owned());
    }
    try {
      if (!owned()) return false;
      await sdk.reload(user);
      if (!owned()) return false;
      // Keep one enrollment bound across the password, SMS and refreshed token.
      const enrolledId = phoneId(sdk.multiFactor(user).enrolledFactors);
      const samePhone = () => {
        try {return enrolledId !== null && phoneId(sdk.multiFactor(user).enrolledFactors) === enrolledId;}
        catch {return false;}
      };
      const token = await sdk.getIdTokenResult(user, true);
      if (!owned()) return false;
      if (fresh(user,token,enrolledId)) return true;

      const dialog = document.createElement('dialog'); flow.dialog = dialog;
      dialog.style.cssText = 'box-sizing:border-box;width:min(96vw,460px);max-height:85vh;overflow:auto;overflow-wrap:anywhere;border:1px solid #bbc7d4;border-radius:12px;padding:12px;color:#18324c';
      dialog.setAttribute('aria-label','Verify your identity');
      const heading = document.createElement('h2'); heading.textContent = 'Verify your identity';
      const note = document.createElement('p'); note.textContent = 'Confirm your password and phone code before ' + purpose + '. Your project permissions stay the same.';
      const status = document.createElement('p'); status.setAttribute('role','status'); status.setAttribute('aria-live','polite');
      const passwordLabel = document.createElement('label'); passwordLabel.textContent = 'Password';
      const password = document.createElement('input'); flow.password = password;
      password.type = 'password'; password.autocomplete = 'current-password'; password.style.cssText = 'display:block;width:100%;box-sizing:border-box';
      passwordLabel.append(password);
      const send = document.createElement('button'); send.type = 'button'; send.textContent = 'Verify password and send code';
      const verifierHost = document.createElement('div');
      const codeLabel = document.createElement('label'); codeLabel.textContent = 'Phone verification code';
      const code = document.createElement('input'); flow.code = code;
      code.type = 'text'; code.inputMode = 'numeric'; code.maxLength = 6; code.autocomplete = 'one-time-code';
      code.style.cssText = 'display:block;width:100%;box-sizing:border-box'; codeLabel.append(code); codeLabel.hidden = true;
      const submit = document.createElement('button'); submit.type = 'button'; submit.textContent = 'Verify code'; submit.hidden = true;
      const close = document.createElement('button'); close.type = 'button'; close.textContent = 'Cancel';
      const block = () => {
        wipe(); recoveryRequired = true; send.disabled = true; submit.disabled = true;
        password.disabled = true; code.disabled = true;
        status.textContent = 'Verification was not confirmed. No protected action was submitted. Close this window and reload before trying again.';
      };
      dialog.append(heading,note,status,passwordLabel,send,verifierHost,codeLabel,submit,close);
      if (!samePhone()) {
        passwordLabel.hidden = true; send.hidden = true;
        status.textContent = 'Set up two-step verification with a PAL administrator before using this protected action. No account or project permissions were changed.';
      }
      const challengeSdk = {
        multiFactor:sdk.multiFactor, reload:sdk.reload, signOut:sdk.signOut,
        PhoneAuthProvider:sdk.PhoneAuthProvider, PhoneMultiFactorGenerator:sdk.PhoneMultiFactorGenerator,
        getMultiFactorResolver(boundAuth,error) {
          const resolver = sdk.getMultiFactorResolver(boundAuth,error);
          if (!samePhone() || phoneId(resolver?.hints) !== enrolledId) throw Error('Verification phone changed.');
          return resolver;
        }
      };
      const adapter = createPrivilegedSmsMfaSdkAdapter({auth,sdk:challengeSdk,now,verifierFactory:({auth:expected}) => {
        if (!owned() || !samePhone() || expected !== auth || !dialog.open || !verifierHost.isConnected) throw Error('Verification unavailable.');
        return new sdk.RecaptchaVerifier(auth,verifierHost,{size:'normal'});
      }});
      flow.controller = createPrivilegedSmsMfaController({enabled:true,adapter,now});
      send.addEventListener('click', async () => {
        if (!owned() || !dialog.open || flow.busy || send.disabled) return;
        if (!samePhone()) {block(); return;}
        let value = password.value; password.value = '';
        if (!value) {status.textContent = 'Enter your password to request the code.'; return;}
        flow.busy = true; send.disabled = true; password.disabled = true;
        status.textContent = 'Confirming your password and requesting one code…';
        let credential;
        try {
          credential = sdk.EmailAuthProvider.credential(user.email,value); value = null;
          let challenge;
          try {await sdk.reauthenticateWithCredential(user,credential);}
          catch (error) {challenge = error;}
          finally {credential = null;}
          if (!owned() || !dialog.open || !samePhone()) throw Error('Verification context changed.');
          if (!challenge) throw Error('Second verification step was not required.');
          await flow.controller.beginChallenge({kind:'fresh-reauth',error:challenge}); challenge = null;
          if (!owned() || !dialog.open) throw Error('Verification context changed.');
          codeLabel.hidden = false; submit.hidden = false;
          status.textContent = 'Enter the code sent to your existing verification phone.'; code.focus();
        } catch {if (!flow.canceled) block();}
        finally {value = null; credential = null; flow.busy = false; if (flow.canceled) await retire();}
      });
      submit.addEventListener('click', async () => {
        if (!owned() || !dialog.open || flow.busy || submit.disabled || submit.hidden) return;
        let value = code.value; code.value = '';
        if (!/^\d{6}$/.test(value)) {status.textContent = 'Enter the six-digit phone code.'; return;}
        flow.busy = true; submit.disabled = true; code.disabled = true;
        status.textContent = 'Verifying your identity…';
        try {
          if (!samePhone()) throw Error('Verification phone changed.');
          await flow.controller.confirmChallenge({smsCode:value}); value = null;
          if (!owned() || !dialog.open) throw Error('Verification context changed.');
          await sdk.reload(user);
          if (!owned() || !dialog.open) throw Error('Verification context changed.');
          const refreshed = await sdk.getIdTokenResult(user,true);
          if (!owned() || !dialog.open || !fresh(user,refreshed,enrolledId)) throw Error('Verification not confirmed.');
          finish(true);
        } catch {if (!flow.canceled) block();}
        finally {value = null; flow.busy = false; if (flow.canceled) await retire();}
      });
      const canceled = () => {void retire(); finish(false);};
      close.addEventListener('click',canceled);
      dialog.addEventListener('cancel',event=>{event.preventDefault();canceled();});
      dialog.addEventListener('close',canceled);
      const result = new Promise(resolve=>{flow.finish=resolve;});
      document.body.append(dialog); dialog.showModal();
      watch = schedule(()=>{if (!owned()) canceled();},250);
      return await result;
    } catch {return false;}
    finally {
      if (watch !== undefined) unschedule(watch);
      wipe();
      await retire();
      if (flow.dialog?.open) flow.dialog.close(); flow.dialog?.remove();
      if (active === flow) active = null;
    }
  }
  return Object.freeze({verify, cancel(){if(active){active.canceled=true;active.finish?.(false);active.finish=null;}}});
}
