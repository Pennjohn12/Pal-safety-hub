import { PROJECT_PERMISSION_LABELS } from './project-record-client.js';

// DOM text nodes keep account names and emails out of executable markup.
export async function openProjectAccessPanel({ document, project, users, current, approve, refresh,
  verifyIdentity = async () => false, schedule = setInterval, unschedule = clearInterval }) {
  if (!current()) return;
  const dialog = document.createElement('dialog');
  dialog.style.cssText = 'box-sizing:border-box;width:min(92vw,620px);max-height:85vh;overflow:auto;overflow-wrap:anywhere;border:1px solid #bbc7d4;border-radius:12px;padding:clamp(12px,4vw,24px);color:#18324c';
  dialog.setAttribute('aria-label', 'Approve project access');
  const heading = document.createElement('h2'); heading.textContent = 'Approve project access';
  const help = document.createElement('p'); help.textContent = 'Choose an existing verified account and its permissions for ' + project.name + '. Access remains until an administrator changes it. Clearing every permission removes access. Payroll is separate.';
  const select = document.createElement('select'); select.style.cssText = 'width:100%;padding:10px';
  select.setAttribute('aria-label', 'PAL account');
  // The native picker can clip similar addresses on phones. Keep the complete
  // selection readable when the picker is closed, including the actual target ID.
  const identity = document.createElement('p');
  identity.setAttribute('aria-live', 'polite');
  identity.style.cssText = 'white-space:normal;overflow-wrap:anywhere;margin:8px 0 12px;font-size:0.95em';
  let displayedUid;
  // The caller supplies the Firestore document ID separately from the saved profile.
  // Never attach someone's name to a different account's permissions.
  const accounts = new Map();
  for (const user of users) {
    if (typeof user?.id !== 'string' || !/^[A-Za-z0-9:_-]{1,128}$/.test(user.id)
      || user.uid !== user.id || user.disabled !== false || user.role !== user.accessLevel
      || !['admin', 'office', 'foreman', 'supervisor', 'employee'].includes(user.role)
      || (Object.hasOwn(user, 'status') && user.status !== 'active')
      || (Object.hasOwn(user, 'accountState') && user.accountState !== 'active')) continue;
    accounts.set(user.id, user);
  }
  const eligible = new Set(accounts.keys());
  for (const uid of Object.keys(project.approvedAccess || {})) {
    if (!accounts.has(uid) && /^[A-Za-z0-9:_-]{1,128}$/.test(uid)) accounts.set(uid, { uid, name: 'Previous account — removal only' });
  }
  for (const [uid, user] of accounts) {
    const option = document.createElement('option'); option.value = uid;
    option.textContent = (user.name || user.email || 'PAL account') + ' — ' + (user.email || uid); select.append(option);
  }
  const fields = document.createElement('fieldset'), legend = document.createElement('legend'); legend.textContent = 'Allowed actions'; fields.append(legend);
  fields.style.cssText = 'min-width:0';
  const boxes = new Map();
  for (const [permission, label] of Object.entries(PROJECT_PERMISSION_LABELS)) {
    const row = document.createElement('label'); row.style.cssText = 'display:block;margin:10px 0';
    const input = document.createElement('input'); input.type = 'checkbox'; boxes.set(permission, input);
    row.append(input, document.createTextNode(' ' + label)); fields.append(row);
  }
  const reason = document.createElement('textarea'); reason.placeholder = 'Reason for this access change'; reason.maxLength = 500;
  reason.style.cssText = 'box-sizing:border-box;width:100%;min-height:70px';
  reason.setAttribute('aria-label', reason.placeholder);
  const status = document.createElement('p'); status.setAttribute('role', 'status');
  const save = document.createElement('button'); save.textContent = 'Save approved access'; save.type = 'button';
  const cancel = document.createElement('button'); cancel.textContent = 'Close'; cancel.type = 'button';
  cancel.addEventListener('click', () => dialog.close());
  const show = () => {
    const account = accounts.get(select.value);
    displayedUid = account ? select.value : undefined;
    identity.textContent = account
      ? (account.email ? account.email + ' · ' : '') + 'Account ID ' + displayedUid : '';
    const removalOnly = !eligible.has(select.value);
    const permissions = project.approvedAccess?.[select.value]?.permissions;
    for (const [key, box] of boxes) box.checked = !removalOnly && Array.isArray(permissions) && permissions.includes(key);
    fields.disabled = removalOnly;
    save.disabled = !accounts.has(select.value);
    status.textContent = save.disabled ? 'No eligible accounts are available.'
      : removalOnly ? 'This account can only be removed from the project.' : '';
    save.textContent = removalOnly && !save.disabled ? 'Remove project access' : 'Save approved access';
  };
  select.addEventListener('change', () => {
    if (select.disabled) return;
    reason.value = '';
    show();
  });
  show();
  save.addEventListener('click', async () => {
    if (!current() || !dialog.open || save.disabled) return;
    if (!accounts.has(select.value) || displayedUid !== select.value) return;
    const permissions = eligible.has(select.value) ? [...boxes].filter(([, box]) => box.checked).map(([key]) => key) : [];
    if (reason.value.trim().length < 5) { status.textContent = 'Enter a reason for this change.'; return; }
    const targetUid = select.value, reasonText = reason.value.trim(), version = project.accessVersion || 0;
    save.disabled = true; select.disabled = true; fields.disabled = true; reason.disabled = true;
    status.textContent = 'Verifying your identity…';
    try {
      const confirmed = await verifyIdentity(() => current() && dialog.open);
      if (!current() || !dialog.open) return;
      if (confirmed !== true) {
        status.textContent = 'Identity was not verified. No access change was submitted.';
        save.disabled = false; select.disabled = false; fields.disabled = !eligible.has(targetUid); reason.disabled = false;
        return;
      }
      status.textContent = 'Saving approved access…';
      await approve(targetUid, permissions, version, reasonText);
      if (!current() || !dialog.open) return;
      status.textContent = 'Access saved.';
      await refresh(); dialog.close();
    } catch (error) {
      if (!current() || !dialog.open) return;
      status.textContent = error?.code === 'functions/permission-denied'
        ? 'Access denied. Check your Admin role, phone verification and the selected account before reopening this panel.'
        : 'The change was not confirmed. Close and reload this project before submitting again.';
      // An ambiguous response is not permission to automatically repeat a write.
    }
  });
  dialog.append(heading, help, select, identity, fields, reason, status, save, document.createTextNode(' '), cancel);
  document.body.append(dialog); dialog.showModal();
  const watch = schedule(() => { if (!current() && dialog.open) dialog.close(); }, 250);
  dialog.addEventListener('close', () => {
    unschedule(watch);
    reason.value = '';
    dialog.remove();
  }, { once: true });
}
