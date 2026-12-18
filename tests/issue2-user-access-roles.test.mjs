import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import vm from 'node:vm';
import {
  cleanAccessText, profileIsAdminRole, profileIsDisabledRole,
  accessRoleClass as baseAccessRoleClass, accessRoleLabel as baseAccessRoleLabel
} from '../assets/js/security/roles.js';

const page = readFileSync(new URL('../projects.html', import.meta.url), 'utf8');
function section(first, end) {
  const start = page.indexOf(first), stop = page.indexOf(end, start + 1);
  assert.ok(start >= 0 && stop > start);
  return page.slice(start, stop);
}
const editor = [
  section('  const savedAccountRoles =', '  function applyRoleUI('),
  section('  async function loadUserAccessPanel(', '  function clearUserAccessSearch('),
  section('  async function saveUserAccessRole(', '  async function changeUserAccountState(')
].join('\n');
const employee = { uid: 'person', email: 'person@example.invalid', role: 'employee',
  accessLevel: 'employee', disabled: false };

async function fixture({ profile = employee, self = false, selection, historical = false } = {}) {
  const list = {}, calls = [], prompts = [];
  const ctx = vm.createContext({
    baseAccessRoleLabel, baseAccessRoleClass, cleanAccessText, profileIsAdminRole, profileIsDisabledRole,
    PAL_ADMIN_EMAILS: [employee.email], currentUser: { uid: self ? 'person' : 'reviewer' },
    allUserProfiles: [], allEmailAccessGrants: [], isAdminRole: () => true,
    document: { getElementById: key => key === 'user-access-list' ? list :
      key === 'access-role-person' && selection !== undefined ? { value: selection } : null },
    db: {}, collection: (_, key) => key,
    getDocs: async key => ({ docs: key === 'users'
      ? [{ id: 'person', data: () => profile }]
      : historical ? [{ id: 'old', data: () => ({ email: 'old@example.invalid', role: 'office' }) }] : [] }),
    esc: text => String(text), toast() {},
    prompt: message => { prompts.push(message); return 'Approved assignment'; },
    accountAdminRetryStore: { getOrCreate: async () => ({ idempotencyKey: 'only-this-change' }), clear() {} },
    assignUserRoleV1Callable: async data => calls.push(data)
  });
  await vm.runInContext(editor + '\nloadUserAccessPanel()', ctx);
  assert.match(list.innerHTML, /access-row/);
  return { html: list.innerHTML, calls, prompts, save: () => ctx.saveUserAccessRole('person') };
}

test('a legacy Admin email shows the saved Employee role and never preselects Admin', async () => {
  const f = await fixture({ self: true, selection: 'admin' });
  assert.match(f.html, />Employee<\/div>/);
  assert.match(f.html, /Legacy Admin access may apply/);
  assert.match(f.html, /id="access-role-person" disabled/);
  assert.match(f.html, /value="employee" selected/);
  assert.doesNotMatch(f.html, /value="admin" selected|current admin account/i);
  await f.save();
  assert.equal(f.prompts.length + f.calls.length, 0);
});

test('legacy flags alone never replace a saved role, and historical entries promise no grant', async () => {
  const f = await fixture({ profile: { ...employee, email: 'worker@example.invalid', isAdmin: true }, historical: true });
  assert.match(f.html, /Legacy Admin access may apply/);
  assert.match(f.html, /value="employee" selected/);
  assert.match(f.html, /No access is granted at sign-up/);
  assert.doesNotMatch(f.html, /Applies when|pre-authorized/i);
});

test('the saved Admin badge requires matching role fields and no implicit fallback is submitted', async () => {
  const valid = await fixture({ profile: { ...employee, role: 'admin', accessLevel: 'admin' } });
  assert.match(valid.html, /access-role-badge admin">Admin/);
  assert.match(valid.html, /value="admin" selected/);
  assert.doesNotMatch(valid.html, /Legacy Admin access/);
  for (const selection of [undefined, '', 'unknown']) {
    const f = await fixture({ profile: { ...employee, role: 'admin' }, selection });
    assert.match(f.html, /Review role/);
    assert.match(f.html, /value="" selected disabled/);
    await f.save();
    assert.equal(f.prompts.length + f.calls.length, 0);
  }
});

test('mismatched identities and inactive profiles cannot send role requests', async () => {
  for (const change of [{ uid: 'other', id: 'other' }, { disabled: true },
    { accountState: 'role-change-pending' }, { status: 'inactive' }]) {
    const f = await fixture({ profile: { ...employee, ...change }, selection: 'admin' });
    assert.match(f.html, /identity needs review|id="access-role-person" disabled/);
    await f.save();
    assert.equal(f.prompts.length + f.calls.length, 0);
  }
});

test('an explicit choice for another active user goes to the server with the exact target and reason', async () => {
  const f = await fixture({ profile: { ...employee, id: 'ignored-field' }, selection: 'foreman' });
  await f.save();
  assert.equal(f.prompts.length, 1);
  assert.deepEqual(structuredClone(f.calls), [{ targetUid: 'person', nextRole: 'foreman',
    reason: 'Approved assignment', idempotencyKey: 'only-this-change' }]);
});
