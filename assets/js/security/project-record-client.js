export const PROJECT_PERMISSION_LABELS = Object.freeze({
  formsRead: 'View ordinary project forms', formsWrite: 'Create and edit unsigned forms',
  reportsWrite: 'Create and edit unsigned reports', ticketsWrite: 'Create and edit ticket work',
  ticketPricing: 'Set ticket prices', crewManage: 'Manage crew sign-in links',
  payrollRead: 'View sensitive payroll (identity verification required)',
  payrollWrite: 'Edit payroll (identity verification required)', projectManage: 'Manage project details'
});
// Mirror the project approval service before showing the roster. An email
// shortcut or a legacy flag alone cannot authorize a project access change.
// The service still rereads the current profile inside its transaction.
export function canApproveProjectAccess(user, profile) {
  return user?.emailVerified === true && typeof user.uid === 'string' && user.uid.length > 0
    && profile?.id === user.uid && profile.uid === user.uid && profile.disabled === false
    && profile.role === 'admin' && profile.accessLevel === 'admin'
    && (!Object.hasOwn(profile,'status') || profile.status === 'active')
    && (!Object.hasOwn(profile,'accountState') || profile.accountState === 'active');
}
// Only display the payroll action for an explicit current grant. The service
// still checks the account, fresh phone verification and grant on every read.
export function canViewProjectPayroll(project, uid) {
  if (!uid || project?.accessPolicyVersion !== 'admin-approved-v1' || project.status !== 'active'
      || project.archived === true || project.deleted === true
      || !Number.isSafeInteger(project.accessVersion) || project.accessVersion < 1
      || !Array.isArray(project.approvedMemberUids) || !project.approvedMemberUids.includes(uid)
      || !project.approvedAccess || typeof project.approvedAccess !== 'object'
      || Array.isArray(project.approvedAccess) || !Object.hasOwn(project.approvedAccess, uid)) return false;
  const grant = project.approvedAccess[uid];
  return !!grant && typeof grant === 'object' && !Array.isArray(grant)
    && Object.hasOwn(grant, 'approvedBy') && typeof grant.approvedBy === 'string' && grant.approvedBy.length > 0
    && Object.hasOwn(grant, 'permissions') && Array.isArray(grant.permissions) && grant.permissions.includes('payrollRead');
}
export function createProjectRecordClient({ invoke, currentUid, currentSession = currentUid, randomBytes }) {
  const versions = new Map();
  const key = (projectId, kind, id) => `${projectId}/${kind}/${id}`;
  const random = () => Array.from(randomBytes(16), b => b.toString(16).padStart(2, '0')).join('');
  async function call(name, data) {
    const uid = currentUid();
    const session = currentSession();
    if (!uid) throw new Error('Sign in before accessing project records.');
    const response = await invoke(name, data);
    if (currentUid() !== uid || currentSession() !== session) throw new Error('Your account changed. Reload this page.');
    return response;
  }
  function content(record) {
    const result = { ...record };
    // Firestore sentinels and client attribution are never sent as authority.
    for (const k of ['submittedAt', 'createdAt', 'updatedAt', 'submittedBy', 'submittedByUid', 'submittedByName', 'submittedByEmail', 'updatedBy', 'updatedByName']) delete result[k];
    return result;
  }
  return Object.freeze({
    async list(projectId, kind = 'fieldForms', payroll = false) {
      const uid = currentUid(), session = currentSession(), rows = []; let after = null, pages = 0;
      do {
        const page = await call('listProjectRecordsV1', { projectId, kind, payroll, after });
        if (currentUid() !== uid || currentSession() !== session) throw new Error('Your account changed. Reload this page.');
        if (!Array.isArray(page.rows)) throw new Error('Record response is incomplete.');
        for (const row of page.rows) versions.set(key(projectId, kind, row.id), row.recordVersion);
        rows.push(...page.rows); after = page.after;
        if (++pages >= 40 && after) throw new Error('Narrow this project record view before loading more records.');
      } while (after);
      return rows;
    },
    async listCrew(projectId, payroll = false) {
      return call('listProjectCrewV1', { projectId, payroll });
    },
    async save(projectId, kind, record, recordId = null, expectedVersion = null) {
      const id = recordId || 'p_' + random();
      const version = expectedVersion ?? (recordId ? versions.get(key(projectId, kind, recordId)) : 0);
      if (!Number.isSafeInteger(version)) throw new Error('Reload this record before editing it.');
      const result = await call('manageProjectRecordV1', { action: 'save', projectId, kind, recordId: id,
        record: content(record), expectedVersion: version, requestId: random() });
      if (result?.ok !== true || result.id !== id || result.recordVersion !== version + 1) throw new Error('The save was not confirmed. Reload before submitting again.');
      versions.set(key(projectId, kind, result.id), result.recordVersion); return result;
    },
    async approveAccess(projectId, targetUid, permissions, expectedVersion, reason) {
      const result = await call('manageProjectRecordV1', { action: 'approveAccess', projectId, targetUid, permissions,
        expectedVersion, reason, requestId: random() });
      if (result?.ok !== true || result.accessVersion !== expectedVersion + 1) throw new Error('Access change was not confirmed. Reload before submitting again.');
      return result;
    },
    async signature(projectId, kind, recordId, action, expectedVersion, token = null) {
      const result = await call('projectSignatureV1', { projectId, kind, recordId, action, expectedVersion, token, requestId: random() });
      if (result?.ok !== true || !Number.isSafeInteger(result.recordVersion)
        || action === 'create' && !/^[a-f0-9]{48}$/.test(result.token || '')) throw new Error('Signature operation was not confirmed. Reload before submitting again.');
      if (kind === 'safety') versions.set(key(projectId, 'fieldForms', recordId), result.recordVersion);
      return result;
    },
    async revise(projectId, kind, recordId, expectedVersion, baseFingerprint, reason) {
      const result = await call('manageProjectRecordV1', { action: 'revise', projectId, kind, recordId, expectedVersion,
        baseFingerprint, reason, requestId: random() });
      if (result?.ok !== true || !/^revision_[a-f0-9]{64}$/.test(result.id || '') || result.recordVersion !== 1)
        throw new Error('The correction was not confirmed. Reload before submitting again.');
      versions.set(key(projectId, kind, result.id), result.recordVersion); return result;
    }
  });
}
