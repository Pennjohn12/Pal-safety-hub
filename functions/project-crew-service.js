'use strict';
const { createHash, randomUUID } = require('node:crypto');
const p = require('./project-record-policy');
const { normalizeDailyAccessSubmission, dailyAccessReceiptId, evaluateDailyAccessTransaction } = require('./public-capability-policy');
function crewWork(data) {
  const work = p.safetyWork(data || {});
  for (const key of ['rows', 'totals', 'personnelPresent']) delete work[key];
  return p.fingerprint(work);
}
function createProjectCrewService({ db, records, timestamp, fromDate, now = () => new Date() }) {
  const sessionRef = token => db.collection('dailyAccessSessions').doc(p.id(token));
  const payrollAllowed = (c, actor, permission) => {
    p.requirePermission(c.project, c.profile, actor.uid, permission);
    if (actor.freshMfa !== true) p.fail('permission-denied', 'Verify your identity again before accessing payroll.');
  };
  function audit(tx, actor, projectId, action, ref, details = {}) {
    tx.create(db.collection('projectSecurityOperations').doc(ref), { actorUid: actor.uid, projectId, action, createdAt: timestamp(), ...details });
  }
  async function create(actor, data) {
    if (!/^\d{4}-\d{2}-\d{2}$/.test(data.workDate || '') || !/^[a-f0-9]{32}$/.test(data.requestId || '')) p.fail('invalid-argument', 'Choose a date and start a new crew session.');
    const keys = ['safety', 'payroll', 'toolbox'].filter(key => data.forms?.[key] === true);
    if (!keys.length) p.fail('invalid-argument', 'Select at least one crew document.');
    const projectId = p.id(data.projectId), token = createHash('sha256').update(actor.uid + '\0' + data.requestId).digest('hex').slice(0, 48);
    const ref = sessionRef(token), inputHash = p.fingerprint({ projectId, workDate: data.workDate, keys });
    return db.runTransaction(async tx => {
      const c = await records.context(tx, actor, projectId, 'crewManage');
      if (keys.includes('payroll')) payrollAllowed(c, actor, 'payrollWrite');
      const existing = await tx.get(ref);
      if (existing.exists) {
        if (existing.data().inputHash !== inputHash || existing.data().createdBy !== actor.uid) p.fail('already-exists', 'Session identifier is already used.');
        return publicResult(existing.data());
      }
      const formsSnap = await tx.get(c.projectRef.collection('fieldForms').orderBy('submittedAt', 'desc').limit(150));
      const candidates = formsSnap.docs.map(s => ({ id: s.id, ...s.data() }));
      const entries = [], writes = [];
      const kinds = { safety: ['daily-safety-meeting', 'ai-daily-safety'], payroll: ['daily-payroll'], toolbox: ['weekly-toolbox-talk'] };
      for (const key of keys) {
        let form = candidates.find(row => p.canUseLegacyFieldForm(row) && kinds[key].includes(row.formKey) && row.documentData?.date === data.workDate);
        let fresh = false;
        if (!form && key === 'payroll') {
          fresh = true;
          form = { id: 'payroll_' + token, formKey: 'daily-payroll', formTitle: 'Daily Payroll', projectId,
            projectName: c.project.name || '', submittedByUid: actor.uid, submittedBy: actor.uid,
            submittedByName: c.profile.name || '', submittedAt: timestamp(), classification: 'payroll',
            documentData: { date: data.workDate, jobNumber: c.project.jobNumber || '', foreman: c.profile.name || '',
              rows: [], totals: { regularHours: 0, overtimeHours: 0, totalHours: 0 }, dailyAccessMaster: true } };
        }
        if (!form || form.hold === true || form.legalHold === true || key !== 'payroll' && p.isSensitiveOrdinaryRecord(form)) p.fail('failed-precondition', 'Complete the selected ordinary form for this date before creating the crew link.');
        const target = c.projectRef.collection('fieldForms').doc(form.id);
        if (fresh && (await tx.get(target)).exists) p.fail('already-exists', 'Payroll session already exists.');
        const workHash = crewWork(form.documentData);
        const safeSummary = key === 'payroll' ? 'Confirm your name, arrival time, union/local, last four SSN digits and signature for payroll.'
          : Object.entries(p.publicSafety(form.documentData)).filter(([, value]) => typeof value === 'string').map(([key, value]) => key.replace(/_/g, ' ') + ': ' + value).join('\n');
        entries.push({ key, title: form.formTitle || kinds[key][0], shortLabel: key, formId: form.id, formKey: form.formKey, workHash, employeeSummary: safeSummary });
        const { id: ignored, ...record } = form;
        writes.push({ target, fresh, record: { ...record, locked: true, recordVersion: p.version(form) + 1 } });
      }
      const expires = new Date(data.workDate + 'T12:00:00Z'); expires.setUTCDate(expires.getUTCDate() + 2);
      if (!Number.isFinite(expires.getTime()) || expires <= now()) p.fail('invalid-argument', 'Choose a current crew work date.');
      const session = { token, inputHash, securityVersion: 1, projectId, projectName: c.project.name || '', jobNumber: c.project.jobNumber || '',
        workDate: data.workDate, forms: entries, status: 'Active', createdBy: actor.uid, createdByName: c.profile.name || '',
        createdAt: timestamp(), createdAtText: now().toISOString(), expiresAt: fromDate(expires), expiresAtText: expires.toISOString(), submissionCount: 0 };
      for (const w of writes) if (w.fresh) tx.create(w.target, w.record); else tx.set(w.target, w.record);
      tx.create(ref, session);
      audit(tx, actor, projectId, 'crew.created', 'crew_' + token);
      return publicResult(session);
    });
  }
  function publicResult(s) { return { token: s.token, projectName: s.projectName, workDate: s.workDate, formTitles: s.forms.map(f => f.title), expiresAt: s.expiresAtText }; }
  async function submit(raw) {
    const submission = normalizeDailyAccessSubmission(raw);
    if (!submission) p.fail('invalid-argument', 'Complete every employee check-in field.');
    const ref = sessionRef(submission.token), confirmation = dailyAccessReceiptId(submission.token, submission.requestSecret);
    const receipt = ref.collection('submissions').doc(confirmation);
    await db.runTransaction(async tx => {
      const gate = await evaluateDailyAccessTransaction({ transaction: tx, sessionRef: ref, submissionRef: receipt, submission, nowMs: now().getTime() });
      if (!['create', 'replay'].includes(gate.outcome) || gate.session?.securityVersion !== 1) p.fail('failed-precondition', 'This crew link cannot accept this submission. Ask the foreman for a current link.');
      const session = gate.session;
      // Revocation also invalidates the creator's outstanding crew capabilities.
      const c = await records.context(tx, { uid: session.createdBy }, session.projectId, 'crewManage');
      if (session.forms.some(form => form.key === 'payroll')) p.requirePermission(c.project, c.profile, session.createdBy, 'payrollWrite');
      if (gate.outcome === 'replay') return;
      const rows = [];
      for (const form of session.forms) {
        const target = c.projectRef.collection('fieldForms').doc(p.id(form.formId));
        const snap = await tx.get(target), record = snap.exists ? snap.data() : null;
        if (!record || !p.canUseLegacyFieldForm({ ...record, id: form.formId }) || record.hold === true || record.legalHold === true || crewWork(record.documentData) !== form.workHash) p.fail('failed-precondition', 'The document changed. Ask the foreman for a new review link.');
        rows.push({ target, record, form });
      }
      const signedAt = now().toISOString();
      for (const { target, record, form } of rows) {
        const documentData = { ...record.documentData }, column = form.key === 'safety' ? 'signIns' : 'rows';
        const entries = [...(documentData[column] || [])];
        const common = { row: entries.length + 1, signature: submission.signature, signedAt, source: 'daily-access', dailyAccessSubmissionId: confirmation };
        entries.push(form.key === 'payroll' ? { ...common, workerName: submission.employeeName, luNumber: submission.unionLocal,
          ssnLast4: submission.last4Ssn, timeIn: submission.timeIn, timeOut: '', regularHours: '', overtimeHours: '', totalHours: '' }
          : { ...common, printName: submission.employeeName });
        documentData[column] = entries;
        if (form.key === 'toolbox') documentData.personnelPresent = String(entries.length);
        tx.update(target, { documentData, signed: true, locked: true, recordVersion: p.version(record) + 1, updatedAt: timestamp() });
      }
      tx.create(receipt, { confirmation, employeeName: submission.employeeName, timeIn: submission.timeIn, timeOut: '', unionLocal: submission.unionLocal,
        last4Ssn: submission.last4Ssn, signature: submission.signature, confirmedFormKeys: submission.confirmedFormKeys,
        projectId: session.projectId, projectName: session.projectName, workDate: session.workDate, submittedAt: timestamp(),
        submittedAtText: signedAt, status: 'Checked In', totalHours: '', regularHours: '', overtimeHours: '' });
      tx.update(ref, { submissionCount: session.submissionCount + 1, updatedAt: timestamp() });
      audit(tx, { uid: 'crew-capability' }, session.projectId, 'crew.signed', 'crew_sign_' + confirmation, { sessionId: session.token, submissionId: confirmation });
    });
    return { confirmation, status: 'saved' };
  }
  async function close(actor, data) {
    return db.runTransaction(async tx => {
      const ref = sessionRef(data.token), snap = await tx.get(ref);
      if (!snap.exists) p.fail('not-found', 'Crew session was not found.');
      await records.context(tx, actor, snap.data().projectId, 'crewManage');
      if (snap.data().status === 'Closed') return { status: 'closed' };
      tx.update(ref, { status: 'Closed', closedAt: timestamp(), closedBy: actor.uid });
      audit(tx, actor, snap.data().projectId, 'crew.closed', 'crew_closed_' + data.token);
      return { status: 'closed' };
    });
  }
  async function list(actor, data) {
    const payroll = data.payroll === true;
    return db.runTransaction(async tx => {
      const c = await records.context(tx, actor, data.projectId, 'crewManage');
      if (payroll) payrollAllowed(c, actor, 'payrollRead');
      const sessions = await tx.get(db.collection('dailyAccessSessions').where('projectId', '==', data.projectId).limit(40));
      const result = [], viewed = [];
      for (const doc of sessions.docs) {
        const s = doc.data(), submissions = await tx.get(doc.ref.collection('submissions').limit(150));
        const payrollSession = payroll && s.securityVersion === 1 && s.forms.some(f => f.key === 'payroll');
        let disclosed = 0;
        const corrections = await tx.get(doc.ref.collection('timeCorrections').limit(150));
        const correctionsById = new Map(corrections.docs.map(d => [d.id, d.data()]));
        const rows = submissions.docs.map(doc => {
          const row = doc.data(), change = correctionsById.get(doc.id);
          const view = { id: doc.id, employeeName: row.employeeName || '', unionLocal: row.unionLocal || '', timeIn: row.timeIn || '',
            timeOut: row.timeOut || '', totalHours: row.totalHours || '', correctionVersion: change?.recordVersion || 0 };
          if (change) Object.assign(view, { timeIn: change.timeIn, timeOut: change.timeOut, totalHours: change.totalHours, corrected: true });
          if (payrollSession && Array.isArray(row.confirmedFormKeys) && row.confirmedFormKeys.includes('payroll')
              && typeof row.last4Ssn === 'string' && /^\d{4}$/.test(row.last4Ssn)) {
            view.last4Ssn = row.last4Ssn;
            disclosed++;
          }
          return view;
        });
        // A session ID is also a crew access link. Keep it out of the read log.
        if (disclosed) viewed.push({ sessionHash: createHash('sha256').update(doc.id).digest('hex'), count: disclosed });
        result.push({ ...publicResult(s), id: doc.id, projectId: s.projectId, forms: s.forms.map(f => ({ title: f.title })),
          status: s.status, createdAtText: s.createdAtText, submissions: rows });
      }
      // Commit the audit with the protected read before returning any results.
      if (payroll) audit(tx, actor, data.projectId, 'payroll.viewed', 'payroll_read_' + randomUUID(), { source: 'crew', viewed });
      return { sessions: result };
    });
  }
  async function correctTime(actor, data) {
    if (!/^([01]\d|2[0-3]):[0-5]\d$/.test(data.timeIn || '') || !/^([01]\d|2[0-3]):[0-5]\d$/.test(data.timeOut || '')
      || typeof data.reason !== 'string' || data.reason.trim().length < 5 || data.reason.length > 500) p.fail('invalid-argument', 'Enter valid times and a correction reason.');
    const minutes = time => Number(time.slice(0, 2)) * 60 + Number(time.slice(3));
    const hours = Math.round((minutes(data.timeOut) - minutes(data.timeIn)) / 60 * 100) / 100;
    if (hours <= 0 || hours > 18) p.fail('invalid-argument', 'Time out must follow time in within one shift.');
    return db.runTransaction(async tx => {
      const ref = sessionRef(data.token), session = await tx.get(ref);
      if (!session.exists) p.fail('not-found', 'Crew session was not found.');
      const c = await records.context(tx, actor, session.data().projectId);
      payrollAllowed(c, actor, 'payrollWrite');
      const payrollForm = session.data().forms.find(form => form.key === 'payroll');
      if (!payrollForm) p.fail('failed-precondition', 'This session has no payroll record.');
      const payrollSnapshot = await tx.get(c.projectRef.collection('fieldForms').doc(p.id(payrollForm.formId)));
      if (!payrollSnapshot.exists || payrollSnapshot.data().hold === true || payrollSnapshot.data().legalHold === true) p.fail('failed-precondition', 'This payroll record cannot accept a correction.');
      const submission = await tx.get(ref.collection('submissions').doc(p.id(data.submissionId)));
      if (!submission.exists) p.fail('not-found', 'Crew submission was not found.');
      const target = ref.collection('timeCorrections').doc(data.submissionId), previous = await tx.get(target);
      p.expectedVersion(previous.exists ? previous.data() : null, data.expectedVersion);
      const value = { timeIn: data.timeIn, timeOut: data.timeOut, regularHours: Math.min(8, hours).toFixed(2),
        overtimeHours: Math.max(0, hours - 8).toFixed(2), totalHours: hours.toFixed(2), reason: data.reason.trim(),
        projectId: session.data().projectId, formId: session.data().forms.find(form => form.key === 'payroll')?.formId || '',
        submissionId: data.submissionId, recordVersion: data.expectedVersion + 1, actorUid: actor.uid, correctedAt: timestamp() };
      // The signed check-in and signed payroll rows are immutable. Corrections
      // are separate attributed versions, never a replacement signature.
      tx.set(target, value);
      audit(tx, actor, session.data().projectId, 'payroll.time-corrected', 'time_' + data.token + '_' + data.submissionId + '_' + value.recordVersion,
        { submissionId: data.submissionId, correction: value });
      return { status: 'updated', recordVersion: value.recordVersion, regularHours: value.regularHours,
        overtimeHours: value.overtimeHours, totalHours: value.totalHours };
    });
  }
  return Object.freeze({ create, submit, close, list, correctTime });
}
module.exports = { createProjectCrewService, crewWork };
