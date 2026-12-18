'use strict';

const { createHash, randomUUID } = require('node:crypto');
const p = require('./project-record-policy');

// All authorization reads and record writes share one Firestore transaction.
// The caller supplies verified current Auth evidence; no browser role is trusted.
function createProjectRecordService({ db, timestamp, documentId, fromDate = date => date, now = () => new Date().toISOString() }) {
  async function context(tx, actor, projectId, permission) {
    const projectRef = db.collection('projects').doc(p.id(projectId));
    const [profileSnap, projectSnap] = await Promise.all([
      tx.get(db.collection('users').doc(p.id(actor.uid))), tx.get(projectRef)
    ]);
    if (!profileSnap.exists || !projectSnap.exists) p.fail('permission-denied', 'Project access is unavailable.');
    const profile = profileSnap.data(), project = projectSnap.data();
    p.active(profile, actor.uid);
    if (permission) p.requirePermission(project, profile, actor.uid, permission);
    return { projectRef, project, profile };
  }
  function requirePayroll(actor) {
    if (actor.freshMfa !== true) p.fail('permission-denied', 'Verify your identity again before accessing payroll.');
  }
  function requireAdmin(actor, profile) {
    if (actor.freshMfa !== true || profile.role !== 'admin' || profile.accessLevel !== 'admin') p.fail('permission-denied', 'Verified administrator approval is required.');
  }
  function requireVersion(data, row) { p.expectedVersion(row, data.expectedVersion); }
  function audit(tx, ref, actor, projectId, action, recordId, result, inputHash, reason = '') {
    tx.create(ref, { actorUid: actor.uid, projectId, action, recordId, result, inputHash, reason, createdAt: timestamp() });
  }
  function receipt(actor, data) {
    if (!/^[a-f0-9]{32}$/.test(data.requestId || '')) p.fail('invalid-argument', 'A unique save identifier is required.');
    return db.collection('projectSecurityOperations').doc(createHash('sha256').update(actor.uid + '\0' + data.requestId).digest('hex'));
  }
  async function mutate(actor, raw) {
    const data = p.json(raw, 450000), projectId = p.id(data.projectId);
    const opRef = receipt(actor, data), inputHash = p.fingerprint(data);
    return db.runTransaction(async tx => {
      const c = await context(tx, actor, projectId);
      const op = await tx.get(opRef);
      // Even an acknowledgement replay requires current authority below.
      if (data.action === 'approveAccess') {
        requireAdmin(actor, c.profile);
        const targetUid = p.id(data.targetUid), nextPermissions = p.grantPermissions(data.permissions);
        if (actor.targetUid !== targetUid || (nextPermissions.length ? actor.targetVerified !== true : actor.targetRevocation !== true)) p.fail('permission-denied', 'Select an active verified PAL account.');
        const target = await tx.get(db.collection('users').doc(targetUid));
        if (nextPermissions.length) {
          if (!target.exists) p.fail('permission-denied', 'Select an active PAL account.');
          p.active(target.data(), targetUid);
        }
        if (op.exists) return replay(op, inputHash);
        const { version, grants } = p.accessForChange(c.project);
        p.expectedVersion({ recordVersion: version }, data.expectedVersion);
        if (typeof data.reason !== 'string' || data.reason.trim().length < 5 || data.reason.length > 500) p.fail('invalid-argument', 'Enter a reason for the access change.');
        if (targetUid === '__proto__') p.fail('invalid-argument', 'Invalid account identifier.');
        if (!nextPermissions.length && !Object.hasOwn(grants, targetUid)) p.fail('failed-precondition', 'There is no assignment to remove.');
        if (nextPermissions.length) grants[targetUid] = { permissions: nextPermissions, approvedBy: actor.uid, approvedAt: now() };
        else delete grants[targetUid];
        if (Object.keys(grants).length > 250) p.fail('resource-exhausted', 'This project reached its access-list limit.');
        const result = { ok: true, accessVersion: version + 1 };
        tx.update(c.projectRef, { accessPolicyVersion: p.ACCESS_VERSION, accessVersion: result.accessVersion,
          approvedAccess: grants, approvedMemberUids: Object.keys(grants).sort() });
        audit(tx, opRef, actor, projectId, data.action, targetUid, result, inputHash, data.reason.trim());
        return result;
      }
      const kind = data.kind;
      if (!['fieldForms', 'reports', 'tickets'].includes(kind)) p.fail('invalid-argument', 'Invalid record type.');
      const recordId = p.id(data.recordId), permission = kind === 'tickets' ? 'ticketsWrite' : kind === 'reports' ? 'reportsWrite' : 'formsWrite';
      const ref = kind === 'tickets' ? c.projectRef : c.projectRef.collection(kind).doc(recordId);
      const snap = kind === 'tickets' ? null : await tx.get(ref);
      const before = kind === 'tickets' ? (c.project.extraTickets || []).find(t => t.id === recordId) : snap.exists ? snap.data() : null;
      if (kind !== 'tickets' && (!p.canUseLegacyFieldForm({ ...(before || {}), id: recordId })
        || !p.canUseLegacyFieldForm({ ...(data.record || {}), id: recordId }))) p.fail('failed-precondition', 'Use the existing protected workflow for this record.');
      const sensitive = kind !== 'tickets' && (p.isSensitiveOrdinaryRecord(before || {}) || p.isSensitiveOrdinaryRecord(data.record || {}));
      if (sensitive && !p.payrollRecord(before || data.record)) p.fail('failed-precondition', 'Use the protected sensitive-document workflow for this record.');
      const workPermission = p.permissions(c.project, actor.uid).includes('ticketsWrite');
      const needed = sensitive ? 'payrollWrite' : kind === 'tickets' && !workPermission ? 'ticketPricing' : permission;
      p.requirePermission(c.project, c.profile, actor.uid, needed);
      if (sensitive) requirePayroll(actor);
      if (op.exists) return replay(op, inputHash);
      requireVersion(data, before);
      if (data.action !== 'save' && data.action !== 'revise') p.fail('invalid-argument', 'Invalid record action.');
      let next, writeRef = ref, outputId = recordId;
      if (kind === 'tickets') {
        if (data.action !== 'save') p.fail('failed-precondition', 'Create a new ticket to correct signed work.');
        if (!data.record || data.record.id !== recordId) p.fail('invalid-argument', 'Ticket identity does not match.');
        next = p.approveTicketUpdate(before, data.record, p.permissions(c.project, actor.uid).includes('ticketPricing'));
        if (!workPermission && (!before || p.canonical(p.ticketWork(before)) !== p.canonical(p.ticketWork(next)))) p.fail('permission-denied', 'Pricing permission cannot change ticket work details.');
        for (const key of ['createdAt', 'createdBy', 'createdByName']) delete next[key];
        Object.assign(next, before ? { createdAt: before.createdAt || '', createdBy: before.createdBy || '', createdByName: before.createdByName || '' }
          : { createdAt: now(), createdBy: actor.uid, createdByName: c.profile.name || '' });
      } else if (data.action === 'revise') {
        if (!before || !p.locked(before) || before.hold === true || before.legalHold === true) p.fail('failed-precondition', 'This record cannot be revised.');
        if (data.baseFingerprint !== p.fingerprint(before.documentData || {}) || typeof data.reason !== 'string' || data.reason.trim().length < 5 || data.reason.length > 500) p.fail('aborted', 'Reload the original and enter a correction reason.');
        outputId = 'revision_' + opRef.id; writeRef = c.projectRef.collection(kind).doc(outputId);
        const existing = await tx.get(writeRef);
        if (existing.exists) p.fail('already-exists', 'This correction already exists.');
        next = { formKey: before.formKey || '', formTitle: before.formTitle || '', sourcePageId: before.sourcePageId || '',
          documentData: p.clearSignatures(before.documentData || {}), status: 'Draft', revisionOf: recordId,
          originalFingerprint: data.baseFingerprint, correctionReason: data.reason.trim(),
          submittedAt: timestamp(), submittedByUid: actor.uid, submittedBy: actor.uid, submittedByName: c.profile.name || '', submittedByEmail: actor.email };
      } else {
        if (before) p.assertEditable(before);
        if (!data.record || typeof data.record !== 'object') p.fail('invalid-argument', 'Record content is required.');
        // Recheck the selected destination on the same snapshot as the grant.
        // A project can be renamed or reassigned between selection and save.
        if (!before && (data.record.projectId || data.record.projectName || data.record.jobNumber)) {
          if (!p.matchesDocumentProject(c.project, projectId, data.record)) {
            p.fail('failed-precondition', 'The project details changed. Review the destination before submitting.');
          }
        }
        // A browser can submit document content, never ownership, audit or lock metadata.
        next = before ? { ...before } : {};
        const allowed = kind === 'fieldForms' ? ['formKey', 'formTitle', 'sourcePageId', 'documentData', 'localSubmittedAt']
          : ['date', 'reportDate', 'weather', 'manpower', 'workPerformed', 'deliveries', 'equipment', 'notes', 'documentData', 'localSubmittedAt',
            'supervisor', 'foreman', 'crew_total', 'man_hours', 'conditions', 'temp', 'status', 'percent_complete', 'floors',
            'toolbox_topic', 'toolbox_yes_no', 'work_description', 'delivery_description', 'issues', 'safety_notes', 'safety_incidents',
            'photos', 'photoCount', 'job_name', 'job_number', 'formKey', 'formTitle', 'sourcePageId', 'source', 'ai_assisted'];
        for (const key of allowed) if (Object.hasOwn(data.record, key)) next[key] = data.record[key];
        if (before && ['formKey', 'sourcePageId'].some(key => Object.hasOwn(data.record, key) && data.record[key] !== before[key])) p.fail('invalid-argument', 'Record type cannot be changed.');
        if (kind === 'fieldForms' && (!next.formKey || !next.documentData || typeof next.documentData !== 'object')) p.fail('invalid-argument', 'Form type and content are required.');
        if (kind === 'fieldForms' && /incident/i.test(next.formKey)) p.fail('failed-precondition', 'Use the protected incident workflow.');
        if (!before) Object.assign(next, { submittedAt: timestamp(), submittedByUid: actor.uid, submittedBy: actor.uid,
          submittedByName: c.profile.name || '', submittedByEmail: actor.email });
      }
      if (kind !== 'tickets') Object.assign(next, { projectId, projectName: c.project.name || '', jobNumber: c.project.jobNumber || '',
        signed: p.signed(next.documentData || next), classification: sensitive ? 'payroll' : 'ordinary' });
      Object.assign(next, { recordVersion: data.action === 'revise' ? 1 : p.version(before) + 1,
        updatedAt: kind === 'tickets' ? now() : timestamp(), updatedBy: actor.uid, updatedByName: c.profile.name || '' });
      if (kind === 'tickets') {
        const tickets = [...(c.project.extraTickets || [])], index = tickets.findIndex(t => t.id === recordId);
        if (index < 0) tickets.push(next); else tickets[index] = next;
        if (tickets.length > 500 || Buffer.byteLength(JSON.stringify(tickets)) > 700000) p.fail('resource-exhausted', 'Project ticket storage limit reached.');
        tx.update(c.projectRef, { extraTickets: tickets });
      } else if (!before || data.action === 'revise') tx.create(writeRef, next);
      else tx.set(writeRef, next);
      const result = { ok: true, id: outputId, recordVersion: next.recordVersion };
      audit(tx, opRef, actor, projectId, data.action, outputId, result, inputHash);
      return result;
    });
  }
  function replay(op, hash) {
    const row = op.data();
    if (row.inputHash !== hash) p.fail('already-exists', 'A save identifier cannot be reused for different changes.');
    return row.result;
  }
  async function list(actor, data) {
    const projectId = p.id(data.projectId), kind = data.kind;
    if (!['fieldForms', 'reports'].includes(kind)) p.fail('invalid-argument', 'Invalid record type.');
    const payroll = data.payroll === true;
    if (payroll) requirePayroll(actor);
    return db.runTransaction(async tx => {
      const c = await context(tx, actor, projectId, payroll ? 'payrollRead' : 'formsRead');
      let q = c.projectRef.collection(kind).orderBy(documentId()).limit(50);
      if (data.after) q = q.startAfter(p.id(data.after));
      const result = await tx.get(q);
      const corrections = payroll ? await tx.get(db.collectionGroup('timeCorrections').where('projectId', '==', projectId).limit(150)) : null;
      const rows = result.docs.filter(doc => p.canUseLegacyFieldForm({ ...doc.data(), id: doc.id })
        && (payroll ? p.payrollRecord(doc.data()) : !p.isSensitiveOrdinaryRecord(doc.data()))).map(doc => {
        const row = doc.data(), out = { ...row, id: doc.id, recordVersion: p.version(row) };
        for (const key of ['submittedAt', 'updatedAt', 'createdAt']) if (typeof out[key]?.toDate === 'function') out[key] = out[key].toDate().toISOString();
        if (row.documentData && p.locked(row)) out.baseFingerprint = p.fingerprint(row.documentData);
        if (payroll) out.timeCorrections = corrections.docs.filter(d => d.data().formId === doc.id).map(d => {
          const change = { ...d.data() };
          if (typeof change.correctedAt?.toDate === 'function') change.correctedAt = change.correctedAt.toDate().toISOString();
          return change;
        });
        return out;
      });
      if (payroll) tx.create(db.collection('projectSecurityOperations').doc('payroll_read_' + randomUUID()), {
        action: 'payroll.viewed', projectId, actorUid: actor.uid, recordIds: rows.map(row => row.id), createdAt: timestamp() });
      return { rows, after: result.docs.length === 50 ? result.docs.at(-1).id : null };
    });
  }
  async function signature(actor, raw) {
    const data = p.json(raw), projectId = p.id(data.projectId), recordId = p.id(data.recordId);
    if (!['ticket', 'safety'].includes(data.kind) || !['create', 'apply'].includes(data.action)) p.fail('invalid-argument', 'Invalid signature action.');
    const opRef = receipt(actor, data), inputHash = p.fingerprint(data), ticket = data.kind === 'ticket';
    const token = data.action === 'create' ? opRef.id.slice(0, 48) : data.token;
    if (!/^[a-f0-9]{48}$/.test(token)) p.fail('invalid-argument', 'Invalid signature link.');
    const requestRef = db.collection(ticket ? 'publicTicketSignatures' : 'publicSafetySignatures').doc(token);
    return db.runTransaction(async tx => {
      const c = await context(tx, actor, projectId, ticket ? 'ticketsWrite' : 'crewManage');
      const ref = ticket ? c.projectRef : c.projectRef.collection('fieldForms').doc(recordId);
      const recordSnap = ticket ? null : await tx.get(ref);
      const record = ticket ? (c.project.extraTickets || []).find(t => t.id === recordId) : recordSnap.exists ? recordSnap.data() : null;
      const [requestSnap, operationSnap] = await Promise.all([tx.get(requestRef), tx.get(opRef)]);
      if (operationSnap.exists) return replay(operationSnap, inputHash);
      if (!record || p.isSensitiveOrdinaryRecord(record) || record.hold === true || record.legalHold === true) p.fail('permission-denied', 'This record cannot be shared for signing.');
      if (!ticket && !p.canUseLegacyFieldForm({ ...record, id: recordId })) p.fail('failed-precondition', 'Use the existing protected workflow for this record.');
      if (!ticket && !['daily-safety-meeting', 'ai-daily-safety'].includes(record.formKey)) p.fail('invalid-argument', 'Select a daily safety sheet.');
      const work = ticket ? p.ticketWork(record) : p.safetyWork(record.documentData || {});
      // Link metadata is not part of the facts being signed.
      if (ticket) for (const k of Object.keys(work)) if (/^gcSignature|^contractor|^locked$|^signed$|^status$/.test(k)) delete work[k];
      const binding = p.fingerprint(work);
      let next = { ...record }, result;
      if (data.action === 'create') {
        requireVersion(data, record);
        if (ticket && record.contractorSignature) p.fail('failed-precondition', 'This ticket already has a contractor signature. Preserve it and create a separate correction if needed.');
        if (requestSnap.exists) p.fail('already-exists', 'This signature request already exists.');
        const expires = new Date(Date.parse(now()) + 7 * 86400000);
        const publicRecord = { token, projectId, [ticket ? 'ticketId' : 'formId']: recordId,
          status: 'Pending', binding, securityVersion: 1, projectName: c.project.name || '',
          createdBy: actor.uid, createdAt: now(), updatedAt: now(), expiresAt: fromDate(expires), expiresAtText: expires.toISOString() };
        if (ticket) {
          const safe = {};
          for (const k of ['id', 'ticketNo', 'date', 'authorizedBy', 'location', 'workType', 'jobNumber', 'description',
            'labor', 'materials', 'equipment', 'laborTotal', 'materialTotal', 'equipmentTotal', 'bondTotal', 'taxTotal', 'otherTotal', 'grandTotal', 'notes', 'palSignature']) if (Object.hasOwn(record, k)) safe[k] = record[k];
          publicRecord.ticket = { ...safe, projectId, projectName: c.project.name || '', projectJobNumber: c.project.jobNumber || '' };
          next.gcSignatureToken = token;
          next.gcSignatureSecurityVersion = 1;
          next.gcSignatureExpiresAt = expires.toISOString();
        } else {
          publicRecord.safetyData = p.publicSafety(record.documentData || {});
          publicRecord.formTitle = record.formTitle || 'Daily Safety Meeting';
          const tokens = [...new Set([...(record.documentData?._crewSignatureTokens || []), token])];
          if (tokens.length > 250) p.fail('resource-exhausted', 'This record reached its signature-link limit.');
          next.documentData = { ...record.documentData, _crewSignatureToken: token, _crewSignatureTokens: tokens, _crewSignatureExpiresAt: expires.toISOString() };
          next.protectedCrewSignatureTokens = [...new Set([...(record.protectedCrewSignatureTokens || []), token])];
        }
        next.locked = true;
        tx.create(requestRef, publicRecord);
        result = { ok: true, token, expiresAt: expires.toISOString() };
      } else {
        const row = requestSnap.exists ? requestSnap.data() : null;
        if (!row || row.securityVersion !== 1 || row.projectId !== projectId || row[ticket ? 'ticketId' : 'formId'] !== recordId
          || row.status !== 'Signed' || row.binding !== binding) p.fail('failed-precondition', 'The signature does not match this record.');
        if (row.appliedAt) return { ok: true, alreadyApplied: true, recordVersion: p.version(record) };
        if (ticket) {
          if (record.gcSignatureToken !== token || record.contractorSignature) p.fail('failed-precondition', 'This ticket already has a signature or a different link.');
          for (const key of ['contractorSignature', 'contractorSignatureType', 'contractorTypedSignature', 'contractorSignedBy', 'contractorCompany', 'contractorSignedAt']) {
            if (typeof row[key] !== 'string') p.fail('failed-precondition', 'Incomplete signature.');
            next[key] = row[key];
          }
          next.gcSignatureStatus = 'Signed'; next.status = 'GC Signed';
        } else {
          if (!(record.documentData?._crewSignatureTokens || []).includes(token) || !row.typedSignature || !row.signedBy) p.fail('failed-precondition', 'Signature link does not belong to this form.');
          const signIns = [...(record.documentData?.signIns || [])];
          signIns.push({ row: signIns.length + 1, printName: row.signedBy, signature: row.typedSignature, signedAt: row.signedAt, source: 'protected-signature', signatureToken: token });
          next.documentData = { ...record.documentData, signIns };
        }
        next.signed = true; next.locked = true;
        tx.update(requestRef, { appliedAt: timestamp() });
        result = { ok: true };
      }
      next.recordVersion = p.version(record) + 1;
      next.updatedAt = ticket ? now() : timestamp(); next.updatedBy = actor.uid;
      if (ticket) tx.update(c.projectRef, { extraTickets: c.project.extraTickets.map(t => t.id === recordId ? next : t) });
      else tx.set(ref, next);
      result.recordVersion = next.recordVersion;
      audit(tx, opRef, actor, projectId, 'signature.' + data.action, recordId, result, inputHash);
      return result;
    });
  }
  return Object.freeze({ mutate, list, signature, context });
}
module.exports = { createProjectRecordService };
