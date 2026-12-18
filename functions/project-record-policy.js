'use strict';

const { createHash } = require('node:crypto');
const { isDisabledProfile } = require('./account-access-policy');
const { canUseLegacyFieldForm } = require('./legacy-field-form-boundary');
const { isSensitiveOrdinaryRecord: detectSensitiveRecord } = require('./sensitive-ordinary-projection');
function isSensitiveOrdinaryRecord(row) { return payrollRecord(row) || row?.classification === 'payroll' || row?.classification === 'restricted' || detectSensitiveRecord(row); }
function payrollRecord(row) { return ['daily-payroll', 'weekly-payroll', 'expense-report', 'foreman-expense-report'].includes(row?.formKey); }
const ACCESS_VERSION = 'admin-approved-v1';
const PERMISSIONS = Object.freeze(['formsRead', 'formsWrite', 'reportsWrite', 'ticketsWrite',
  'ticketPricing', 'crewManage', 'payrollRead', 'payrollWrite', 'projectManage']);
function fail(code, message) { throw Object.assign(new Error(message), { code }); }
function id(value) {
  if (typeof value !== 'string' || !/^[A-Za-z0-9:_-]{1,128}$/.test(value)) fail('invalid-argument', 'Invalid record identifier.');
  return value;
}
function json(value, maxBytes = 180000) {
  let count = 0;
  const walk = (v, depth) => {
    if (++count > 15000 || depth > 16) fail('invalid-argument', 'Record is too large.');
    if (v === null || typeof v === 'boolean' || typeof v === 'string') return v;
    if (typeof v === 'number' && Number.isFinite(v)) return v;
    if (!v || typeof v !== 'object' || ![Object.prototype, null, Array.prototype].includes(Object.getPrototypeOf(v))) fail('invalid-argument', 'Invalid record data.');
    const out = Array.isArray(v) ? [] : {};
    for (const key of Object.keys(v)) {
      if (['__proto__', 'constructor', 'prototype'].includes(key)) fail('invalid-argument', 'Invalid record key.');
      const d = Object.getOwnPropertyDescriptor(v, key);
      if (!d || !Object.hasOwn(d, 'value')) fail('invalid-argument', 'Invalid record data.');
      out[key] = walk(d.value, depth + 1);
    }
    return out;
  };
  const copy = walk(value, 0);
  if (Buffer.byteLength(JSON.stringify(copy)) > maxBytes) fail('invalid-argument', 'Record is too large.');
  return copy;
}
function canonical(value) {
  if (Array.isArray(value)) return '[' + value.map(canonical).join(',') + ']';
  if (value && typeof value === 'object') return '{' + Object.keys(value).sort().map(k => JSON.stringify(k) + ':' + canonical(value[k])).join(',') + '}';
  return JSON.stringify(value);
}
function fingerprint(value) { return createHash('sha256').update(canonical(json(value))).digest('hex'); }
function active(profile, uid) {
  if (!profile || profile.uid !== uid || profile.disabled !== false || isDisabledProfile(profile)
    || !['employee', 'foreman', 'supervisor', 'office', 'admin'].includes(profile.role)
    || profile.accessLevel !== profile.role) fail('permission-denied', 'An active PAL account is required.');
}
function permissions(project, uid) {
  if (project?.accessPolicyVersion !== ACCESS_VERSION || project.status !== 'active'
      || project.archived === true || project.deleted === true
      || !Number.isSafeInteger(project.accessVersion) || project.accessVersion < 1
      || !Array.isArray(project.approvedMemberUids) || !project.approvedMemberUids.includes(uid)
      || !project.approvedAccess || typeof project.approvedAccess !== 'object'
      || Array.isArray(project.approvedAccess) || !Object.hasOwn(project.approvedAccess, uid)) return [];
  const grant = project.approvedAccess[uid];
  if (!grant || typeof grant !== 'object' || Array.isArray(grant)
      || !Object.hasOwn(grant, 'approvedBy') || typeof grant.approvedBy !== 'string' || !grant.approvedBy.length
      || !Object.hasOwn(grant, 'permissions') || !Array.isArray(grant.permissions)) return [];
  return grant.permissions.filter(p => PERMISSIONS.includes(p));
}
function requirePermission(project, profile, uid, permission) {
  active(profile, uid);
  if (!permissions(project, uid).includes(permission)) fail('permission-denied', 'An administrator must approve this project permission.');
}
function matchesDocumentProject(project, projectId, hints) {
  const normalize = value => String(value ?? '').trim().toLowerCase();
  const name = normalize(hints.projectName), job = normalize(hints.jobNumber);
  return !!(hints.projectId || name || job) && (!hints.projectId || hints.projectId === projectId)
    && (!name || normalize(project.name) === name)
    && (!job || normalize(project.jobNumber) === job);
}
function grantPermissions(value) {
  if (!Array.isArray(value) || value.length > PERMISSIONS.length || value.some(p => !PERMISSIONS.includes(p)) || new Set(value).size !== value.length) fail('invalid-argument', 'Select valid project permissions.');
  if (value.includes('payrollWrite') && !value.includes('payrollRead')) fail('invalid-argument', 'Payroll editing also requires payroll viewing permission.');
  return [...value].sort();
}
// Project creation omits the four server-owned access fields. A first approval
// must not silently activate an existing unversioned map or a legacy member list.
function accessForChange(project) {
  const fields = ['accessPolicyVersion', 'accessVersion', 'approvedAccess', 'approvedMemberUids'];
  if (!fields.some(key => Object.hasOwn(project, key))) return { version: 0, grants: {} };
  const { accessVersion: version, approvedAccess, approvedMemberUids } = project;
  const review = () => fail('failed-precondition', 'Review existing project access before changing assignments.');
  if (project.accessPolicyVersion !== ACCESS_VERSION || !Number.isSafeInteger(version) || version < 1
      || version >= Number.MAX_SAFE_INTEGER || !Array.isArray(approvedMemberUids)
      || !approvedAccess || ![Object.prototype, null].includes(Object.getPrototypeOf(approvedAccess))) review();
  const members = new Set(approvedMemberUids);
  const entries = Object.entries(approvedAccess);
  if (members.size !== approvedMemberUids.length || members.size !== entries.length) review();
  for (const [uid, grant] of entries) {
    if (!members.has(uid) || uid === '__proto__' || !grant || !Array.isArray(grant.permissions)
        || !grant.permissions.length) review();
    try { id(uid); id(grant.approvedBy); grantPermissions(grant.permissions); }
    catch { review(); }
  }
  return { version, grants: { ...approvedAccess } };
}
function version(row) {
  const value = row?.recordVersion ?? 0;
  if (!Number.isSafeInteger(value) || value < 0) fail('failed-precondition', 'Record version is invalid.');
  return value;
}
function expectedVersion(row, expected) {
  if (!Number.isSafeInteger(expected) || expected !== version(row)) fail('aborted', 'This record changed. Reload it before saving.');
}
function signed(value) {
  if (!value || typeof value !== 'object') return false;
  if (Array.isArray(value)) return value.some(signed);
  return Object.entries(value).some(([key, v]) => {
    const normalized = key.replace(/[^a-z]/gi, '').toLowerCase();
    return ((normalized.includes('signature') && !/(type|token|link|status|expires|count|request)/.test(normalized))
      || /^(signedat|signedby|contractorsignedat|supervisorsignedat)$/.test(normalized))
      ? typeof v === 'string' && !!v.trim() || !!v && typeof v === 'object' && signed(v)
      : v && typeof v === 'object' && signed(v);
  });
}
function locked(row) {
  return row?.locked === true || row?.signed === true || row?.hold === true || row?.legalHold === true
    || /^(signed|approved|final|finalized|gc signed)$/i.test(row?.status || '') || signed(row);
}
function assertEditable(row) {
  if (locked(row)) fail('failed-precondition', 'Signed records cannot be overwritten. Create a correction for fresh review and signatures.');
}
function safetyWork(data) {
  const result = json(data);
  for (const key of ['signIns', '_crewSignatureToken', '_crewSignatureTokens', '_crewSignatureExpiresAt']) delete result[key];
  return result;
}
function publicSafety(data) {
  const keys = ['project_name', 'date', 'trade', 'foreman', 'items_discussed', 'tasks_locations',
    'hazard1', 'control1', 'hazard2', 'control2', 'inspection_hazards', 'additional_comments',
    'comments', 'prepared_by', 'supervisor_name', 'supervisor_date', 'topic', 'time'];
  const result = {};
  for (const key of keys) if (typeof data[key] === 'string') result[key] = data[key].slice(0, 12000);
  result.signIns = []; return result;
}
function clearSignatures(value) {
  if (Array.isArray(value)) return value.map(clearSignatures);
  if (!value || typeof value !== 'object') return value;
  const out = {};
  for (const [key, v] of Object.entries(value)) {
    if (/signature|signed|sign.?date|dailyAccessSubmissionId|^source$|^_crew/i.test(key)) continue;
    out[key] = clearSignatures(v);
  }
  return out;
}
const TICKET_PRICE_KEYS = new Set(['laborTotal', 'materialTotal', 'equipmentTotal', 'bondTotal', 'taxTotal', 'otherTotal', 'grandTotal']);
const TICKET_META_KEYS = new Set(['recordVersion', 'updatedAt', 'updatedBy', 'updatedByName', 'createdAt', 'createdBy', 'createdByName', 'projectId', 'projectName', 'projectJobNumber']);
function ticketWork(ticket) {
  const out = json(ticket);
  for (const k of [...TICKET_PRICE_KEYS, ...TICKET_META_KEYS]) delete out[k];
  for (const key of ['labor', 'materials', 'equipment']) out[key] = (out[key] || []).map(row => {
    const item = { ...row }; delete item.total;
    delete item[key === 'materials' ? 'unitCost' : 'rate']; return item;
  });
  return out;
}
function priceTicket(ticket) {
  const out = json(ticket);
  const number = v => { if (typeof v !== 'number' || !Number.isFinite(v) || v < 0 || v > 100000000) fail('invalid-argument', 'Enter valid ticket quantities and prices.'); return v; };
  for (const key of ['labor', 'materials', 'equipment']) {
    if (!Array.isArray(out[key]) || out[key].length > 200) fail('invalid-argument', 'Invalid ticket rows.');
    out[key] = out[key].map(row => ({ ...row, total: key === 'labor'
      ? (number(row.st) + 1.5 * number(row.ot) + 2 * number(row.dt)) * number(row.rate)
      : number(row.qty) * number(row[key === 'materials' ? 'unitCost' : 'rate']) }));
  }
  out.laborTotal = out.labor.reduce((sum, r) => sum + r.total, 0);
  out.materialTotal = out.materials.reduce((sum, r) => sum + r.total, 0);
  out.equipmentTotal = out.equipment.reduce((sum, r) => sum + r.total, 0);
  out.grandTotal = out.laborTotal + out.materialTotal + out.equipmentTotal
    + number(out.bondTotal || 0) + number(out.taxTotal || 0) + number(out.otherTotal || 0);
  if (!Number.isFinite(out.grandTotal) || out.grandTotal > 100000000) fail('invalid-argument', 'Ticket total is too large.');
  return out;
}
function approveTicketUpdate(before, proposed, canPrice) {
  const next = priceTicket(proposed);
  if (before?.hold === true || before?.legalHold === true) pHold();
  if (isSensitiveOrdinaryRecord({ documentData: next })) fail('invalid-argument', 'Sensitive payroll data cannot be stored in a ticket.');
  if (before && locked(before) && canonical(ticketWork(before)) !== canonical(ticketWork(next))) assertEditable(before);
  if (!canPrice) {
    // A foreman may add/remove unpriced draft rows. An already priced row
    // keeps its work description, quantity and rate until a pricing user edits it.
    const prices = row => [...['labor', 'materials', 'equipment'].map(key => (row[key] || [])
      .filter(r => r[key === 'materials' ? 'unitCost' : 'rate'] !== 0)
      .map(r => { const copy = { ...r }; delete copy.total; return copy; })),
      ...['bondTotal', 'taxTotal', 'otherTotal'].map(k => row[k] || 0)];
    if (before ? canonical(prices(before)) !== canonical(prices(next))
      : [...next.labor.map(r => r.rate), ...next.materials.map(r => r.unitCost), ...next.equipment.map(r => r.rate), next.bondTotal, next.taxTotal, next.otherTotal].some(v => v)) fail('permission-denied', 'Ticket pricing requires separate project permission.');
  }
  return next;
}
function pHold() { fail('failed-precondition', 'This record is on hold.'); }
module.exports = { ACCESS_VERSION, PERMISSIONS, fail, id, json, canonical, fingerprint, active, permissions,
  requirePermission, grantPermissions, accessForChange, matchesDocumentProject, version, expectedVersion, signed, locked, assertEditable, clearSignatures,
  isSensitiveOrdinaryRecord, payrollRecord, ticketWork, approveTicketUpdate, safetyWork, publicSafety, canUseLegacyFieldForm };
