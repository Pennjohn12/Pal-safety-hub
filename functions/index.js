const admin = require('./firebase-admin-compat');
const { onCall, onRequest, HttpsError } = require('firebase-functions/v2/https');
const { housekeepingPromptGuidance } = require('./approved-safety-guidance');
const { onSchedule } = require('firebase-functions/v2/scheduler');
const { defineSecret } = require('firebase-functions/params');
const { Resend } = require('resend');
const { createEmailUsageAccounting } = require('./email-usage-accounting');
const twilio = require('twilio');
const crypto = require('crypto');
const {classifySmsSendFailure} = require('./sms-send-outcome-policy');
const QRCode = require('qrcode');
const projectRecordPolicy = require('./project-record-policy');
const { createProjectRecordService } = require('./project-record-service');
const { verifyProjectActor } = require('./project-record-auth');
const { createProjectCrewService } = require('./project-crew-service');
const { createEmployeeCertificationOwnerReader } = require('./employee-certification-owner');
const { selectCurrentCertifications, accepted: acceptedCertification, dateOnly: certificationDateOnly } = require('./employee-certification-renewal');
const {
  evaluateDailyAccessTransaction,
  normalizeDailyAccessSubmission,
  dailyAccessReceiptId
} = require('./public-capability-policy');
const {evaluateOfficeAuthority,normalizeUsPhone,renderSmsMessage}
  = require('./sms-trusted-preparation-policy');

admin.initializeApp();

const db = admin.firestore();
const projectRecords = createProjectRecordService({ db,
  timestamp: () => admin.firestore.FieldValue.serverTimestamp(), documentId: () => admin.firestore.FieldPath.documentId(),
  fromDate: date => admin.firestore.Timestamp.fromDate(date) });
async function projectRecordCall(request, operation) {
  try {
    const actor = await verifyProjectActor(request, admin.auth());
    return await projectRecords[operation](actor, request.data || {});
  } catch (error) {
    const codes = ['unauthenticated', 'permission-denied', 'invalid-argument', 'failed-precondition', 'aborted', 'already-exists', 'resource-exhausted'];
    if (codes.includes(error.code)) throw new HttpsError(error.code, error.message);
    throw new HttpsError('unavailable', 'The protected operation could not be confirmed. Reload before trying again.');
  }
}
exports.manageProjectRecordV1 = onCall({ region: 'us-central1', timeoutSeconds: 60, memory: '256MiB' }, request => projectRecordCall(request, 'mutate'));
exports.listProjectRecordsV1 = onCall({ region: 'us-central1', timeoutSeconds: 60, memory: '256MiB' }, request => projectRecordCall(request, 'list'));
exports.projectSignatureV1 = onCall({ region: 'us-central1', timeoutSeconds: 60, memory: '256MiB' }, request => projectRecordCall(request, 'signature'));
const projectCrew = createProjectCrewService({ db, records: projectRecords,
  timestamp: () => admin.firestore.FieldValue.serverTimestamp(), fromDate: date => admin.firestore.Timestamp.fromDate(date) });
async function projectCrewCall(request, operation) {
  try {
    if (operation === 'submit') return await projectCrew.submit(request.data);
    const actor = await verifyProjectActor(request, admin.auth());
    return await projectCrew[operation](actor, request.data || {});
  } catch (error) {
    if (['unauthenticated', 'permission-denied', 'invalid-argument', 'failed-precondition', 'aborted', 'already-exists', 'resource-exhausted', 'not-found'].includes(error.code)) throw new HttpsError(error.code, error.message);
    throw new HttpsError('unavailable', 'The crew operation could not be confirmed. Reload before trying again.');
  }
}
exports.listProjectCrewV1 = onCall({ region: 'us-central1', timeoutSeconds: 60, memory: '256MiB' }, request => projectCrewCall(request, 'list'));
const emailUsageAccounting = createEmailUsageAccounting({
  db, serverTimestamp: () => admin.firestore.FieldValue.serverTimestamp(),
  makeError: (code, message) => new HttpsError(code, message)
});
const resendApiKey = defineSecret('RESEND_API_KEY');
const openaiApiKey = defineSecret('OPENAI_API_KEY');
const twilioAccountSid = defineSecret('TWILIO_ACCOUNT_SID');
const twilioApiKeySid = defineSecret('TWILIO_API_KEY_SID');
const twilioApiKeySecret = defineSecret('TWILIO_API_KEY_SECRET');
const twilioAuthToken = defineSecret('TWILIO_AUTH_TOKEN');
const TWILIO_FROM_NUMBER = '+15164004507';
const TWILIO_STATUS_CALLBACK_URL = 'https://us-central1-pal-safety-hub.cloudfunctions.net/updateTextDeliveryStatus';

const BOOTSTRAP_ADMIN_EMAILS = new Set([
  'jvpanettiere@gmail.com',
  'jvpanettiere@outlook.com',
  'adilorenzo@palcorp.com',
  'jpanettiere@palcorp.com',
  'john.panettiere@palcorp.com',
  'pennj@palcorp.com'
]);

function cleanEmail(value) {
  return String(value || '').trim().toLowerCase();
}

function normalizeRecipients(value) {
  const list = Array.isArray(value) ? value : [value];
  return [...new Set(list.map(cleanEmail).filter(Boolean))].slice(0, 25);
}

function currentUsageId(date = new Date()) {
  return `pal-${date.getUTCFullYear()}-${String(date.getUTCMonth() + 1).padStart(2, '0')}`;
}

async function getUserProfile(uid) {
  if (!uid) return {};
  const snap = await db.collection('users').doc(uid).get();
  return snap.exists ? snap.data() || {} : {};
}

function profileDisabled(profile = {}) {
  const role = String(profile.role || '').trim().toLowerCase();
  const accessLevel = String(profile.accessLevel || '').trim().toLowerCase();
  return (Object.hasOwn(profile, 'disabled') && profile.disabled !== false)
    || role === 'disabled' || accessLevel === 'disabled'
    || (Object.hasOwn(profile, 'status') && profile.status !== 'active')
    || (Object.hasOwn(profile, 'accountState') && profile.accountState !== 'active');
}

function requireActiveProfile(profile = {}) {
  if (profileDisabled(profile)) {
    throw new HttpsError('permission-denied', 'This PAL account is disabled. Contact a PAL administrator.');
  }
  return profile;
}

async function requireVerifiedActiveProfile(auth, signInMessage = 'Sign in with a verified PAL account.') {
  if (!auth?.uid) throw new HttpsError('unauthenticated', signInMessage);
  if (auth.token?.email_verified !== true) {
    throw new HttpsError('failed-precondition', 'Verify the account email before continuing.');
  }
  const profile = await getUserProfile(auth.uid);
  if (!profile || Object.keys(profile).length === 0) {
    throw new HttpsError('permission-denied', 'This PAL account does not have an active access profile.');
  }
  return requireActiveProfile(profile);
}

async function assertOfficeAccess(auth) {
  const profile = await requireVerifiedActiveProfile(auth, 'Sign in before using PAL Office access.');
  try { return {...evaluateOfficeAuthority({auth,profile,bootstrapAdminEmails:BOOTSTRAP_ADMIN_EMAILS}),profile}; }
  catch { throw new HttpsError('permission-denied', 'Only office/admin can send app email.'); }
}

async function assertAiAccess(auth) {
  const profile = await requireVerifiedActiveProfile(auth, 'Sign in before generating a safety draft.');
  const email = cleanEmail(auth.token?.email);
  const role = String(profile.role || '').trim().toLowerCase();
  const accessLevel = String(profile.accessLevel || '').trim().toLowerCase();
  const permitted = BOOTSTRAP_ADMIN_EMAILS.has(email)
    || profile.admin === true
    || profile.isAdmin === true
    || ['admin', 'administrator', 'owner', 'office', 'project manager', 'project_manager',
      'foreman', 'supervisor', 'field'].includes(role)
    || ['admin', 'owner', 'office', 'foreman', 'supervisor', 'field'].includes(accessLevel);
  if (!permitted) {
    throw new HttpsError('permission-denied', 'Your account cannot generate project safety drafts.');
  }
  return { email, profile };
}

function cleanText(value, maxLength = 1200) {
  return String(value || '').replace(/\s+/g, ' ').trim().slice(0, maxLength);
}

async function recordIntegrationFailure(payload = {}) {
  await db.collection('integrationFailureLogs').add({
    service: cleanText(payload.service, 40) || 'unknown',
    feature: cleanText(payload.feature, 80) || 'unknown',
    code: cleanText(payload.code, 80),
    message: cleanText(payload.message, 300) || 'Provider request failed.',
    actorUid: cleanText(payload.actorUid, 160),
    actorEmail: cleanEmail(payload.actorEmail),
    createdAt: admin.firestore.FieldValue.serverTimestamp()
  });
}

async function getIntegrationHealthData() {
  const usageId = currentUsageId();
  const [usageSnap, settingsSnap, failuresSnap, smsSnap] = await Promise.all([
    db.collection('usage').doc(usageId).get(),
    db.collection('integrationSettings').doc('pal').get(),
    db.collection('integrationFailureLogs').orderBy('createdAt', 'desc').limit(12).get(),
    db.collection('integrationSmsLogs').orderBy('sentAt', 'desc').limit(12).get()
  ]);
  const usage = usageSnap.data() || {};
  const settings = settingsSnap.data() || {};
  const service = (key, used, configuredLimit, defaultLimit, warningPercent) => {
    const limit = Number(configuredLimit || defaultLimit);
    const safeLimit = Number.isFinite(limit) && limit > 0 ? limit : defaultLimit;
    const safeUsed = Math.max(0, Number(used || 0));
    const percent = Math.min(100, Math.round((safeUsed / safeLimit) * 100));
    return {
      key, used: safeUsed, limit: safeLimit, percent, warningPercent,
      state: safeUsed >= safeLimit ? 'limit' : (percent >= warningPercent ? 'warning' : 'healthy')
    };
  };
  return {
    usageId,
    services: [
      service('email', Number(usage.emailSent || 0) + Number(usage.emailReserved || 0), settings.emailMonthlyLimit || usage.emailMonthlyLimit, 3000, 80),
      service('sms', usage.smsSent, settings.smsMonthlyLimit || usage.smsMonthlyLimit, 1000, 75),
      service('ai', usage.aiGenerations, settings.aiMonthlyLimit || usage.aiMonthlyLimit, 500, 75)
    ],
    recentFailures: failuresSnap.docs.map(doc => {
      const row = doc.data() || {};
      return {
        id: doc.id, service: cleanText(row.service, 40), feature: cleanText(row.feature, 80),
        code: cleanText(row.code, 80), message: cleanText(row.message, 300),
        createdAt: row.createdAt?.toDate ? row.createdAt.toDate().toISOString() : ''
      };
    }),
    recentSms: smsSnap.docs.map(doc => {
      const row = doc.data() || {};
      return {
        id: doc.id,
        feature: cleanText(row.feature, 80),
        destinationLast4: cleanText(row.destinationLast4, 4),
        status: cleanText(row.status, 40),
        errorCode: cleanText(row.errorCode, 30),
        sentAt: row.sentAt?.toDate ? row.sentAt.toDate().toISOString() : ''
      };
    })
  };
}

function localDateInTimeZone(value, timeZone = 'America/New_York') {
  const parts = new Intl.DateTimeFormat('en-US', {
    timeZone, year: 'numeric', month: '2-digit', day: '2-digit'
  }).formatToParts(value ? new Date(value) : new Date());
  const part = type => parts.find(item => item.type === type)?.value || '';
  return `${part('year')}-${part('month')}-${part('day')}`;
}

function getResponseOutputText(result) {
  if (typeof result?.output_text === 'string' && result.output_text.trim()) {
    return result.output_text.trim();
  }
  return (Array.isArray(result?.output) ? result.output : [])
    .flatMap(item => Array.isArray(item?.content) ? item.content : [])
    .filter(item => item?.type === 'output_text' && typeof item.text === 'string')
    .map(item => item.text)
    .join('\n')
    .trim();
}

function isUsableSafetyDraft(draft) {
  return draft && typeof draft === 'object'
    && cleanText(draft.tasks_locations, 20).length >= 10
    && cleanText(draft.hazard1, 20).length >= 5
    && cleanText(draft.control1, 20).length >= 10
    && cleanText(draft.hazard2, 20).length >= 5
    && cleanText(draft.control2, 20).length >= 10;
}

const PAL_SAFETY_DRAFT_INSTRUCTIONS = `You draft PAL Environmental Services daily construction safety meetings for competent-foreman review.

FACT CONTROL
- Use only facts supplied by the user. Never invent tasks, locations, equipment, certifications, measurements, incidents, completed inspections, permits, regulations, OSHA citations, or site conditions.
- Connect every task to its stated floor, room, elevation, work zone, or other supplied location. If a location or critical condition is missing, say it must be confirmed before work instead of guessing.
- Do not state that a permit, inspection, training, fit test, rescue plan, competent person, or protective system exists unless the input says so. State it as a required verification when relevant.

OUTPUT STANDARD
- Select two distinct highest-priority hazards supported by the work plan. Hazard labels must identify the exposure, task, and location; avoid labels such as "be careful," "PPE," or "general safety."
- Each matching control must contain 4 to 6 concise, actionable sentences, normally 80 to 160 words total. Put controls in the order the crew should apply them: eliminate/substitute, isolate or engineer, plan/coordinate, inspect, use PPE, then stop work/escalate.
- Name who must act when useful: operator, foreman, fire watch, competent person, or crew. Include a pre-task condition check and a clear stop-work trigger.
- Do not claim PPE alone eliminates a hazard. Do not use generic filler or repeat the same control under both hazards.

PAL HIGH-RISK GUIDANCE (apply only when supported by the supplied work)
- Falls, harnesses, aerial lifts, scaffolds, edges, or openings: identify the actual fall exposure; require inspection before use; protect openings/edges; maintain required access and housekeeping; use only approved anchorage/designated lift tie-off points and compatible connectors when tie-off is required; keep lift gates closed and feet on the platform floor; never tie to rails, piping, conduit, or unapproved points; stop work if the anchor, equipment condition, rescue method, or required protection is unclear.
- Ladders: apply PAL's Ladder Last hierarchy when access equipment is discussed: scaffold first, mechanical lift second, podium ladder third, and A-frame ladder only after safer options are not feasible. Require the correct inspected ladder on firm level footing, three points of contact, no standing above the permitted step, no overreaching, and removal from service if damaged.
- Hot work, torching, welding, or grinding: verify authorization/permit requirements, isolate combustibles, control sparks and slag, provide the correct extinguisher, assign and maintain fire watch when required, protect nearby workers, inspect the area after work, and stop if fire protection or ventilation is inadequate.
- Spray-applied fireproofing, SOFP, chemicals, dust, or respiratory exposure: verify the product/SDS and exposure controls, isolate the work zone, use ventilation and dust/overspray control, protect skin and eyes, and use respiratory protection only under the employer's respiratory program with required medical clearance, fit testing, training, and correct filters/cartridges.
- Mechanical lifts or mobile equipment: require authorized operators, pre-use inspection, manufacturer limits, stable travel/work surfaces, overhead and crush-zone checks, barricades/spotters where needed, controlled movement, and removal from service for defects.
- Material handling: plan the route, keep it clear, assess weight/shape, use carts or mechanical assistance, team-lift awkward loads, keep hands out of pinch points, lift with the legs while keeping the load close, and stop if the load cannot be controlled.
- Electrical or temporary power: inspect cords/tools, use required GFCI protection, keep connections dry and protected, avoid damaged equipment and energized exposure, maintain clearance, and remove defective equipment from service.
${housekeepingPromptGuidance()}

Write professional field-ready text that is specific, thorough, and easy to read aloud. This is an editable draft; never imply that AI approval replaces review by PAL's competent foreman before the meeting, crew signatures, or work begins.`;

async function reserveAiGeneration() {
  const usageId = currentUsageId();
  const usageRef = db.collection('usage').doc(usageId);
  const settingsSnap = await db.collection('integrationSettings').doc('pal').get();
  const configuredLimit = Number(settingsSnap.data()?.aiMonthlyLimit || 500);
  const monthlyLimit = Number.isFinite(configuredLimit) && configuredLimit > 0 ? configuredLimit : 500;
  await db.runTransaction(async transaction => {
    const usageSnap = await transaction.get(usageRef);
    const used = Number(usageSnap.data()?.aiGenerations || 0);
    if (used >= monthlyLimit) {
      throw new HttpsError('resource-exhausted', 'Monthly AI generation limit reached.');
    }
    transaction.set(usageRef, {
      month: usageId,
      aiGenerations: used + 1,
      aiMonthlyLimit: monthlyLimit,
      updatedAt: admin.firestore.FieldValue.serverTimestamp()
    }, { merge: true });
  });
  return { usageId, monthlyLimit };
}

async function releaseAiGeneration(usageId) {
  const usageRef = db.collection('usage').doc(usageId);
  await db.runTransaction(async transaction => {
    const snap = await transaction.get(usageRef);
    const used = Number(snap.data()?.aiGenerations || 0);
    transaction.set(usageRef, {
      aiGenerations: Math.max(0, used - 1),
      updatedAt: admin.firestore.FieldValue.serverTimestamp()
    }, { merge: true });
  });
}

async function logEmailEvent(payload) {
  await db.collection('auditLogs').add({
    action: 'email.sent',
    createdAt: admin.firestore.FieldValue.serverTimestamp(),
    actorUid: payload.actorUid || '',
    actorEmail: payload.actorEmail || '',
    feature: payload.feature || 'manual',
    recipientCount: payload.recipientCount || 0,
    subject: payload.subject || '',
    provider: 'resend',
    providerId: payload.providerId || '',
    usageId: payload.usageId || ''
  });
}

async function reserveSmsMessage() {
  const usageId = currentUsageId();
  const usageRef = db.collection('usage').doc(usageId);
  const settingsSnap = await db.collection('integrationSettings').doc('pal').get();
  const configuredLimit = Number(settingsSnap.data()?.smsMonthlyLimit || 1000);
  const monthlyLimit = Number.isFinite(configuredLimit) && configuredLimit > 0 ? configuredLimit : 1000;
  await db.runTransaction(async transaction => {
    const usageSnap = await transaction.get(usageRef);
    const used = Number(usageSnap.data()?.smsSent || 0);
    if (used >= monthlyLimit) {
      throw new HttpsError('resource-exhausted', 'Monthly text-message limit reached.');
    }
    transaction.set(usageRef, {
      month: usageId,
      smsSent: used + 1,
      smsMonthlyLimit: monthlyLimit,
      updatedAt: admin.firestore.FieldValue.serverTimestamp()
    }, { merge: true });
  });
  return { usageId, monthlyLimit };
}

async function releaseSmsMessage(usageId) {
  const usageRef = db.collection('usage').doc(usageId);
  await db.runTransaction(async transaction => {
    const snap = await transaction.get(usageRef);
    const used = Number(snap.data()?.smsSent || 0);
    transaction.set(usageRef, {
      smsSent: Math.max(0, used - 1),
      updatedAt: admin.firestore.FieldValue.serverTimestamp()
    }, { merge: true });
  });
}

function isArchivedRecord(item = {}) {
  return item.archived === true
    || item.deleted === true
    || String(item.status || '').toLowerCase() === 'archived';
}

function buildScheduledCertWatch(employees, reportDate) {
  const reportTime = Date.parse(`${reportDate}T00:00:00Z`);
  const warnings = [];
  employees.filter(employee => !isArchivedRecord(employee)).forEach(employee => {
    const certifications = Array.isArray(employee.certifications) ? employee.certifications : [];
    selectCurrentCertifications(certifications, reportDate).forEach(cert => {
      const expirationDate = cleanText(cert.expirationDate, 20);
      if (!certificationDateOnly(expirationDate)) return;
      const days = Math.round((Date.parse(`${expirationDate}T00:00:00Z`) - reportTime) / 86400000);
      if (days > 30) return;
      warnings.push({
        employeeName: cleanText(employee.name, 160) || 'Unnamed Employee',
        certTitle: cleanText(cert.title || cert.type, 160) || 'Certification',
        expirationDate,
        days
      });
    });
  });
  warnings.sort((a, b) => a.days - b.days || a.employeeName.localeCompare(b.employeeName));
  const expired = warnings.filter(item => item.days < 0);
  const soon = warnings.filter(item => item.days >= 0);
  const lines = [
    'PAL Certification Watch - Weekly Update', '',
    `Expired certifications: ${expired.length}`,
    `Expiring within 30 days: ${soon.length}`, ''
  ];
  if (!warnings.length) {
    lines.push('No expired certifications or certifications expiring within 30 days were found.');
  } else {
    lines.push('Please review the workers below and follow up with the supervisor/foreman before these employees continue work that requires the listed certification.', '');
    expired.forEach(item => lines.push(`EXPIRED - ${item.employeeName} - ${item.certTitle} - expired ${item.expirationDate}`));
    if (expired.length && soon.length) lines.push('');
    soon.forEach(item => lines.push(`30 DAY NOTICE - ${item.employeeName} - ${item.certTitle} - expires ${item.expirationDate} (${item.days} day${item.days === 1 ? '' : 's'} left)`));
  }
  lines.push('', 'Generated automatically from PAL Safety Hub. Office should verify records before forwarding.');
  return { text: lines.join('\n'), expiredCount: expired.length, soonCount: soon.length };
}

exports.sendAppEmail = onCall({
  region: 'us-central1',
  invoker: 'public',
  secrets: [resendApiKey],
  enforceAppCheck: false
}, async request => {
  const access = await assertOfficeAccess(request.auth);
  const recipients = normalizeRecipients(request.data?.to);
  const subject = String(request.data?.subject || '').trim().slice(0, 160);
  const html = String(request.data?.html || '').trim();
  const text = String(request.data?.text || '').trim();
  const feature = String(request.data?.feature || 'manual').trim().slice(0, 80);

  if (!recipients.length) {
    throw new HttpsError('invalid-argument', 'At least one recipient is required.');
  }
  if (!subject) {
    throw new HttpsError('invalid-argument', 'Email subject is required.');
  }
  if (!html && !text) {
    throw new HttpsError('invalid-argument', 'Email body is required.');
  }

  const resend = new Resend(resendApiKey.value());
  const from = process.env.RESEND_FROM_EMAIL || 'PAL Safety Hub <notifications@jobsiteresources.com>';
  const replyTo = process.env.RESEND_REPLY_TO || access.email || undefined;

  let result, usageId;
  try {
    ({ result, usageId } = await emailUsageAccounting.send({
      usageId: currentUsageId(), recipientCount: recipients.length,
      dispatch: () => resend.emails.send({
        from,
        to: recipients,
        subject,
        html: html || undefined,
        text: text || undefined,
        replyTo
      })
    }));
  } catch (error) {
    await recordIntegrationFailure({
      service: 'email', feature, code: error?.code, message: error?.message,
      actorUid: request.auth.uid, actorEmail: access.email
    }).catch(logError => console.error('Email failure logging failed', logError));
    throw error;
  }

  await db.collection('integrationEmailLogs').add({
    provider: 'resend',
    providerId: result.data?.id || '',
    feature,
    to: recipients,
    subject,
    sentByUid: request.auth.uid,
    sentByEmail: access.email,
    usageId,
    sentAt: admin.firestore.FieldValue.serverTimestamp()
  });

  await logEmailEvent({
    actorUid: request.auth.uid,
    actorEmail: access.email,
    feature,
    recipientCount: recipients.length,
    subject,
    providerId: result.data?.id || '',
    usageId
  });

  return {
    ok: true,
    providerId: result.data?.id || '',
    recipientCount: recipients.length,
    usageId
  };
});

exports.getIntegrationHealth = onCall({
  region: 'us-central1',
  invoker: 'public',
  enforceAppCheck: false,
  timeoutSeconds: 30,
  memory: '256MiB'
}, async request => {
  const access = await assertOfficeAccess(request.auth);
  if (!access.adminAccess) {
    throw new HttpsError('permission-denied', 'Only administrators can view integration health.');
  }
  return { ok: true, ...(await getIntegrationHealthData()) };
});

exports.sendAppText = onCall({
  region: 'us-central1',
  invoker: 'public',
  secrets: [twilioAccountSid, twilioApiKeySid, twilioApiKeySecret],
  enforceAppCheck: false,
  timeoutSeconds: 30,
  memory: '256MiB'
}, async request => {
  const access = await assertOfficeAccess(request.auth);
  const feature = cleanText(request.data?.feature, 80);
  if (!['new-hire-intake', 'orientation-only'].includes(feature)) {
    throw new HttpsError('invalid-argument', 'This text-message type is not supported.');
  }

  let to, rendered;
  try { to = normalizeUsPhone(request.data?.to); }
  catch { throw new HttpsError('invalid-argument', 'Enter a valid 10-digit U.S. mobile number.'); }
  try { rendered = renderSmsMessage({feature,intakeUrl:request.data?.intakeUrl,
    employeeName:request.data?.employeeName,projectName:request.data?.projectName}); }
  catch { throw new HttpsError('invalid-argument', 'The intake link is invalid. Save the request again and retry.'); }
  const {intakeUrl,employeeName,projectName,messageBody:body} = rendered;
  const usage = await reserveSmsMessage();
  const smsLogRef = db.collection('integrationSmsLogs').doc();
  const callbackToken = crypto.randomBytes(32).toString('hex');
  const callbackTokenHash = crypto.createHash('sha256').update(callbackToken).digest('hex');
  let providerDispatchStarted = false;
  let definitiveProviderRejection = false;
  let acceptedProviderResponse = null;

  try {
    await smsLogRef.set({
      provider: 'twilio', providerId: '', providerAccountSid: twilioAccountSid.value(), feature,
      destinationLast4: to.slice(-4),
      intakeId: cleanText(request.data?.intakeId, 160), projectName,
      sentByUid: request.auth.uid, sentByEmail: access.email,
      usageId: usage.usageId, status: 'submitting', callbackTokenHash,
      sentAt: admin.firestore.FieldValue.serverTimestamp(),
      updatedAt: admin.firestore.FieldValue.serverTimestamp()
    });
    const statusCallback = new URL(TWILIO_STATUS_CALLBACK_URL);
    statusCallback.searchParams.set('logId', smsLogRef.id);
    statusCallback.searchParams.set('token', callbackToken);
    const form = new URLSearchParams({
      To: to, From: TWILIO_FROM_NUMBER, Body: body,
      StatusCallback: statusCallback.toString()
    });
    const credentials = Buffer.from(`${twilioApiKeySid.value()}:${twilioApiKeySecret.value()}`).toString('base64');
    providerDispatchStarted = true;
    const response = await fetch(`https://api.twilio.com/2010-04-01/Accounts/${twilioAccountSid.value()}/Messages.json`, {
      method: 'POST',
      headers: {
        Authorization: `Basic ${credentials}`,
        'Content-Type': 'application/x-www-form-urlencoded'
      },
      body: form.toString()
    });
    const result = await response.json().catch(() => ({}));
    if (!response.ok) {
      definitiveProviderRejection = true;
      const approvalPending = [30034, 30044, 21610].includes(Number(result?.code));
      throw new HttpsError(
        approvalPending ? 'failed-precondition' : 'internal',
        approvalPending
          ? 'Twilio carrier approval is still pending. Use Copy Text Message until approval is complete.'
          : 'The text could not be delivered. Check the phone number and try again.'
      );
    }
    if (typeof result?.sid !== 'string' || !/^SM[0-9a-f]{32}$/i.test(result.sid)) {
      throw new HttpsError('unavailable', 'Twilio may have accepted the text, but we could not confirm it. Check the SMS log before retrying.');
    }
    const allowedProviderStatuses = new Set(['accepted', 'scheduled', 'queued', 'sending', 'sent']);
    const providerStatus = allowedProviderStatuses.has(String(result.status || '').toLowerCase())
      ? String(result.status).toLowerCase() : 'queued';
    acceptedProviderResponse = {sid: result.sid, status: providerStatus};

    await db.runTransaction(async transaction => {
      const currentSnap = await transaction.get(smsLogRef);
      const currentStatus = String(currentSnap.data()?.status || '');
      const terminal = ['delivered', 'undelivered', 'failed'].includes(currentStatus);
      transaction.set(smsLogRef, {
        providerId: acceptedProviderResponse.sid,
        ...(terminal ? {} : { status: acceptedProviderResponse.status }),
        updatedAt: admin.firestore.FieldValue.serverTimestamp()
      }, { merge: true });
    });
    await db.collection('auditLogs').add({
      action: 'text.sent', createdAt: admin.firestore.FieldValue.serverTimestamp(),
      actorUid: request.auth.uid, actorEmail: access.email, feature,
      recipientCount: 1, provider: 'twilio', providerId: acceptedProviderResponse.sid,
      usageId: usage.usageId
    });
    return {
      ok: true, providerId: acceptedProviderResponse.sid, status: acceptedProviderResponse.status,
      logId: smsLogRef.id, usageId: usage.usageId
    };
  } catch (error) {
    const outcome = classifySmsSendFailure({
      dispatchStarted: providerDispatchStarted,
      definitiveProviderRejection,
      acceptedProviderResponse: Boolean(acceptedProviderResponse)
    });
    if (outcome === 'accepted') {
      const accepted = acceptedProviderResponse;
      await db.runTransaction(async transaction => {
        const currentSnap = await transaction.get(smsLogRef);
        const currentStatus = String(currentSnap.data()?.status || '');
        const terminal = ['delivered', 'undelivered', 'failed'].includes(currentStatus);
        transaction.set(smsLogRef, {
          providerId: accepted.sid,
          ...(terminal ? {} : {status: accepted.status}),
          postAcceptancePersistenceWarning: true,
          updatedAt: admin.firestore.FieldValue.serverTimestamp()
        }, {merge: true});
      }).catch(() => null);
      console.error('SMS accepted; post-acceptance recording needs review', {
        code: 'POST_ACCEPTANCE_PERSISTENCE', logId: smsLogRef.id
      });
      return {
        ok: true, providerId: accepted.sid, status: accepted.status,
        logId: smsLogRef.id, usageId: usage.usageId, deliveryConfirmationPending: true
      };
    }
    if (outcome === 'ambiguous') {
      const callbackEvidence = await db.runTransaction(async transaction => {
        const currentSnap = await transaction.get(smsLogRef);
        const currentData = currentSnap.data() || {};
        const currentStatus = String(currentData.status || '');
        const providerId = cleanText(currentData.providerId, 80);
        const observed = Boolean(providerId) || currentStatus !== 'submitting';
        const terminal = ['delivered', 'undelivered', 'failed'].includes(currentStatus);
        transaction.set(smsLogRef, {
          ...(observed ? {} : {status: 'unknown', outcomeUnknown: true,
            failureMessage: 'Provider acceptance could not be confirmed. Check delivery status before retrying.'}),
          updatedAt: admin.firestore.FieldValue.serverTimestamp()
        }, {merge: true});
        return {observed, providerId, status: currentStatus, terminal};
      }).catch(() => ({observed: false, providerId: '', status: '', terminal: false}));
      if (callbackEvidence.observed) {
        return {
          ok: true, providerId: callbackEvidence.providerId,
          status: callbackEvidence.status, logId: smsLogRef.id,
          usageId: usage.usageId, deliveryConfirmationPending: !callbackEvidence.terminal
        };
      }
      console.error('SMS provider outcome is unknown; do not retry automatically', {
        code: 'OUTCOME_UNKNOWN', logId: smsLogRef.id
      });
      throw new HttpsError('unavailable', 'We could not confirm whether Twilio accepted the text. Check the SMS log before retrying.');
    }

    // Only errors before dispatch or an explicit non-2xx provider rejection
    // may be marked failed and refunded.
    await smsLogRef.set({
      status: 'failed', failureMessage: 'Text send was rejected before provider acceptance.',
      updatedAt: admin.firestore.FieldValue.serverTimestamp()
    }, { merge: true }).catch(() => console.error('SMS failure status could not be saved', {logId: smsLogRef.id}));
    await releaseSmsMessage(usage.usageId).catch(() => console.error('SMS usage refund failed', {usageId: usage.usageId}));
    await recordIntegrationFailure({
      service: 'sms', feature, code: error?.code || 'SMS_SEND_REJECTED', message: 'SMS provider rejected the request or dispatch did not begin.',
      actorUid: request.auth.uid, actorEmail: access.email
    }).catch(() => console.error('SMS failure reporting could not be saved', {logId: smsLogRef.id}));
    if (error instanceof HttpsError) throw error;
    console.error('Text send failed before acceptance was confirmed', {code: error?.code || 'SMS_SEND_FAILED'});
    throw new HttpsError('internal', 'The text could not be sent. Try again shortly.');
  }
});

// Project membership and an approved employee identity are independent. Never
// use the first email match or a legacy accountUid to open a personnel record.
async function readLinkedEmployeeCard(actor) {
  const readOwner = createEmployeeCertificationOwnerReader({ db, authApi: admin.auth() });
  try {
    return await db.runTransaction(async tx => {
      const { employee, facts } = await readOwner(tx, actor.uid);
      if (facts.auth.email !== cleanEmail(actor.email)) return null;
      const { intakeId } = facts.link;
      let orientation = null;
      if (intakeId) {
        // Use only the exact intake validated in this same transaction.
        const snap = await tx.get(db.doc('newHireIntakes/' + intakeId));
        const row = snap.exists && snap.data();
        if (!row || row.id !== intakeId || row.emailCanonical !== facts.auth.email) return null;
        orientation = {
          id: intakeId,
          status: cleanText(row.status || row.orientationStatus || 'assigned', 40),
          completed: Boolean(row.orientationComplete || row.orientationCompleted || row.completedAt
            || String(row.status || '').toLowerCase() === 'complete')
        };
      }
      return { employee, orientation };
    }, { readOnly: true });
  } catch {
    // Missing, stale, ambiguous or unreadable links expose no personnel data.
    return null;
  }
}

exports.getMyEmployeeCenter = onCall({
  region: 'us-east1',
  invoker: 'public',
  enforceAppCheck: false,
  timeoutSeconds: 30,
  memory: '256MiB'
}, async request => {
  if (!request.auth?.uid) throw new HttpsError('unauthenticated', 'Sign in to open My PAL.');
  const uid = request.auth.uid;
  const email = cleanEmail(request.auth.token?.email);
  const profile = await requireVerifiedActiveProfile(request.auth, 'Sign in to open My PAL.');
  const actor = await verifyProjectActor({ auth: request.auth }, admin.auth());
  projectRecordPolicy.active(profile, uid);
  const projectSnapshots = await db.collection('projects').where('approvedMemberUids', 'array-contains', uid).limit(50).get();
  const projects = projectSnapshots.docs.map(doc => ({ ...doc.data(), id: doc.id }))
    .filter(project => projectRecordPolicy.permissions(project, uid).includes('formsRead'));
  const history = [];
  for (const project of projects.slice(0, 20)) {
    const page = await projectRecords.list(actor, { projectId: project.id, kind: 'fieldForms' });
    history.push(...page.rows.filter(row => row.submittedByUid === uid
      && (!Object.hasOwn(row, 'submittedBy') || row.submittedBy === uid)
      && (!Object.hasOwn(row, 'projectId') || row.projectId === project.id)
      && typeof row.id === 'string' && /^[A-Za-z0-9:_-]{1,128}$/.test(row.id)));
  }

  history.sort((a, b) => String(b.submittedAt).localeCompare(String(a.submittedAt)));
  const card = await readLinkedEmployeeCard(actor);
  const employee = card?.employee;
  // Display existing certificate summaries only. Never send a stored download
  // link or issue access to a renewal through the ordinary project endpoint.
  const certifications = (Array.isArray(employee?.certifications) ? employee.certifications : [])
    .filter(cert => cert && cert.renewalVersion === undefined && cert.submissionId === undefined);
  const currentCertifications = new Set(selectCurrentCertifications(certifications, localDateInTimeZone()));
  return {
    ok: true, employeeRecordsAvailable: !!card,
    profile: {
      name: cleanText(employee?.name || profile.name || request.auth.token?.name || email, 120),
      email, phone: cleanText(employee?.phone || profile.phone, 40),
      trade: cleanText(employee?.trade || profile.trade, 80),
      unionLocal: cleanText(employee?.unionLocal || employee?.local || profile.unionLocal, 80),
      sinceYear: cleanText(employee?.sinceYear || profile.sinceYear, 12), employeeId: employee?.id || ''
    },
    // No employee renewal transport is advertised until its protected grant,
    // scanner and transactional review integration is qualified.
    certificationUpload: { available: false, reason: 'Secure employee certificate uploads are not available yet. Contact PAL Office.' },
    certificationHistoryTruncated: certifications.length > 50,
    certifications: [...currentCertifications, ...certifications.filter(cert => !currentCertifications.has(cert))].slice(0, 50).map(cert => ({
      current: currentCertifications.has(cert),
      reviewStatus: acceptedCertification(cert) ? 'approved' : 'unavailable',
      title: cleanText(cert.title || cert.type || cert.name || 'Certification', 120),
      expirationDate: cleanText(cert.expirationDate || cert.expires || '', 40)
    })),
    projects: projects.map(project => ({ id: project.id, name: cleanText(project.name, 120), jobNumber: cleanText(project.jobNumber, 50), location: cleanText(project.location, 160) })),
    history: history.slice(0, 30),
    orientation: card?.orientation || null
  };
});

exports.submitEmployeeFieldForm = onCall({
  region: 'us-east1',
  invoker: 'public',
  enforceAppCheck: false,
  timeoutSeconds: 30,
  memory: '256MiB'
}, async request => {
  if (!request.auth?.uid) throw new HttpsError('unauthenticated', 'Sign in before submitting a PAL form.');
  await requireVerifiedActiveProfile(request.auth, 'Sign in before submitting a PAL form.');
  const allowedForms = new Set(['harness-checklist','scissor-lift-inspection','scaffold-checklist','incident-report','decon-setup-checklist','ppe-inspection-checklist','respirator-checklist','demolition-safety-checklist']);
  const formKey = cleanText(request.data?.formKey, 100);
  if (!allowedForms.has(formKey)) throw new HttpsError('invalid-argument', 'This form is not available for employee submission.');
  const projectId = request.data?.projectId ?? '';
  const projectName = request.data?.projectName ?? '', jobNumber = request.data?.jobNumber ?? '';
  if (typeof projectId !== 'string' || (projectId && !/^[A-Za-z0-9:_-]{1,128}$/.test(projectId))
      || typeof projectName !== 'string' || typeof jobNumber !== 'string'
      || projectName.length > 160 || jobNumber.length > 80 || (!projectId && !projectName.trim() && !jobNumber.trim())) {
    throw new HttpsError('invalid-argument', 'Enter the project name or PAL job number.');
  }
  const rawDocument = request.data?.documentData;
  if (!rawDocument || typeof rawDocument !== 'object' || Array.isArray(rawDocument)) throw new HttpsError('invalid-argument', 'The form data is missing.');
  const serialized = JSON.stringify(rawDocument);
  if (serialized.length > 150000) throw new HttpsError('invalid-argument', 'This form is too large to submit.');
  const documentData = JSON.parse(serialized);
  const actor = await verifyProjectActor(request, admin.auth());
  // Legacy clients send the visible name/job number. Never pick the first
  // global result or assume a truncated list is unambiguous.
  const projects = db.collection('projects');
  const docs = projectId ? [await projects.doc(projectId).get()]
    : (await projects.where('approvedMemberUids', 'array-contains', actor.uid).limit(201).get()).docs;
  const matches = docs.length > 200 ? [] : docs.filter(doc => doc.exists
    && projectRecordPolicy.permissions(doc.data(), actor.uid).length > 0
    && projectRecordPolicy.matchesDocumentProject(doc.data(), doc.id, {projectId, projectName, jobNumber}));
  if (matches.length !== 1) throw new HttpsError('not-found', 'No PAL project matched that project name or job number. Check the assigned project.');
  const [projectDoc] = matches, project = projectDoc.data();
  const destination = {projectId:projectDoc.id, projectName:project.name || '', jobNumber:project.jobNumber || ''};
  const title = cleanText(request.data?.formTitle, 160) || 'PAL Safety Document';
  const requestId = typeof request.data.requestId === 'string' ? request.data.requestId : crypto.randomBytes(16).toString('hex');
  const result = await projectRecords.mutate(actor, { action: 'save', kind: 'fieldForms', projectId: projectDoc.id,
    recordId: 'employee_' + requestId, requestId, expectedVersion: 0,
    record: { ...destination, formTitle: title, formKey, sourcePageId: formKey, documentData, localSubmittedAt: new Date().toISOString() } });
  return { ok: true, id: result.id, projectId: projectDoc.id, projectName:cleanText(project.name,160), jobNumber:cleanText(project.jobNumber,80) };
});

exports.updateTextDeliveryStatus = onRequest({
  region: 'us-central1',
  invoker: 'public',
  secrets: [twilioAccountSid, twilioAuthToken],
  timeoutSeconds: 15,
  memory: '256MiB'
}, async (request, response) => {
  if (request.method !== 'POST') {
    response.status(405).send('Method not allowed');
    return;
  }
  const {parseCallbackInput, tokenMatches} = require('./sms-delivery-callback-policy');
  const callback = parseCallbackInput({
    query: request.query,
    body: request.body,
    signature: request.get('X-Twilio-Signature'),
    expectedAccountSid: twilioAccountSid.value(),
    callbackBaseUrl: TWILIO_STATUS_CALLBACK_URL
  });
  if (!callback || !twilio.validateRequest(
    twilioAuthToken.value(), callback.signature, callback.url, callback.params
  )) {
    response.status(403).send('Invalid callback');
    return;
  }
  const {logId, token, status, errorCode, messageSid: providerId} = callback;
  const logRef = db.collection('integrationSmsLogs').doc(logId);
  const snap = await logRef.get();
  if (!snap.exists || snap.data()?.providerAccountSid !== callback.accountSid
      || !tokenMatches(snap.data()?.callbackTokenHash, token)) {
    response.status(403).send('Invalid callback');
    return;
  }
  const savedProviderId = cleanText(snap.data()?.providerId, 80);
  if (savedProviderId && savedProviderId !== providerId) {
    response.status(403).send('Message mismatch');
    return;
  }
  await db.runTransaction(async transaction => {
    const currentSnap = await transaction.get(logRef);
    const currentStatus = String(currentSnap.data()?.status || '');
    if (['delivered', 'undelivered', 'failed'].includes(currentStatus) && currentStatus !== status) return;
    transaction.set(logRef, {
      status, providerId: providerId || savedProviderId, errorCode,
      ...(status === 'delivered' ? { deliveredAt: admin.firestore.FieldValue.serverTimestamp() } : {}),
      updatedAt: admin.firestore.FieldValue.serverTimestamp()
    }, { merge: true });
  });
  if (['undelivered', 'failed'].includes(status)) {
    await recordIntegrationFailure({
      service: 'sms', feature: snap.data()?.feature || 'text-delivery',
      code: errorCode || status,
      message: `Twilio reported ${status} for a text ending in ${String(snap.data()?.to || '').replace(/\D/g, '').slice(-4)}.`
    }).catch(error => console.error('SMS delivery failure logging failed', error));
  }
  response.status(204).send();
});

exports.generateSafetyDraft = onCall({
  region: 'us-central1',
  invoker: 'public',
  secrets: [openaiApiKey],
  enforceAppCheck: false,
  timeoutSeconds: 60,
  memory: '256MiB'
}, async request => {
  const access = await assertAiAccess(request.auth);
  const input = {
    projectName: cleanText(request.data?.projectName, 160),
    jobNumber: cleanText(request.data?.jobNumber, 80),
    date: cleanText(request.data?.date, 20),
    foreman: cleanText(request.data?.foreman, 120),
    workAreas: cleanText(request.data?.areas),
    equipment: cleanText(request.data?.equipment, 700),
    conditions: cleanText(request.data?.conditions, 700),
    safetyFocus: cleanText(request.data?.focus, 700),
    workPlan: cleanText(request.data?.notes, 2400)
  };
  if (!input.projectName || (!input.workAreas && !input.workPlan)) {
    throw new HttpsError('invalid-argument', 'Select a project and enter the work areas or work plan.');
  }

  const usage = await reserveAiGeneration();
  try {
    const response = await fetch('https://api.openai.com/v1/responses', {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${openaiApiKey.value()}`,
        'Content-Type': 'application/json'
      },
      body: JSON.stringify({
        model: 'gpt-5.4-mini',
        instructions: PAL_SAFETY_DRAFT_INSTRUCTIONS,
        input: `Create the safety meeting draft from this project information:\n${JSON.stringify(input)}`,
        text: {
          format: {
            type: 'json_schema',
            name: 'pal_daily_safety_draft',
            strict: true,
            schema: {
              type: 'object',
              additionalProperties: false,
              properties: {
                project_name: { type: 'string' }, date: { type: 'string' }, trade: { type: 'string' },
                foreman: { type: 'string' },
                tasks_locations: { type: 'string', description: 'Specific task-to-location plan using only supplied facts.' },
                items_discussed: { type: 'string', description: 'Short meeting agenda covering the planned work, coordination, and required pre-task verification.' },
                hazard1: { type: 'string', description: 'Highest-priority supported exposure tied to its task and location.' },
                control1: { type: 'string', description: 'Four to six ordered, concrete actions controlling hazard 1, including a stop-work trigger.' },
                hazard2: { type: 'string', description: 'Second distinct supported exposure tied to its task and location.' },
                control2: { type: 'string', description: 'Four to six ordered, concrete actions controlling hazard 2, including a stop-work trigger.' },
                inspection_hazards: { type: 'string', description: 'Additional changing-condition checks and escalation instructions; do not invent inspection results.' }
              },
              required: ['project_name', 'date', 'trade', 'foreman', 'tasks_locations',
                'items_discussed', 'hazard1', 'control1', 'hazard2', 'control2', 'inspection_hazards']
            }
          }
        }
      })
    });
    const result = await response.json();
    if (!response.ok) {
      console.error('OpenAI request failed', response.status, result?.error?.code || result?.error?.message);
      throw new Error('OpenAI request failed.');
    }
    const outputText = getResponseOutputText(result);
    if (!outputText) {
      console.error('OpenAI returned no text output', result?.status || 'unknown');
      throw new Error('OpenAI returned no text output.');
    }
    const draft = JSON.parse(outputText);
    if (!isUsableSafetyDraft(draft)) {
      console.error('OpenAI returned an incomplete safety draft');
      throw new Error('OpenAI returned an incomplete safety draft.');
    }
    await db.collection('integrationAiLogs').add({
      feature: 'daily-safety-draft', model: 'gpt-5.4-mini', projectName: input.projectName,
      promptVersion: 'pal-safety-v3-housekeeping',
      actorUid: request.auth.uid, actorEmail: access.email, usageId: usage.usageId,
      inputTokens: Number(result.usage?.input_tokens || 0),
      outputTokens: Number(result.usage?.output_tokens || 0),
      createdAt: admin.firestore.FieldValue.serverTimestamp()
    });
    return { ok: true, draft, usageId: usage.usageId };
  } catch (error) {
    await releaseAiGeneration(usage.usageId).catch(refundError => console.error('AI usage refund failed', refundError));
    await recordIntegrationFailure({
      service: 'ai', feature: 'daily-safety-draft', code: error?.code, message: error?.message,
      actorUid: request.auth.uid, actorEmail: access.email
    }).catch(logError => console.error('AI failure logging failed', logError));
    console.error('Safety draft generation failed', error);
    throw new HttpsError('internal', 'The AI draft could not be generated. Try again shortly.');
  }
});

exports.sendWeeklyCertWatch = onSchedule({
  region: 'us-central1',
  schedule: '0 9 * * 1',
  timeZone: 'America/New_York',
  secrets: [resendApiKey],
  retryCount: 0,
  timeoutSeconds: 60,
  memory: '256MiB'
}, async event => {
  const localDate = localDateInTimeZone(event.scheduleTime);
  const settingsSnap = await db.collection('integrationSettings').doc('pal').get();
  const recipients = normalizeRecipients(settingsSnap.data()?.certWatchRecipients || ['rblake@palcorp.com']);
  if (!recipients.length) {
    console.warn('Weekly certification watch skipped because no recipients are configured.');
    return;
  }

  const runId = `cert-watch-weekly-${localDate}`;
  const runRef = db.collection('automationRuns').doc(runId);
  let claimed = false;
  await db.runTransaction(async transaction => {
    const run = await transaction.get(runRef);
    if (run.exists) return;
    transaction.create(runRef, {
      type: 'certification-watch-weekly', status: 'sending',
      scheduledFor: event.scheduleTime || '', recipients,
      createdAt: admin.firestore.FieldValue.serverTimestamp()
    });
    claimed = true;
  });
  if (!claimed) return;

  try {
    const employeeSnap = await db.collection('employees').get();
    const report = buildScheduledCertWatch(employeeSnap.docs.map(doc => ({ id: doc.id, ...doc.data() })), localDate);
    const resend = new Resend(resendApiKey.value());
    const { result, usageId } = await emailUsageAccounting.send({
      usageId: currentUsageId(), recipientCount: recipients.length,
      dispatch: () => resend.emails.send({
        from: process.env.RESEND_FROM_EMAIL || 'PAL Safety Hub <notifications@jobsiteresources.com>',
        to: recipients,
        subject: 'PAL Certification Watch - Expired and 30-Day Certs',
        text: report.text
      })
    });
    await db.collection('integrationEmailLogs').add({
      provider: 'resend', providerId: result.data?.id || '', feature: 'certification-watch-weekly',
      to: recipients, subject: 'PAL Certification Watch - Expired and 30-Day Certs',
      sentByUid: 'system', sentByEmail: 'automation@jobsiteresources.com', usageId,
      sentAt: admin.firestore.FieldValue.serverTimestamp()
    });
    await runRef.set({
      status: 'sent', providerId: result.data?.id || '', expiredCount: report.expiredCount,
      soonCount: report.soonCount, sentAt: admin.firestore.FieldValue.serverTimestamp()
    }, { merge: true });
    await logEmailEvent({
      actorUid: 'system', actorEmail: 'automation@jobsiteresources.com',
      feature: 'certification-watch-weekly', recipientCount: recipients.length,
      subject: 'PAL Certification Watch - Expired and 30-Day Certs',
      providerId: result.data?.id || '', usageId
    });
  } catch (error) {
    await recordIntegrationFailure({
      service: 'email', feature: 'certification-watch-weekly',
      code: error?.code, message: error?.message,
      actorUid: 'system', actorEmail: 'automation@jobsiteresources.com'
    }).catch(logError => console.error('Weekly certification failure logging failed', logError));
    await runRef.set({
      status: 'failed', error: cleanText(error?.message, 300),
      failedAt: admin.firestore.FieldValue.serverTimestamp()
    }, { merge: true });
    console.error('Weekly certification watch failed', error);
    throw error;
  }
});

exports.monitorIntegrationHealth = onSchedule({
  region: 'us-central1',
  schedule: '0 8 * * *',
  timeZone: 'America/New_York',
  secrets: [resendApiKey],
  retryCount: 0,
  timeoutSeconds: 60,
  memory: '256MiB'
}, async event => {
  const health = await getIntegrationHealthData();
  const since = Date.now() - 24 * 60 * 60 * 1000;
  const failures = health.recentFailures.filter(item => item.createdAt && Date.parse(item.createdAt) >= since);
  const warnings = health.services.filter(item => item.state !== 'healthy');
  if (!failures.length && !warnings.length) return;

  const localDate = localDateInTimeZone(event.scheduleTime);
  const runRef = db.collection('automationRuns').doc(`integration-health-alert-${localDate}`);
  let claimed = false;
  await db.runTransaction(async transaction => {
    const run = await transaction.get(runRef);
    if (run.exists) return;
    transaction.create(runRef, {
      type: 'integration-health-alert', status: 'sending',
      usageId: health.usageId, warningCount: warnings.length, failureCount: failures.length,
      createdAt: admin.firestore.FieldValue.serverTimestamp()
    });
    claimed = true;
  });
  if (!claimed) return;

  const settingsSnap = await db.collection('integrationSettings').doc('pal').get();
  const recipients = normalizeRecipients(settingsSnap.data()?.ownerAlertRecipients || ['jvpanettiere@gmail.com']);
  if (!recipients.length) {
    await runRef.set({ status: 'skipped', reason: 'No owner alert recipients configured.' }, { merge: true });
    return;
  }

  const serviceLabel = { email: 'Email', sms: 'Text messaging', ai: 'AI generation' };
  const lines = ['PAL Safety Hub - Integration Health Alert', ''];
  warnings.forEach(item => lines.push(
    `${serviceLabel[item.key] || item.key}: ${item.used} of ${item.limit} used (${item.percent}%) - ${item.state === 'limit' ? 'LIMIT REACHED' : 'WARNING'}`
  ));
  if (warnings.length && failures.length) lines.push('');
  failures.forEach(item => lines.push(
    `${(serviceLabel[item.service] || item.service).toUpperCase()} FAILURE - ${item.feature} - ${item.message}`
  ));
  lines.push('', 'Open the admin Integrations tab for current usage and failure history. No provider pricing or credentials are included in this alert.');

  try {
    const resend = new Resend(resendApiKey.value());
    const { result, usageId } = await emailUsageAccounting.send({
      usageId: currentUsageId(), recipientCount: recipients.length,
      dispatch: () => resend.emails.send({
        from: process.env.RESEND_FROM_EMAIL || 'PAL Safety Hub <notifications@jobsiteresources.com>',
        to: recipients,
        subject: 'PAL Safety Hub - Integration Usage or Failure Alert',
        text: lines.join('\n')
      })
    });
    await db.collection('integrationEmailLogs').add({
      provider: 'resend', providerId: result.data?.id || '', feature: 'integration-health-alert',
      to: recipients, subject: 'PAL Safety Hub - Integration Usage or Failure Alert',
      sentByUid: 'system', sentByEmail: 'automation@jobsiteresources.com', usageId,
      sentAt: admin.firestore.FieldValue.serverTimestamp()
    });
    await runRef.set({
      status: 'sent', recipients, providerId: result.data?.id || '',
      sentAt: admin.firestore.FieldValue.serverTimestamp()
    }, { merge: true });
  } catch (error) {
    await recordIntegrationFailure({
      service: 'email', feature: 'integration-health-alert', code: error?.code,
      message: error?.message, actorUid: 'system', actorEmail: 'automation@jobsiteresources.com'
    }).catch(logError => console.error('Health alert failure logging failed', logError));
    await runRef.set({
      status: 'failed', error: cleanText(error?.message, 300),
      failedAt: admin.firestore.FieldValue.serverTimestamp()
    }, { merge: true });
    console.error('Integration health alert failed', error);
  }
});

function validWorkDate(value) {
  const text = String(value || '').trim();
  return /^\d{4}-\d{2}-\d{2}$/.test(text) ? text : '';
}

function staffRole(profile = {}, email = '') {
  if (profileDisabled(profile)) return false;
  const role = String(profile.role || '').trim().toLowerCase();
  const accessLevel = String(profile.accessLevel || '').trim().toLowerCase();
  return BOOTSTRAP_ADMIN_EMAILS.has(cleanEmail(email))
    || profile.admin === true
    || profile.isAdmin === true
    || ['admin','administrator','owner','office','project manager','project_manager','foreman','supervisor','field'].includes(role)
    || ['admin','owner','office','foreman','supervisor','field'].includes(accessLevel);
}

function officeRole(profile = {}, email = '') {
  if (profileDisabled(profile)) return false;
  const role = String(profile.role || '').trim().toLowerCase();
  const accessLevel = String(profile.accessLevel || '').trim().toLowerCase();
  return BOOTSTRAP_ADMIN_EMAILS.has(cleanEmail(email))
    || profile.admin === true
    || profile.isAdmin === true
    || ['admin','administrator','owner','office','project manager','project_manager'].includes(role)
    || ['admin','owner','office'].includes(accessLevel);
}

async function assertDailyAccessProject(auth, projectId) {
  const actor = await verifyProjectActor({ auth }, admin.auth());
  return db.runTransaction(async tx => {
    const c = await projectRecords.context(tx, actor, projectId, 'crewManage');
    return { profile: c.profile, project: { id: projectId, ...c.project }, email: actor.email, actor };
  });
}

function formDate(form = {}) {
  return validWorkDate(form.documentData?.date || form.documentData?.reportDate || form.localSubmittedAt?.slice?.(0,10) || '');
}

function newestMatchingForm(forms, keys, workDate) {
  return forms.find(form => keys.includes(form.formKey) && formDate(form) === workDate) || null;
}

function dailyAccessEmployeeSummary(form) {
  const data = form?.documentData || {};
  if (['daily-safety-meeting','ai-daily-safety'].includes(form?.formKey)) {
    return [
      data.items_discussed ? `Items discussed: ${cleanText(data.items_discussed, 800)}` : '',
      data.tasks_locations ? `Tasks and locations: ${cleanText(data.tasks_locations, 800)}` : '',
      data.hazard1 ? `Hazard: ${cleanText(data.hazard1, 500)}` : '',
      data.control1 ? `Control: ${cleanText(data.control1, 500)}` : '',
      data.hazard2 ? `Hazard: ${cleanText(data.hazard2, 500)}` : '',
      data.control2 ? `Control: ${cleanText(data.control2, 500)}` : '',
      data.inspection_hazards ? `Additional hazards: ${cleanText(data.inspection_hazards, 500)}` : ''
    ].filter(Boolean).join('\n');
  }
  if (form?.formKey === 'weekly-toolbox-talk') {
    return [data.topic ? `Topic: ${cleanText(data.topic, 1200)}` : '', data.time ? `Meeting time: ${cleanText(data.time, 80)}` : ''].filter(Boolean).join('\n');
  }
  return 'Confirm your name, arrival time, union/local number, last four SSN digits, and typed signature. Your entry will be added to today’s master PAL Daily Payroll sheet.';
}

function dailyAccessExpiration(workDate) {
  const base = new Date(`${workDate}T12:00:00Z`);
  if (Number.isNaN(base.getTime())) return new Date(Date.now() + 36 * 60 * 60 * 1000);
  base.setUTCDate(base.getUTCDate() + 2);
  return base;
}

exports.createDailyAccessSession = onCall({ region:'us-central1', cors:true, timeoutSeconds:60, memory:'256MiB' }, async request => {
  const project = process.env.GCLOUD_PROJECT || process.env.GOOGLE_CLOUD_PROJECT;
  if (!['pal-safety-hub', 'pal-safety-hub-staging'].includes(project)) throw new HttpsError('failed-precondition', 'Crew link environment is unavailable.');
  const result = await projectCrewCall(request, 'create');
  const link = 'https://' + project + '.web.app/projects.html?crewAccess=' + encodeURIComponent(result.token);
  const qrDataUrl = await QRCode.toDataURL(link, { errorCorrectionLevel:'M', width:360, margin:2, color:{ dark:'#1b3a5c', light:'#ffffff' } });
  return { ...result, link, qrDataUrl };
});

function cleanTime(value) {
  const text = String(value || '').trim();
  return /^([01]\d|2[0-3]):[0-5]\d$/.test(text) ? text : '';
}

function hoursBetween(timeIn, timeOut) {
  const [inH,inM] = timeIn.split(':').map(Number);
  const [outH,outM] = timeOut.split(':').map(Number);
  const minutes = outH * 60 + outM - (inH * 60 + inM);
  if (minutes <= 0 || minutes > 18 * 60) throw new HttpsError('invalid-argument', 'Time out must be later than time in.');
  const total = Math.round((minutes / 60) * 100) / 100;
  const regular = Math.min(8, total);
  return { regular, overtime:Math.max(0, Math.round((total - regular) * 100) / 100), total };
}

exports.submitDailyAccess = onCall({ region:'us-central1', cors:true, timeoutSeconds:60, memory:'256MiB' }, request => projectCrewCall(request, 'submit'));
exports.updateDailyAccessSubmission = onCall({ region:'us-central1', cors:true, timeoutSeconds:60, memory:'256MiB' }, request => projectCrewCall(request, 'correctTime'));
exports.closeDailyAccessSession = onCall({ region:'us-central1', cors:true, timeoutSeconds:30, memory:'256MiB' }, request => projectCrewCall(request, 'close'));

const PUBLIC_INTAKE_UPLOAD_FOLDERS = new Set(['certUploads', 'payrollIdUploads']);
const PUBLIC_INTAKE_UPLOAD_TYPES = /^(image\/(jpeg|png|webp|heic|heif)|application\/pdf)$/i;
const PUBLIC_INTAKE_UPLOAD_EXTENSIONS = new Map([
  ['pdf', 'application/pdf'],
  ['jpg', 'image/jpeg'],
  ['jpeg', 'image/jpeg'],
  ['png', 'image/png'],
  ['webp', 'image/webp'],
  ['heic', 'image/heic'],
  ['heif', 'image/heif']
]);
const PUBLIC_INTAKE_CERT_LABELS = new Set(['OSHA 30 / OSHA 10', 'SST Card', 'Scaffold Certification', 'Lift Certification', 'Fire Watch / G60', 'Other Certification']);
const PUBLIC_INTAKE_PAYROLL_LABELS = new Set(['Driver License / Photo ID', 'Union Book / Union Card', 'Social Security Card', 'W-4 / Payroll Form', 'Additional Payroll / ID Document']);

exports.finalizePublicIntakeUpload = onCall({ region:'us-central1', cors:true, timeoutSeconds:60, memory:'256MiB' }, async request => {
  throw new HttpsError('failed-precondition', 'This legacy upload route is disabled. Use the current secure intake upload flow.');
  /* istanbul ignore next -- retained temporarily for rollback review; unreachable by design. */
  const intakeId = cleanText(request.data?.intakeId, 180);
  const folder = cleanText(request.data?.folder, 40);
  const path = cleanText(request.data?.path, 900);
  const name = cleanText(request.data?.name, 240);
  const type = cleanText(request.data?.type, 120);
  const expirationDate = cleanText(request.data?.expirationDate, 20);
  const notes = cleanText(request.data?.notes, 1200);
  const expectedContentType = cleanText(request.data?.contentType, 120).toLowerCase();
  const expectedSize = Number(request.data?.size || 0);

  if (!/^[A-Za-z0-9_-]{8,180}$/.test(intakeId)) throw new HttpsError('invalid-argument', 'This intake link is invalid. Ask PAL for a new link.');
  if (!PUBLIC_INTAKE_UPLOAD_FOLDERS.has(folder)) throw new HttpsError('invalid-argument', 'This upload category is not allowed.');
  const pathPrefix = `newHireIntakes/${intakeId}/${folder}/`;
  const storedFileName = path.startsWith(pathPrefix) ? path.slice(pathPrefix.length) : '';
  const extension = name.includes('.') ? name.split('.').pop().toLowerCase() : '';
  const allowedContentType = PUBLIC_INTAKE_UPLOAD_EXTENSIONS.get(extension);
  const allowedLabels = folder === 'certUploads' ? PUBLIC_INTAKE_CERT_LABELS : PUBLIC_INTAKE_PAYROLL_LABELS;
  if (!name || !type || !storedFileName || storedFileName.includes('/') || storedFileName.length > 500 || !allowedLabels.has(type)) {
    throw new HttpsError('invalid-argument', 'The uploaded file does not match this intake packet.');
  }
  if (!allowedContentType || allowedContentType !== expectedContentType) {
    throw new HttpsError('invalid-argument', 'The file name and file type do not match. Use a supported image or PDF.');
  }
  if (!PUBLIC_INTAKE_UPLOAD_TYPES.test(expectedContentType) || expectedSize <= 0 || expectedSize >= 25 * 1024 * 1024) {
    throw new HttpsError('invalid-argument', 'Use a supported image or PDF under 25 MB.');
  }

  const intakeRef = db.collection('newHireIntakes').doc(intakeId);
  const intakeSnap = await intakeRef.get();
  if (!intakeSnap.exists) throw new HttpsError('not-found', 'This intake packet was not found. Ask PAL for a new link.');
  const intake = intakeSnap.data() || {};
  if (intake.archived === true || intake.status === 'Archived') throw new HttpsError('failed-precondition', 'This intake packet is closed. Contact PAL office.');
  if (intake.status === 'Good To Work') throw new HttpsError('failed-precondition', 'This packet is already approved. PAL office must reopen it before documents are changed.');
  if (folder === 'payrollIdUploads' && intake.existingEmployeePayrollDocsOnFile === true) {
    throw new HttpsError('failed-precondition', 'PAL office already verified the payroll and identity documents for this intake. No duplicate upload is required.');
  }

  const file = admin.storage().bucket().file(path);
  let metadata;
  try {
    [metadata] = await file.getMetadata();
  } catch (error) {
    console.error('Public intake uploaded object verification failed', { intakeId, folder, path, code:error?.code || '' });
    throw new HttpsError('not-found', 'The file did not finish reaching PAL secure storage. Please retry this file.');
  }
  const storedSize = Number(metadata?.size || 0);
  const storedContentType = String(metadata?.contentType || '').toLowerCase();
  if (storedSize !== expectedSize || storedSize <= 0 || storedSize >= 25 * 1024 * 1024 || !PUBLIC_INTAKE_UPLOAD_TYPES.test(storedContentType)) {
    throw new HttpsError('failed-precondition', 'The saved file could not be verified. Please retry with a supported image or PDF under 25 MB.');
  }

  const record = {
    type,
    name,
    path,
    uploadedAt: new Date().toISOString(),
    source: folder,
    size: storedSize,
    contentType: storedContentType
  };
  if (folder === 'certUploads' && expirationDate) record.expirationDate = expirationDate;

  let totalCount = 0;
  await db.runTransaction(async transaction => {
    const snapshot = await transaction.get(intakeRef);
    if (!snapshot.exists) throw new HttpsError('not-found', 'This intake packet was not found. Ask PAL for a new link.');
    const current = snapshot.data() || {};
    if (current.archived === true || current.status === 'Archived' || current.status === 'Good To Work') {
      throw new HttpsError('failed-precondition', 'This packet is closed for employee uploads. Contact PAL office.');
    }
    if (folder === 'payrollIdUploads' && current.existingEmployeePayrollDocsOnFile === true) {
      throw new HttpsError('failed-precondition', 'PAL office already verified the payroll and identity documents for this intake. No duplicate upload is required.');
    }
    const field = folder === 'certUploads' ? 'certFiles' : 'payrollIdFiles';
    const files = Array.isArray(current[field]) ? current[field].filter(item => item && item.path !== path) : [];
    files.push(record);
    totalCount = files.length;
    const update = {
      [field]: files,
      status: 'Ready for Review',
      updatedAt: admin.firestore.FieldValue.serverTimestamp(),
      lastEmployeeUploadAt: admin.firestore.FieldValue.serverTimestamp(),
      lastEmployeeUploadPath: path
    };
    if (folder === 'certUploads') update.certUploadsCompleted = true;
    else {
      update.payrollIdUploadsCompleted = true;
      update.payrollIdUploadCount = totalCount;
    }
    if (folder === 'certUploads' && notes) update.certUploadNotes = notes;
    if (folder === 'payrollIdUploads' && notes) update.payrollIdNotes = notes;
    transaction.update(intakeRef, update);
  });

  return { status:'saved', path, totalCount, record };
});
