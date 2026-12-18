// Local compatibility boundary, NOT datastore authorization. Old incident
// ownership is unverified; only the separate authorized reader may expose it.
const incidentNames = new Set([
  'incidentreport', 'nearmissincidentreport', 'incidentnearmissform',
  'nearmissreport', 'accidentincidentreport', 'accidentreport'
]);
const serverMarkers = ['schemaVersion', 'operationId', 'requestFingerprint',
  'binding', 'completion', 'payload', 'attestation'];
const LEGACY_INCIDENT_UNAVAILABLE = 'Incident submission and access require the secure incident workflow. Legacy submission is unavailable; local drafts remain on this device.';

function canUseLegacyFieldForm(record) {
  try {
    if (!record || typeof record !== 'object' || Array.isArray(record)) return false;
    if (serverMarkers.some(key => Object.hasOwn(record, key))) return false;
    if (Object.hasOwn(record, 'id') && (typeof record.id !== 'string'
      || !record.id || record.id.includes('/') || /^s_[0-9a-f]{64}$/.test(record.id))) return false;
    for (const key of ['formKey', 'sourcePageId', 'formTitle']) {
      if (!Object.hasOwn(record, key)) continue;
      if (typeof record[key] !== 'string') return false;
      if (incidentNames.has(record[key].toLowerCase().replace(/[^a-z0-9]/g, ''))) return false;
    }
    return true;
  } catch {
    return false;
  }
}

module.exports = { LEGACY_INCIDENT_UNAVAILABLE, canUseLegacyFieldForm };
