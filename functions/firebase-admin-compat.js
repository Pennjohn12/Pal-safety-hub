'use strict';

// Compatibility facade for the current Admin 12 line and a separately reviewed
// Admin 14+ probe. The repository remains on its current dependency versions;
// this module only isolates the initialization API difference.
const admin = require('firebase-admin');
const firestoreApi = require('firebase-admin/firestore');
const authApi = require('firebase-admin/auth');
const storageApi = require('firebase-admin/storage');

const firestore = typeof admin.firestore === 'function'
  ? admin.firestore.bind(admin)
  : (...args) => firestoreApi.getFirestore(...args);
firestore.FieldValue = admin.firestore?.FieldValue || firestoreApi.FieldValue;
firestore.Timestamp = admin.firestore?.Timestamp || firestoreApi.Timestamp;
firestore.FieldPath = admin.firestore?.FieldPath || firestoreApi.FieldPath;

const auth = typeof admin.auth === 'function'
  ? admin.auth.bind(admin)
  : (...args) => authApi.getAuth(...args);
const storage = typeof admin.storage === 'function'
  ? admin.storage.bind(admin)
  : (...args) => storageApi.getStorage(...args);

const facade = Object.assign({}, admin, {firestore, auth, storage});
facade.initializeApp = admin.initializeApp.bind(admin);
// The dedicated employee-link entrypoint performs the standard initialized-app
// guard (`admin.apps.length`).  Admin 14 exposes app discovery through the
// modular `getApps()` API, so preserve that small legacy read surface without
// widening the facade to auth-material or environment-driven initialization.
Object.defineProperty(facade, 'apps', {
  enumerable: true,
  get() {
    return Array.isArray(admin.apps)
      ? admin.apps
      : (typeof admin.getApps === 'function' ? admin.getApps() : []);
  }
});
module.exports = facade;
