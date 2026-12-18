import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import vm from 'node:vm';
const source=fs.readFileSync(new URL('../functions/firebase-admin-compat.js',import.meta.url),'utf8');

for(const legacy of [true,false])test(`Firestore query statics survive the ${legacy?'legacy bound':'modular fallback'} facade`,()=>{
  class FieldPath {static documentId(){return 'synthetic-document-id';}}
  const db={synthetic:true},FieldValue={},Timestamp={};
  const firestoreApi={getFirestore:()=>db,FieldPath,FieldValue,Timestamp};
  const admin={initializeApp:()=>{},apps:[]};
  if(legacy){admin.firestore=function(){assert.equal(this,admin);return db;};Object.assign(admin.firestore,{FieldPath,FieldValue,Timestamp});}
  const module={exports:{}};
  const require=name=>({'firebase-admin':admin,'firebase-admin/firestore':firestoreApi,
    'firebase-admin/auth':{getAuth:()=>{}},'firebase-admin/storage':{getStorage:()=>{}}}[name]);
  vm.runInNewContext(source,{module,require});
  assert.equal(module.exports.firestore(),db);
  assert.equal(module.exports.firestore.FieldPath.documentId(),'synthetic-document-id');
  assert.equal(module.exports.firestore.FieldValue,FieldValue);assert.equal(module.exports.firestore.Timestamp,Timestamp);
});
