import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import vm from 'node:vm';
import {canUseLegacyFieldForm,LEGACY_INCIDENT_UNAVAILABLE} from '../assets/js/legacy-field-form-boundary.js';
import {buildEmployeeSafetyRecords} from '../assets/js/records/safety-records.js';
import {projectHistoryItemMatches} from '../assets/js/projects/project-history.js';
import {esc} from '../assets/js/utils/format.js';
import {isLinkedInspection} from '../assets/js/linked-field-inspection-submission-page.js';
import {isSensitiveOrdinaryRecord} from '../assets/js/security/sensitive-ordinary-boundary.js';
import {fieldWorkflowWriteAllowed,FIELD_WORKFLOW_HOLD_MESSAGE,dailySafetyRequiresRevision,DAILY_SAFETY_REVISION_REQUIRED} from '../assets/js/field-workflow-delivery-policy.js';
const workflowPorts={fieldWorkflowWriteAllowed,FIELD_WORKFLOW_HOLD_MESSAGE,dailySafetyRequiresRevision,DAILY_SAFETY_REVISION_REQUIRED,PAL_FIELD_WORKFLOW_DELIVERY_MODE:'pre-cutover'};
const page=fs.readFileSync(new URL('../projects.html',import.meta.url),'utf8');
const home=fs.readFileSync(new URL('../index.html',import.meta.url),'utf8');
const section=(text,start,end)=>{const a=text.indexOf(start),b=text.indexOf(end,a+start.length);assert.ok(a>=0&&b>a);return text.slice(a,b);};

test('delivery mode is explicit fail-closed and secure rollback cannot reopen legacy fallback',()=>{
  for(const mode of ['hold','disabled','',null,undefined,{},'SECURE'])for(const lane of ['legacy','secure'])
    assert.equal(fieldWorkflowWriteAllowed(mode,lane),false);
  assert.equal(fieldWorkflowWriteAllowed('secure','legacy'),false);
  assert.equal(fieldWorkflowWriteAllowed('secure','secure'),true);
  assert.equal(fieldWorkflowWriteAllowed('pre-cutover','legacy'),true);
  assert.equal(fieldWorkflowWriteAllowed('pre-cutover','secure'),true);
  assert.equal(fieldWorkflowWriteAllowed('pre-cutover','unknown'),false);
});

test('hold rejects actual queue writers without changing retained work or dispatching',async()=>{
  for(const mode of ['hold','secure','unknown']){
    const f=writerFixture();f.c.PAL_FIELD_WORKFLOW_DELIVERY_MODE=mode;
    f.set([{id:'retained',payload:{notes:'private draft'},queuedBy:'A'}]);const before=JSON.stringify(f.queue());
    assert.throws(()=>f.c.queueCloudWrite({kind:'projectFieldForm',projectId:'p',payload:ordinary}),{message:FIELD_WORKFLOW_HOLD_MESSAGE});
    for(const save of [f.c.saveProjectFieldFormOrQueue,f.c.saveProjectReportOrQueue])
      await assert.rejects(save({id:'p'},ordinary),{message:FIELD_WORKFLOW_HOLD_MESSAGE});
    assert.equal(JSON.stringify(f.queue()),before);assert.equal(f.calls.writes.length,0);
  }
});

test('actual Submit hold and secure-disabled rollback preserve drafts and refuse all dispatch routes',async()=>{
  for(const route of ['','?employeeCenter=1'])for(const [mode,secure] of [['hold','enabled'],['hold','disabled'],['secure','disabled'],['unknown','enabled']]){
    const f=submissionFixture(route);f.c.PAL_FIELD_WORKFLOW_DELIVERY_MODE=mode;f.c.PAL_LINKED_INSPECTION_SUBMISSION_MODE=secure;
    let sent=0;f.c.palLinkedInspectionSubmission={submit:async()=>{sent++;}};
    const before=JSON.stringify(f.payloads);await f.c.submitActiveDocumentToProject();
    assert.deepEqual(f.calls,{drafts:0,lookups:0,employee:0,writes:0});assert.equal(sent,0);
    assert.equal(JSON.stringify(f.payloads),before);assert.equal(f.messages.at(-1),FIELD_WORKFLOW_HOLD_MESSAGE);
    assert.equal(f.button.disabled,false);assert.equal(f.c.palDocumentSubmissionInFlight,false);
  }
});
const ordinary={formKey:'daily-safety-meeting',formTitle:'Daily Safety Meeting',documentData:{items_discussed:'Incident Reporting',signIns:[{printName:'Synthetic Employee',signature:'Synthetic'}]}};
const incident={formKey:'incident-report',documentData:{private:'not legacy-accessible'}};
const blocked=[incident,{formKey:'daily-safety-meeting',sourcePageId:'INCIDENT_REPORT'},
  {formTitle:'Near Miss / Incident Report'},{formTitle:'Incident / Near-Miss Form'},
  {formKey:'accident-report'},{id:'s_'+'a'.repeat(64),...ordinary},
  ...['schemaVersion','operationId','requestFingerprint','binding','completion','payload','attestation'].map(key=>({...ordinary,[key]:null}))];

test('shared compatibility boundary refuses known incident aliases and server markers without excluding safety training',()=>{
  for(const row of blocked)assert.equal(canUseLegacyFieldForm(row),false);
  for(const row of [null,[],{formKey:null},{formTitle:42},{id:'bad/path'},Object.defineProperty({},'formKey',{get(){throw Error('PRIVATE');}})])assert.equal(canUseLegacyFieldForm(row),false);
  for(const key of ['harness-checklist','scissor-lift-inspection','scaffold-checklist','decon-setup-checklist','ppe-inspection-checklist',
    'respirator-checklist','demolition-safety-checklist','daily-safety-meeting','weekly-toolbox-talk','daily-payroll','expense-report','jha-custom']){
    assert.equal(canUseLegacyFieldForm({...ordinary,formKey:key}),true,key);
  }
});

test('actual record builder excludes incident/protected contents before name matching, preserving ordinary records and orientation',()=>{
  const forms=[{id:'ordinary',...ordinary},...blocked.map((x,i)=>({id:'blocked-'+i,...x,documentData:ordinary.documentData}))];
  const records=buildEmployeeSafetyRecords({employeeName:'Synthetic Employee',forms,intakes:[{id:'intake',name:'Synthetic Employee',orientationForm:{completed:true,employeeName:'Synthetic Employee'}}]});
  assert.equal(records.length,2);assert.equal(records.filter(x=>x.source==='fieldForm')[0].sourceId,'ordinary');
  assert.ok(records.some(x=>x.source==='orientation'));
});

function writerFixture(){
  let stored=[];const calls={writes:[],toasts:[]};
  const c={...workflowPorts,canUseLegacyFieldForm,LEGACY_INCIDENT_UNAVAILABLE,navigator:{onLine:true},currentUser:{uid:'A'},auth:{currentUser:{uid:'A'}},offlineSyncInProgress:false,
    localStorage:{getItem:()=>JSON.stringify(stored),setItem:(_k,v)=>{stored=JSON.parse(v);}},
    collection:(_, ...p)=>p,db:{},serverTimestamp:()=> 'time',
    protectedRecords:{save:async(id,kind,value)=>{calls.writes.push({path:['projects',id,kind],value});return{id:'new'};}},
    updateConnectionStatus:()=>{},toast:v=>calls.toasts.push(v),console:{warn:()=>{}}};
  vm.createContext(c);vm.runInContext(section(page,"  const OFFLINE_CLOUD_QUEUE_KEY =", "  window.addEventListener('online'"),c);
  return{c,calls,set:v=>{stored=v;},queue:()=>stored};
}
test('actual direct and queue writers refuse incident/protected payloads before storage or cloud while ordinary online/offline saves work',async()=>{
  for(const online of [true,false])for(const payload of blocked)for(const kind of ['projectFieldForm','projectReport']){
    const f=writerFixture();f.c.navigator.onLine=online;
    const save=kind==='projectFieldForm'?f.c.saveProjectFieldFormOrQueue:f.c.saveProjectReportOrQueue;
    await assert.rejects(save({id:'project'},payload),{message:LEGACY_INCIDENT_UNAVAILABLE});
    assert.throws(()=>f.c.queueCloudWrite({kind,payload}),{message:LEGACY_INCIDENT_UNAVAILABLE});
    assert.equal(f.calls.writes.length,0);assert.equal(f.queue().length,0);
  }
  for(const online of [true,false])for(const kind of ['projectFieldForm','projectReport']){
    const f=writerFixture();f.c.navigator.onLine=online;
    const save=kind==='projectFieldForm'?f.c.saveProjectFieldFormOrQueue:f.c.saveProjectReportOrQueue;
    await save({id:'project'},ordinary);
    assert.equal(f.calls.writes.length,online?1:0);assert.equal(f.queue().length,online?0:1);
  }
});
test('automatic legacy replay preserves incidents and ordinary forms/reports verbatim pending server verification',async()=>{
  const f=writerFixture(),retained=blocked.flatMap((payload,i)=>['projectFieldForm','projectReport'].map(kind=>({id:kind+'-owned-'+i,kind,projectId:'p',payload})));
  f.set([...retained,{kind:'projectFieldForm',projectId:'p',queuedBy:'A',payload:ordinary},{kind:'projectReport',projectId:'p',queuedBy:'A',payload:{notes:'ordinary'}}]);
  const before=JSON.stringify(f.queue());const result=await f.c.syncOfflineCloudQueue();
  assert.equal(JSON.stringify(f.queue()),before);assert.equal(f.calls.writes.length,0);assert.equal(result.status,'needs-verification');
  assert.equal(f.c.offlineSyncInProgress,false);
});

test('verification status counts only the live account while all owners and ownerless entries remain unchanged',async()=>{
  const f=writerFixture(),entry=(queuedBy,kind='projectFieldForm')=>({kind,projectId:'p',queuedBy,payload:ordinary});
  const retained=[entry('B'),entry(undefined),entry('B','projectReport')];
  f.set([retained[0],entry('A'),...retained.slice(1),entry('A','projectReport')]);
  const before=JSON.stringify(f.queue()),first=await f.c.syncOfflineCloudQueue();assert.equal(first.count,2);assert.equal(f.calls.writes.length,0);
  f.c.currentUser={uid:'B'}; // Observer and SDK disagree: zero dispatch.
  assert.equal(await f.c.syncOfflineCloudQueue(),undefined);assert.equal(f.c.offlineCloudQueueCount(),0);
  f.c.auth.currentUser={uid:'B'};assert.equal((await f.c.syncOfflineCloudQueue()).count,2);assert.equal(f.calls.writes.length,0);
  assert.equal(JSON.stringify(f.queue()),before);
});

test('queue creation refuses stale/signout sessions and cannot accept caller-supplied owner metadata',()=>{
  const f=writerFixture();f.c.queueCloudWrite({kind:'projectFieldForm',projectId:'p',payload:ordinary,queuedBy:'B',id:'caller-id',queuedAt:'caller-time',verificationState:'submitted'});
  assert.equal(f.queue()[0].queuedBy,'A');assert.notEqual(f.queue()[0].id,'caller-id');assert.notEqual(f.queue()[0].queuedAt,'caller-time');
  assert.equal(f.queue()[0].verificationState,'needs-verification');
  for(const user of [null,{uid:'B'}]){
    f.c.auth.currentUser=user;assert.throws(()=>f.c.queueCloudWrite({kind:'projectReport',payload:ordinary}),{message:'OFFLINE_QUEUE_SESSION_UNAVAILABLE'});
  }assert.equal(f.queue().length,1);
});

test('repeated reconnect account transitions and signout never dispatch or remove held queue records',async()=>{
  const f=writerFixture(),rows=['projectFieldForm','projectReport','projectFieldForm'].map((kind,i)=>({id:'item-'+i,kind,projectId:'p',queuedBy:'A',payload:ordinary}));
  f.set(rows);f.c.addDoc=async()=>assert.fail('Legacy queue dispatch is not authorized');
  for(const uid of ['A','B',null,'A']){
    f.c.currentUser=f.c.auth.currentUser=uid?{uid}:null;await f.c.syncOfflineCloudQueue();
    assert.equal(JSON.stringify(f.queue()),JSON.stringify(rows));assert.equal(f.calls.writes.length,0);
  }
  assert.equal(f.c.offlineSyncInProgress,false);
});

test('restart or an optimistic browser receipt cannot resubmit uncertain entries or finalize draft payloads',async()=>{
  const rows=[{id:'old-possibly-committed',queuedBy:'A',kind:'projectFieldForm',projectId:'p',verificationState:'confirmed',
    providerDocumentId:'client-hint',receipt:{status:'submitted'},payload:{formKey:'harness-checklist',status:'draft',documentData:{notes:'Draft',attestation_confirmed:false}}},
    {id:'report',queuedBy:'A',kind:'projectReport',projectId:'p',payload:{status:'draft',notes:'Retain'}},null,'unknown-legacy-entry'];
  const before=JSON.stringify(rows);
  for(let restart=0;restart<2;restart++){
    const f=writerFixture();f.set(JSON.parse(before));f.c.addDoc=async()=>assert.fail('Unexpected attempt or retry');
    const result=await f.c.syncOfflineCloudQueue();assert.equal(result.status,'needs-verification');assert.equal(result.count,2);
    assert.equal(JSON.stringify(f.queue()),before);assert.equal(f.calls.toasts.length,0);assert.equal(f.c.offlineSyncInProgress,false);
  }
});

test('unreadable queue storage blocks new writes without destroying evidence and releases the sync guard',async()=>{
  for(const value of ['', 'null', 'INVALID PRIVATE JSON','{"not":"an array"}']){
    const f=writerFixture();let storedWrites=0;f.c.localStorage.getItem=()=>value;f.c.localStorage.setItem=()=>storedWrites++;
    assert.throws(()=>f.c.queueCloudWrite({kind:'projectFieldForm',payload:ordinary}),{message:'OFFLINE_QUEUE_STORAGE_UNAVAILABLE'});
    assert.equal((await f.c.syncOfflineCloudQueue()).status,'storage-unavailable');assert.equal(storedWrites,0);assert.equal(f.calls.writes.length,0);
    assert.equal(f.c.offlineSyncInProgress,false);assert.equal(f.c.offlineCloudQueueCount(),-1);
  }
  const f=writerFixture();f.set([null,'unknown']);f.c.queueCloudWrite({kind:'projectFieldForm',payload:ordinary});
  assert.equal(f.queue()[0],null);assert.equal(f.queue()[1],'unknown');assert.equal(f.queue()[2].verificationState,'needs-verification');
});

test('connection banner labels held work Needs verification, never exposes another account count or claims successful submission',async()=>{
  const f=writerFixture(),banner={textContent:'',classList:{toggle(){}}};f.c.document={getElementById:()=>banner};
  vm.runInContext(section(page,'  function updateConnectionStatus(', '  function requireCloudConnection('),f.c);
  f.set([{queuedBy:'A'},...Array.from({length:4},()=>({queuedBy:'B'}))]);await f.c.syncOfflineCloudQueue();
  assert.match(banner.textContent,/1 saved item: Needs verification/);assert.doesNotMatch(banner.textContent,/submitted to project|waiting to sync|5 saved/);
  f.c.navigator.onLine=false;f.c.updateConnectionStatus(false);assert.match(banner.textContent,/Offline mode/);
  f.c.localStorage.getItem=()=>{throw Error('PRIVATE');};f.c.updateConnectionStatus(false);
  assert.match(banner.textContent,/Saved items could not be read/);assert.doesNotMatch(banner.textContent,/PRIVATE/);
});

function queuedSaveScreenFixture(online){
  const f=writerFixture(),button={disabled:false,textContent:'Submit to Project'},project={id:'p',name:'Synthetic project'};
  const inputs={items_discussed:'Synthetic topic',tasks_locations:'Synthetic work',date:'2026-10-27'};
  const counters={resets:0,loads:0};f.c.navigator.onLine=online;
  Object.assign(f.c,{document:{getElementById:()=>({value:'Synthetic',...button})},currentProject:project,
    activeForemanToolId:'synthetic',resetForemanToolForm:()=>counters.resets++,
    loadProjectFieldForms:()=>counters.loads++,loadProjectReports:()=>counters.loads++,
    selectedManualSafetyProject:()=>project,getManualSafetySheetData:()=>inputs,getManualSafetySignIns:()=>[],
    editingFieldFormId:null,editingFieldFormProjectId:null,
    selectedForemanReportProject:()=>project,getForemanReportData:()=>({work_description:'Synthetic work'}),
    selectedAiSafetyProject:()=>project,getAiSafetySheetData:()=>inputs,getAiSafetySignIns:()=>[]});
  for(const [start,end] of [
    ['  async function saveForemanFieldForm(', '  function saveDailyPayrollToProject('],
    ['  async function saveManualDailySafetySheet(', '  function fillAiDailyReportExample('],
    ['  async function saveForemanDailyReport(', '  async function generateProjectAiSafetySheet('],
    ['  async function saveProjectAiSafetySheet(', '  async function copyProjectLink(']
  ])vm.runInContext(section(page,start,end),f.c);
  return{...f,counters,inputs,run:async kind=>{
    if(kind==='foreman')return f.c.saveForemanFieldForm({project,formKey:'ordinary',formTitle:'Ordinary form',data:{rows:[{notes:'Retain input'}]},buttonId:'save'});
    if(kind==='manual')return f.c.saveManualDailySafetySheet();
    if(kind==='report')return f.c.saveForemanDailyReport('manual');
    return f.c.saveProjectAiSafetySheet();
  }};
}

test('all four actual offline save screens retain unconfirmed work and end with Needs verification, not a sync or submission promise',async()=>{
  for(const kind of ['foreman','manual','report','ai']){
    const f=queuedSaveScreenFixture(false),before=JSON.stringify(f.inputs);await f.run(kind);
    assert.equal(f.queue().length,1);assert.equal(f.queue()[0].verificationState,'needs-verification');
    assert.equal(f.calls.writes.length,0);assert.equal(f.counters.resets,0);assert.equal(f.counters.loads,0);
    assert.equal(JSON.stringify(f.inputs),before);assert.match(f.calls.toasts.at(-1),/Needs verification/);
    assert.match(f.calls.toasts.at(-1),/Submission has not been confirmed; automatic resend is blocked/);
    assert.doesNotMatch(f.calls.toasts.at(-1),/waiting to sync|saved to project/);
  }
});

test('all four actual online save screens keep their existing confirmed-write notices and foreman reset behavior',async()=>{
  for(const kind of ['foreman','manual','report','ai']){
    const f=queuedSaveScreenFixture(true);await f.run(kind);
    assert.equal(f.queue().length,0);assert.equal(f.calls.writes.length,1);
    assert.equal(f.counters.resets,kind==='foreman'?1:0);assert.equal(f.counters.loads,1);
    assert.match(f.calls.toasts.at(-1),/saved to project/);assert.doesNotMatch(f.calls.toasts.at(-1),/Needs verification/);
  }
});

test('actual shared submit keeps incident drafts but makes zero project lookup/callable/write requests on both routes',async()=>{
  const source=section(home,'    async function submitActiveDocumentToProject()', '    function escapeHtml(');
  for(const route of ['','?employeeCenter=1'])for(const kind of blocked.slice(0,5)){
    const calls={drafts:0,network:0,messages:[]};const title=kind.formTitle||'';
    const c={...workflowPorts,canUseLegacyFieldForm,LEGACY_INCIDENT_UNAVAILABLE,URLSearchParams,palDocumentSubmissionInFlight:false,PAL_LINKED_INSPECTION_SUBMISSION_MODE:'disabled',
      window:{location:{search:route},savePalFormLocally:()=>calls.drafts++,toastPalMessage:v=>calls.messages.push(v)},
      document:{activeElement:null},getActiveDocumentForm:()=>({active:{id:kind.sourcePageId||'',querySelector:()=>({textContent:title})},form:{dataset:{saveKey:kind.formKey||''}},data:{private:'local draft'}}),
      findProjectForDocument:()=>{calls.network++;throw Error('UNEXPECTED_LOOKUP');},
      submitEmployeeFieldFormCallable:()=>{calls.network++;throw Error('UNEXPECTED_CALL');},
      addDoc:()=>{calls.network++;throw Error('UNEXPECTED_WRITE');}};
    vm.createContext(c);vm.runInContext(source,c);await c.submitActiveDocumentToProject();
    assert.equal(calls.network,0);assert.equal(calls.drafts,kind.formKey?1:0);assert.deepEqual(calls.messages,[LEGACY_INCIDENT_UNAVAILABLE]);
  }
});

test('actual direct cached detail/edit and safety original/export paths recheck before any UI/content action',async()=>{
  const source=section(page,'  function findProjectFieldForm(', '  function printFieldFormSafetySheet(');
  for(const row of blocked){
    const c={canUseLegacyFieldForm,currentProjectFieldForms:[{id:'selected',...row}],document:{getElementById:()=>({dataset:{fieldFormMap:JSON.stringify([{id:'selected',...row}])}})}};
    vm.createContext(c);vm.runInContext(source,c);assert.equal(c.findProjectFieldForm(row.id||'selected'),undefined);
    c.currentProjectFieldForms=[];assert.equal(c.findProjectFieldForm(row.id||'selected'),undefined);
  }
  const checks=[['  async function editFieldFormDailySafety(',"    if (form.formKey !=="],
    ['  function openSafetyRecordResultDetail(',"    const modal ="],
    ['  async function openOriginalSafetyRecord(',"    closeModal("],
    ['  function createEmployeeSafetyRecordPackage(',"    if (!filteredEmployeeSafetyRecords.length ||"]];
  for(const [start,end] of checks)assert.match(section(page,start,end),/canUseLegacyFieldForm/);
  assert.match(page,/Ordinary forms only\. Incident reports/);
  assert.match(page,/This is not a complete incident history/);
});

function dailySafetyEditor(rows){
  const controls=new Map(),messages=[],actions=[];
  for(const id of ['field-forms-list','manual-safety-sign-rows','save-manual-safety-btn','manual-safety-project-select',
    ...['project-name','date','trade','foreman','items','tasks','hazard1','control1','hazard2','control2','inspection','time','speaker','supervisor-print','supervisor-date','supervisor-signature'].map(k=>'manual-sheet-'+k),
    ...['english','spanish','polish','ukrainian','russian','other'].map(k=>'manual-lang-'+k)])controls.set(id,{value:'OLD',checked:true,textContent:'OLD',innerHTML:'OLD',dataset:{}});
  controls.get('field-forms-list').dataset.fieldFormMap=JSON.stringify(rows);
  const c={...workflowPorts,canUseLegacyFieldForm,currentProject:{id:'current-project',name:'Current Project'},editingFieldFormId:'OLD_ID',editingFieldFormProjectId:'OLD_PROJECT',
    document:{getElementById:id=>controls.get(id)||null},toast:v=>messages.push(v),closeModal:id=>actions.push(['close',id]),openForemanToolModal:(...v)=>actions.push(['open',...v])};
  vm.createContext(c);
  const format=fs.readFileSync(new URL('../assets/js/utils/format.js',import.meta.url),'utf8');
  vm.runInContext(format.slice(0,format.indexOf('export function safeFileUrl(')).replace(/^export /,''),c,{timeout:200});
  for(const [start,end] of [['  function safetySignRowHTML(', '  function addSafetySignRow('],
    ['  function getManualSafetyLanguages(', '  function getAiSafetySignIns('],
    ['  function getManualSafetySheetData(', '  async function saveManualDailySafetySheet('],
    ['  async function editFieldFormDailySafety(', '  function loadProjectForemen(']])vm.runInContext(section(page,start,end),c,{timeout:200});
  return {c,controls,messages,actions};
}

test('both unsigned daily-safety edit variants preserve identity fields languages and escaped names without mutating originals',async()=>{
  for(const formKey of ['daily-safety-meeting','ai-daily-safety']){
    const data={project_name:'Sheet Project',date:'2026-10-28',trade:'Fireproofing',foreman:'Synthetic Foreman',items_discussed:'Incident Reporting',tasks_locations:'Floor2',
      hazard1:'Lift',control1:'Inspect',hazard2:'Edge',control2:'Barrier',inspection_hazards:'Report issues',meeting_time:'07:30',speaker_print_name:'Speaker',
      supervisor_printed_name:'Supervisor',supervisor_date:'2026-10-28',supervisor_signature:'',languages:['English','Polish'],
      signIns:[{printName:'<script>private</script>',signature:''},{printName:'A" & B',signature:''}]};
    const rows=[{id:'exact-sheet',projectId:'sheet-project',formKey,documentData:data}],before=JSON.stringify(rows),m=dailySafetyEditor(rows);
    await m.c.editFieldFormDailySafety('exact-sheet');assert.equal(m.c.editingFieldFormId,'exact-sheet');assert.equal(m.c.editingFieldFormProjectId,'sheet-project');
    const result=JSON.parse(JSON.stringify(m.c.getManualSafetySheetData())),{signIns,...expected}=data;assert.deepEqual(result,expected);
    assert.equal(m.controls.get('manual-safety-project-select').value,'sheet-project');assert.equal(m.controls.get('save-manual-safety-btn').textContent,'Update Project Sheet');
    const markup=m.controls.get('manual-safety-sign-rows').innerHTML;assert.equal((markup.match(/<tr>/g)||[]).length,3);
    assert.ok(markup.includes('&lt;script&gt;private&lt;/script&gt;'));assert.ok(markup.includes('A&quot; &amp; B'));assert.doesNotMatch(markup,/<script\b/);
    assert.deepEqual(m.actions,[['close','modal-report-detail'],['open','foreman-tool-manual-safety',true]]);assert.equal(JSON.stringify(rows),before);
    assert.deepEqual(m.messages,['Saved safety sheet opened for editing.']);
  }
});

test('actual safety editor replaces prior fields languages and sign-ins and uses documented empty-field fallbacks',async()=>{
  const m=dailySafetyEditor([{id:'first',projectId:'first-project',formKey:'daily-safety-meeting',documentData:{date:'2026-10-27',items_discussed:'Old topic',languages:['English','Russian'],signIns:[{printName:'OLD_SIGNER',signature:''}]}},
    {id:'second',formKey:'ai-daily-safety',projectName:'Row Project',submittedByName:'Row Foreman',documentData:{languages:['Spanish']}}]);
  await m.c.editFieldFormDailySafety('first');await m.c.editFieldFormDailySafety('second');
  assert.equal(m.c.editingFieldFormId,'second');assert.equal(m.c.editingFieldFormProjectId,'current-project');
  const data=JSON.parse(JSON.stringify(m.c.getManualSafetySheetData()));
  assert.deepEqual(data.languages,['Spanish']);assert.equal(data.project_name,'Row Project');assert.equal(data.foreman,'Row Foreman');assert.equal(data.trade,'Fireproofing / SOFP');
  for(const key of ['date','items_discussed','tasks_locations','hazard1','control1','hazard2','control2','meeting_time','speaker_print_name','supervisor_printed_name','supervisor_date','supervisor_signature'])assert.equal(data[key],'',key);
  assert.match(data.inspection_hazards,/notify foreman/);assert.doesNotMatch(m.controls.get('manual-safety-sign-rows').innerHTML,/OLD_SIGNER|OLD_SIGNATURE/);
  assert.equal((m.controls.get('manual-safety-sign-rows').innerHTML.match(/<tr>/g)||[]).length,3);
});

test('actual safety editor denies missing incident aliases reserved IDs and partial server markers before any edit state or DOM action',async()=>{
  for(const row of [null,...blocked.map(r=>({...r,id:r.id||'target'})),{id:'target',formKey:'harness-checklist',documentData:{notes:'ordinary'}}]){
    const m=dailySafetyEditor(row?[row]:[]),before=JSON.stringify([...m.controls]);
    await m.c.editFieldFormDailySafety(row?.id||'missing');
    assert.equal(m.c.editingFieldFormId,'OLD_ID');assert.equal(m.c.editingFieldFormProjectId,'OLD_PROJECT');
    assert.equal(JSON.stringify([...m.controls]),before);assert.deepEqual(m.actions,[]);assert.equal(m.messages.length,1);
    assert.match(m.messages[0],/not found|not editable/);
  }
});

function submissionFixture(route='',data={notes:'ordinary'}){
  const source=section(home,'    async function submitActiveDocumentToProject()', '    function escapeHtml(');
  const calls={drafts:0,lookups:0,employee:0,writes:0},payloads=[],messages=[],logs=[],button={disabled:false,textContent:'Submit to Project',matches:()=>true};
  let storageFailure=false,transportFailure=false,dispatch=async()=>{},review=false;
  const active={id:'harness-checklist',style:{setProperty(){},removeProperty(){}},querySelector:()=>({textContent:'Harness Inspection'})};
  const c={...workflowPorts,canUseLegacyFieldForm,LEGACY_INCIDENT_UNAVAILABLE,URLSearchParams,palCurrentUser:{uid:'A'},palDocumentSubmissionInFlight:false,
      PAL_LINKED_INSPECTION_SUBMISSION_MODE:'disabled',isLinkedInspection,palLinkedInspectionSubmission:null,
      // Build the wrapper in the same realm as the classifier and supplied form data.
      window:{palSensitiveOrdinaryRecord:row=>isSensitiveOrdinaryRecord({...row}),location:{search:route},readPalReuseActor:()=> 'A',toastPalMessage:v=>messages.push(v),setTimeout:()=>{},capturePalReuseSubmission:()=>()=>true},
      localStorage:{setItem:()=>{calls.drafts++;if(storageFailure)throw Error('PRIVATE_STORAGE');},removeItem:()=>{}},
      document:{activeElement:button,querySelectorAll:()=>[],getElementById:id=>id==='harness-checklist'?active:({checked:review})},
      getActiveDocumentForm:()=>({active,form:{dataset:{saveKey:'harness-checklist'}},data}),
      findProjectForDocument:async()=>{calls.lookups++;return{id:'p',name:'Project'};},getDocumentProjectHints:()=>({projectName:'Project'}),
      submitEmployeeFieldFormCallable:async payload=>{calls.employee++;payloads.push(payload);await dispatch();if(transportFailure)throw Error('PRIVATE_TRANSPORT');return{data:{projectName:'Project'}};},
      db:{},collection:(_, ...v)=>v,serverTimestamp:()=> 'time',setStoredCurrentProject:()=>{},sessionStorage:{removeItem:()=>{}},
      protectedRecords:{save:async(id,kind,payload)=>{assert.equal(id,'p');assert.equal(kind,'fieldForms');calls.writes++;payloads.push(payload);await dispatch();if(transportFailure)throw Error('PRIVATE_TRANSPORT');return{id:'new-'+calls.writes};}},console:{error:(...v)=>logs.push(v)}};
  vm.createContext(c);
  vm.runInContext(section(home,'    function readEmployeeFormReuseActor(', '    function employeeFormReuseFresh('),c);
  vm.runInContext(section(home,'    function isPalSensitiveLocalSaveKey(', '    function fillForm('),c);
  c.handleInspectionDraftAuthChange();
  vm.runInContext(source,c);
  return{c,calls,payloads,messages,logs,button,storageFail:v=>storageFailure=v,transportFail:v=>transportFailure=v,
    dispatch:v=>dispatch=v,review:v=>review=v};
}

test('enabled secure branch forwards each exact ordinary form through recovery and never touches legacy transport or local draft storage',async()=>{
  for(const type of ['harness-checklist','scissor-lift-inspection','scaffold-checklist','decon-setup-checklist',
    'ppe-inspection-checklist','respirator-checklist','demolition-safety-checklist'])for(const route of ['','?employeeCenter=1']){
    const data={inspector_name:'Synthetic',answer:'Yes'},f=submissionFixture(route,data),active={id:type};
    f.c.getActiveDocumentForm=()=>({active,form:{dataset:{saveKey:type}},data});
    f.c.PAL_LINKED_INSPECTION_SUBMISSION_MODE='enabled';let captured;
    f.c.palLinkedInspectionSubmission={submit:async value=>{captured=value;return{status:'acknowledged'};}};
    await f.c.submitActiveDocumentToProject();assert.equal(captured.form,active);assert.equal(captured.formType,type);
    assert.deepEqual(captured.boundedFormPayload,data);assert.deepEqual(f.calls,{drafts:0,lookups:0,employee:0,writes:0});
    assert.equal(f.button.disabled,false);assert.equal(f.c.palDocumentSubmissionInFlight,false);
    assert.match(f.messages.at(-1),/^Secure submission acknowledged/);
  }
});

test('enabled secure path refuses unavailable adapter and unchecked Copy Review without any legacy fallback',async()=>{
  for(const route of ['','?employeeCenter=1&reuse=1']){
    const f=submissionFixture(route);f.c.PAL_LINKED_INSPECTION_SUBMISSION_MODE='enabled';
    await f.c.submitActiveDocumentToProject();assert.deepEqual(f.calls,{drafts:0,lookups:0,employee:0,writes:0});
    assert.equal(f.button.disabled,false);assert.match(f.messages.at(-1),route?/Review the copied/:/No legacy submission/);
  }
});

test('secure uncertain or retired reply never claims saved draft, success, redirect or automatic resubmission',async()=>{
  for(const status of ['needs-verification','denied','ignored']){
    const f=submissionFixture();f.c.PAL_LINKED_INSPECTION_SUBMISSION_MODE='enabled';let calls=0,release;
    f.c.palLinkedInspectionSubmission={submit:()=>{calls++;return new Promise(resolve=>{release=resolve;});}};
    const pending=f.c.submitActiveDocumentToProject();assert.equal(f.button.disabled,true);
    await f.c.submitActiveDocumentToProject();assert.equal(calls,1);release({status});await pending;
    assert.equal(f.button.disabled,false);assert.deepEqual(f.calls,{drafts:0,lookups:0,employee:0,writes:0});
    assert.equal(f.messages.length,status==='ignored'?0:1);
    assert.doesNotMatch(JSON.stringify(f.messages),/acknowledged|Saved on this device|Submitted to/);
  }
});

test('ordinary shared submissions still save drafts and use their existing employee or project transport',async()=>{
  for(const route of ['','?employeeCenter=1']){
    const f=submissionFixture(route);await f.c.submitActiveDocumentToProject();
    assert.deepEqual(f.calls,{drafts:1,lookups:route?0:1,employee:route?1:0,writes:route?0:1});assert.equal(f.logs.length,0);
  }
});

test('actual draft-storage failure restores Submit, dispatches nothing and never falsely claims a saved draft',async()=>{
  for(const route of ['','?employeeCenter=1'])for(const fallback of [false,true]){
    const f=submissionFixture(route);f.storageFail(true);if(fallback)delete f.c.window.savePalFormLocally;
    await f.c.submitActiveDocumentToProject();
    assert.deepEqual(f.calls,{drafts:1,lookups:0,employee:0,writes:0});
    assert.equal(f.button.disabled,false);assert.equal(f.button.textContent,'Submit to Project');assert.equal(f.c.palDocumentSubmissionInFlight,false);
    assert.ok(f.messages.at(-1).includes('a local draft was not saved'));assert.doesNotMatch(JSON.stringify([f.messages,f.logs]),/PRIVATE/);
    f.storageFail(false);await f.c.submitActiveDocumentToProject();assert.equal(f.calls.employee+f.calls.writes,1);
  }
});

test('actual submission forwards complete named data unchanged and restores controls on both transport failures without automatic retry',async()=>{
  const original={notes:'ordinary',inspection_date:'2026-10-27',inspector_name:'Synthetic',harness_1:'Yes',choices:['A','B'],signature:'Synthetic signature'};
  for(const route of ['','?employeeCenter=1']){
    const data=structuredClone(original),f=submissionFixture(route,data);f.transportFail(true);await f.c.submitActiveDocumentToProject();
    assert.deepEqual(JSON.parse(JSON.stringify(f.payloads[0].documentData)),original);assert.deepEqual(data,original);
    assert.equal(f.calls.employee+f.calls.writes,1);assert.equal(f.button.disabled,false);assert.equal(f.c.palDocumentSubmissionInFlight,false);
    assert.ok(f.messages.at(-1).startsWith('Saved on this device.'));assert.doesNotMatch(JSON.stringify([f.messages,f.logs]),/PRIVATE/);
  }
});

test('actual submission blocks concurrent reentry and unchecked Copy Review before dispatch; explicit reviewed copy does not mutate its source',async()=>{
  for(const route of ['','?employeeCenter=1']){
    const f=submissionFixture(route);let release;f.dispatch(()=>new Promise(resolve=>release=resolve));
    const pending=f.c.submitActiveDocumentToProject();for(let i=0;i<5&&!release;i++)await Promise.resolve();assert.equal(typeof release,'function');
    await f.c.submitActiveDocumentToProject();assert.equal(f.calls.employee+f.calls.writes,1);assert.equal(f.button.disabled,true);
    release();await pending;assert.equal(f.button.disabled,false);
  }
  const data={notes:'copied ordinary',sourceRecord:'old-record'},f=submissionFixture('?employeeCenter=1&reuse=1',data);
  await f.c.submitActiveDocumentToProject();assert.equal(f.calls.employee,0);assert.equal(f.button.disabled,false);
  f.review(true);await f.c.submitActiveDocumentToProject();assert.equal(f.calls.employee,1);
  assert.deepEqual(data,{notes:'copied ordinary',sourceRecord:'old-record'});assert.equal(Object.hasOwn(f.payloads[0],'submissionId'),false);
});

test('safety center keeps only permitted ordinary rows from the protected client and drops retired replies',async()=>{
  const source=section(page,'  async function loadSafetyRecordFieldForms(current)', '  async function loadSafetyRecordCenter(');
  for(const retire of [false,true]){
    const rows=[ordinary,...blocked].map((data,i)=>({...data,id:data.id||'path-'+i,projectId:'path-project'}));
    const calls=[];let current=true;
    const c={canUseLegacyFieldForm,currentUser:{uid:'A'},allSafetyRecordFieldForms:[],allProjects:[
      {id:'denied'},{id:'path-project',approvedAccess:{A:{permissions:['formsRead']}}}],
      protectedRecords:{list:async(id,kind)=>{calls.push([id,kind]);current=!retire;return rows;}}};
    vm.createContext(c);vm.runInContext(source,c);await c.loadSafetyRecordFieldForms(()=>current);
    assert.deepEqual(calls,[['path-project','fieldForms']]);
    assert.equal(c.allSafetyRecordFieldForms.length,retire?0:1);
    if(!retire){assert.equal(c.allSafetyRecordFieldForms[0].id,'path-0');assert.equal(c.allSafetyRecordFieldForms[0].projectId,'path-project');}
  }
});

function ordinaryProjectBrowser(){
  const kinds=['daily-safety-meeting','ai-daily-safety','weekly-toolbox-talk','daily-payroll','expense-report','jha-fireproofing','harness-checklist','custom-form'];
  const entries=kinds.map((formKey,i)=>({pathId:'ordinary-'+i,data:{formKey,id:'forged-content-id',formTitle:i===0?'Incident Reporting':'Ordinary '+formKey,
    documentData:{date:i===7?'2026-09-20':'2026-10-28',notes:'Synthetic ordinary'},submittedByName:'<img src=x>',localSubmittedAt:'2026-10-28'}}));
  for(const row of blocked)entries.push({pathId:row.id||'blocked-'+entries.length,data:row});
  const node=()=>{const n={dataset:{},children:[],textContent:'',value:'',checked:false,_html:''};
    Object.defineProperty(n,'innerHTML',{get:()=>n._html,set:v=>{n._html=v;n.children=[];}});
    n.appendChild=child=>n.children.push(child);n.click=()=>n.onclick?.();return n;};
  const ids=new Map();for(const id of ['field-forms-list','fieldForms-history-filter','fieldForms-filter-month','fieldForms-filter-week','fieldForms-filter-search','fieldForms-filter-count',
    'field-forms-section-label','field-forms-helper','summary-safety-forms','summary-payroll-forms','summary-expense-forms','summary-jha-forms'])ids.set(id,node());
  ids.get('fieldForms-filter-week').value='all';const opened=[],queries=[],logs=[];let wait=null;
  const c={canUseLegacyFieldForm,esc,projectHistoryItemMatches,currentProject:{id:'project-A'},currentUser:{uid:'A'},auth:{currentUser:{uid:'A'}},employeeCenterAuthGeneration:1,
    projectFieldFormsLoadGeneration:0,currentProjectFieldForms:[],activeProjectFieldFormFilter:'all',db:{},
    document:{getElementById:id=>ids.get(id)||null,createElement:()=>node()},
    setupProjectHistoryFilter:()=>{},syncFieldFormsBrowserDefaultFilter:()=>{},renderFieldFormsRecordBrowser:()=>{},updateProjectSafetyQuickCounts:()=>{},
    formatDate:v=>v,openFieldFormDetail:id=>opened.push(id),syncSignedSafetyRequestsForForms:async()=>{},
    collection:(_db,...parts)=>parts,orderBy:(...parts)=>parts,query:(...parts)=>parts,
    protectedRecords:{list:async(id,kind)=>{queries.push([id,kind]);if(wait)await wait;return entries.map(r=>({...structuredClone(r.data),id:r.pathId,projectId:id}));}},
    console:{warn:(...v)=>logs.push(v)}};
  vm.createContext(c);
  for(const [start,end] of [['  function projectHistoryMatches(', '  async function downloadProjectFile('],
    ['  function getProjectFieldFormType(', '  function prettyFieldLabel(']])vm.runInContext(section(page,start,end),c,{timeout:200});
  return {c,ids,entries,opened,queries,logs,wait:v=>{wait=v;}};
}

test('actual ordinary project loader composes exclusion summary counts and keyboard list opening without hiding Incident Reporting safety topics',async()=>{
  const m=ordinaryProjectBrowser(),before=JSON.stringify(m.entries);await m.c.loadProjectFieldForms('project-A');
  assert.deepEqual(m.queries,[['project-A','fieldForms']]);
  assert.equal(m.c.currentProjectFieldForms.length,8);assert.equal(m.ids.get('fieldForms-filter-count').textContent,'8 of 8');
  assert.equal(m.ids.get('summary-safety-forms').textContent,3);assert.equal(m.ids.get('summary-payroll-forms').textContent,2);assert.equal(m.ids.get('summary-jha-forms').textContent,2);
  const list=m.ids.get('field-forms-list');assert.equal(list.children.length,8);assert.ok(list.children[0].innerHTML.includes('Incident Reporting'));
  assert.ok(list.children[0].innerHTML.includes('&lt;img src=x&gt;'));assert.doesNotMatch(list.children[0].innerHTML,/<img\b/);
  const rendered=JSON.parse(list.dataset.fieldFormMap);assert.deepEqual(rendered.map(r=>r.id),m.entries.slice(0,8).map(r=>r.pathId));
  let prevented=0;for(const key of ['Enter',' '])list.children[0].onkeydown({key,preventDefault:()=>prevented++});
  list.children[0].onkeydown({key:'Escape',preventDefault:()=>{throw Error('UNEXPECTED_KEY');}});
  assert.deepEqual(m.opened,['ordinary-0','ordinary-0']);assert.equal(prevented,2);assert.equal(JSON.stringify(m.entries),before);assert.deepEqual(m.logs,[]);
});

test('actual ordinary project list composes type date search and empty filters while retaining full ordinary lookup map',async()=>{
  const m=ordinaryProjectBrowser();await m.c.loadProjectFieldForms('project-A');
  const list=m.ids.get('field-forms-list');m.ids.get('fieldForms-filter-month').value='2026-10';m.c.renderProjectFieldFormsList();
  assert.equal(list.children.length,7);assert.equal(m.ids.get('fieldForms-filter-count').textContent,'7 of 8');
  m.c.activeProjectFieldFormFilter='payroll';m.c.renderProjectFieldFormsList();assert.equal(list.children.length,2);assert.equal(m.ids.get('fieldForms-filter-count').textContent,'2 of 2');
  m.c.activeProjectFieldFormFilter='safety';m.ids.get('fieldForms-filter-search').value='Incident Reporting';m.c.renderProjectFieldFormsList();
  assert.equal(list.children.length,1);assert.equal(m.ids.get('fieldForms-filter-count').textContent,'1 of 3');
  m.ids.get('fieldForms-filter-search').value='no-matching-content';m.c.renderProjectFieldFormsList();assert.equal(list.children.length,0);
  assert.equal(m.ids.get('fieldForms-filter-count').textContent,'0 of 3');assert.match(list.innerHTML,/No daily safety records/);
  assert.equal(JSON.parse(list.dataset.fieldFormMap).length,8);assert.equal(m.queries.length,1);assert.deepEqual(m.opened,[]);
});

test('actual project loader cannot publish delayed rows into a new account or project or overwrite a newer load generation',async()=>{
  for(const transition of ['account','project','generation']){
    const m=ordinaryProjectBrowser(),gate=Promise.withResolvers();m.wait(gate.promise);const pending=m.c.loadProjectFieldForms('project-A');
    assert.equal(m.queries.length,1);m.c.currentProjectFieldForms=[{id:'NEWER_CONTENT'}];
    m.ids.get('field-forms-list').innerHTML='NEWER_VIEW';m.ids.get('fieldForms-filter-count').textContent='NEWER_COUNT';
    if(transition==='account'){m.c.currentUser={uid:'B'};m.c.auth.currentUser={uid:'B'};m.c.employeeCenterAuthGeneration++;}
    if(transition==='project')m.c.currentProject={id:'project-B'};
    if(transition==='generation')m.c.projectFieldFormsLoadGeneration++;
    gate.resolve();await pending;assert.deepEqual(m.c.currentProjectFieldForms,[{id:'NEWER_CONTENT'}]);
    assert.equal(m.ids.get('field-forms-list').innerHTML,'NEWER_VIEW');assert.equal(m.ids.get('fieldForms-filter-count').textContent,'NEWER_COUNT');assert.deepEqual(m.opened,[]);
  }
});

test('actual cached and fallback Save to Files routes ordinary safety JHA and payroll without dispatching incidents or protected records',()=>{
  const source=section(page,'  function findProjectFieldForm(', '  function openFieldFormDetail(');
  for(const fallback of [false,true])for(const formKey of ['daily-safety-meeting','ai-daily-safety','jha-fireproofing','jha-uploaded','daily-payroll','weekly-payroll','expense-report']){
    const row={id:'exact-record',formKey,documentData:{notes:'Ordinary original'}},before=JSON.stringify(row),actions=[],messages=[];
    const c={canUseLegacyFieldForm,currentProjectFieldForms:fallback?[]:[row],document:{getElementById:()=>({dataset:{fieldFormMap:JSON.stringify([row])}})},toast:v=>messages.push(v),
      shareOrDownloadSafetySheet:form=>actions.push(['safety',JSON.parse(JSON.stringify(form))]),shareProjectJha:id=>actions.push(['jha',id]),
      savedPayrollExpenseExportDocument:form=>{assert.deepEqual(JSON.parse(JSON.stringify(form)),row);return {fileName:'synthetic-only.html',html:'NO_REAL_EXPORT'};},
      downloadHtmlDocument:(...v)=>actions.push(['payroll',...v])};
    vm.createContext(c);vm.runInContext(source,c,{timeout:200});c.saveFieldFormDocumentToFiles('exact-record');
    assert.equal(actions.length,1);assert.equal(actions[0][0],formKey.startsWith('jha')?'jha':formKey.includes('safety')?'safety':'payroll');
    if(actions[0][0]==='safety')assert.deepEqual(actions[0][1],row);if(actions[0][0]==='jha')assert.equal(actions[0][1],'exact-record');
    assert.deepEqual(messages,[]);assert.equal(JSON.stringify(row),before);
  }
  for(const fallback of [false,true])for(const original of blocked){
    const row={...original,id:original.id||'blocked-record'},c={canUseLegacyFieldForm,currentProjectFieldForms:fallback?[]:[row],
      document:{getElementById:()=>({dataset:{fieldFormMap:JSON.stringify([row])}})},toast:()=>{},
      shareOrDownloadSafetySheet:()=>{throw Error('UNEXPECTED_EXPORT');},shareProjectJha:()=>{throw Error('UNEXPECTED_EXPORT');},
      savedPayrollExpenseExportDocument:()=>{throw Error('UNEXPECTED_EXPORT');},downloadHtmlDocument:()=>{throw Error('UNEXPECTED_EXPORT');}};
    vm.createContext(c);vm.runInContext(source,c,{timeout:200});c.saveFieldFormDocumentToFiles(row.id);
  }
});

test('manual edit uses the protected client with document data only and no direct write permission',async()=>{
  const f=queuedSaveScreenFixture(true),attempts=[];
  f.c.employeeCenterAuthGeneration=0;
  f.c.editingFieldFormId='sheet-1';f.c.editingFieldFormProjectId='p';f.c.console.error=()=>{};
  f.c.doc=(_db,...parts)=>parts;
  const rules=fs.readFileSync(new URL('../firestore.rules',import.meta.url),'utf8');
  const fieldRules=rules.slice(rules.indexOf('match /fieldForms/{formId}'));
  assert.match(fieldRules,/^match \/fieldForms\/\{formId\} \{\s*allow read, write: if false;/);
  f.c.protectedRecords.save=async(id,kind,patch,recordId)=>{
    attempts.push({path:['projects',id,kind,recordId],patch});
    assert.deepEqual(Object.keys(patch),['documentData']);
  };
  await f.run('manual');assert.equal(attempts.length,1);assert.deepEqual(attempts[0].path,['projects','p','fieldForms','sheet-1']);
  assert.equal(attempts[0].patch.documentData.items_discussed,f.inputs.items_discussed);assert.equal(Object.hasOwn(attempts[0].patch,'localUpdatedAt'),false);
  assert.equal(Object.hasOwn(attempts[0].patch,'submittedBy'),false);assert.equal(Object.hasOwn(attempts[0].patch,'formKey'),false);
  assert.equal(f.calls.writes.length,0);assert.equal(f.counters.loads,1);assert.equal(f.calls.toasts.at(-1),'Daily safety sheet updated in project.');
});

test('manual edit refuses changed project and suppresses late success after account or editor replacement',async()=>{
  for(const transition of ['wrong-project','account','editor']){
    const f=queuedSaveScreenFixture(true),gate=Promise.withResolvers();let attempts=0;
    f.c.employeeCenterAuthGeneration=0;f.c.editingFieldFormId='sheet-1';f.c.editingFieldFormProjectId=transition==='wrong-project'?'different-project':'p';
    f.c.protectedRecords.save=async()=>{attempts++;await gate.promise;};
    const pending=f.run('manual');
    if(transition==='account'){f.c.currentUser=f.c.auth.currentUser={uid:'B'};f.c.employeeCenterAuthGeneration++;}
    if(transition==='editor')f.c.editingFieldFormId='sheet-2';
    gate.resolve();await pending;
    assert.equal(attempts,transition==='wrong-project'?0:1);assert.equal(f.counters.loads,0);
    assert.ok(!f.calls.toasts.includes('Daily safety sheet updated in project.'));
  }
});

function photoReportSaveFixture(){
  const gate=Promise.withResolvers(),uploads=[],reports=[],updates=[],audits=[],controls=new Map();let first=true;
  const get=id=>{if(!controls.has(id))controls.set(id,{value:'Synthetic',disabled:false,textContent:''});return controls.get(id);};
  get('dr-photos').files=[{name:'one.png',size:1},{name:'two.png',size:2}];
  const messages=[],c={...workflowPorts,currentProject:{id:'project-A',name:'A',jobNumber:'A-1'},currentUser:{uid:'actor-A',displayName:'A'},auth:{currentUser:{uid:'actor-A'}},employeeCenterAuthGeneration:0,
    document:{getElementById:get},requireCloudConnection:()=>true,db:{},storage:{},ref:(_s,p)=>p,
    uploadBytes:async(p)=>{uploads.push(p);if(first){first=false;await gate.promise;}},getDownloadURL:async p=>'synthetic:'+p,
    collection:(_db,...p)=>p,doc:(_db,...p)=>p,serverTimestamp:()=> 'synthetic-time',arrayUnion:(...v)=>v,
    protectedRecords:{save:async(id,kind,value)=>{reports.push({path:['projects',id,kind],value});return{id:'report'};}},updateDoc:async(path,value)=>updates.push({path,value}),
    logAuditEvent:async(name,value)=>audits.push({name,value}),closeModal(){},loadProjectReports:async()=>{},loadProjectPhotos(){},toast:v=>messages.push(v),console:{error(){}}};
  vm.createContext(c);vm.runInContext(section(page,'  async function saveDailyReportV2(', '  function refreshAiSafetyProjectOptions('),c);
  return {c,gate,uploads,reports,updates,audits,get,messages};
}

test('photo report retires asynchronous work after account project or auth-epoch transition without replacement writes',async()=>{
  for(const change of ['project','account','epoch','ABA','in-place-id']){
    const m=photoReportSaveFixture(),pending=m.c.saveDailyReportV2();assert.equal(m.uploads.length,1);
    if(change==='project')m.c.currentProject={id:'project-B',name:'B'};
    if(change==='account')m.c.currentUser=m.c.auth.currentUser={uid:'actor-B'};
    if(change==='epoch')m.c.employeeCenterAuthGeneration++;
    if(change==='ABA')m.c.currentProject={id:'project-A',name:'A'}; // Reopened project is a different selection object.
    if(change==='in-place-id')m.c.currentProject.id='project-B';
    m.gate.resolve();await pending;
    assert.equal(m.uploads.length,1);assert.match(m.uploads[0],/^projects\/project-A\/dailyReports\//);
    assert.equal(m.reports.length,0);assert.equal(m.updates.length,0);assert.equal(m.audits.length,0);assert.deepEqual(m.messages,[]);
    assert.equal(m.get('save-daily-report-btn').disabled,false);
  }
});

test('photo report keeps initial actor project and complete form values and restores its own button on success',async()=>{
  const m=photoReportSaveFixture(),pending=m.c.saveDailyReportV2();m.get('dr-work').value='Changed later';
  m.gate.resolve();await pending;
  assert.equal(m.uploads.length,2);assert.ok(m.uploads.every(p=>p.startsWith('projects/project-A/dailyReports/')));
  assert.equal(m.reports.length,1);assert.deepEqual(Array.from(m.reports[0].path),['projects','project-A','reports']);
  assert.equal(m.reports[0].value.work_description,'Synthetic');assert.equal(m.reports[0].value.submittedBy,'actor-A');
  assert.equal(m.reports[0].value.photoCount,2);assert.equal(m.updates[0].path[1],'project-A');assert.equal(m.audits[0].value.projectId,'project-A');
  assert.equal(m.get('save-daily-report-btn').disabled,false);assert.deepEqual(m.messages,['Daily report saved']);
});

test('hold during photo upload stops later writes without deleting the uploaded object',async()=>{
  const f=photoReportSaveFixture(),pending=f.c.saveDailyReportV2();assert.equal(f.uploads.length,1);
  f.c.PAL_FIELD_WORKFLOW_DELIVERY_MODE='hold';f.gate.resolve();await pending;
  assert.equal(f.uploads.length,1);assert.equal(f.reports.length,0);assert.equal(f.updates.length,0);assert.equal(f.audits.length,0);
  assert.equal(f.get('save-daily-report-btn').disabled,false);
});

test('signed and malformed daily sheets cannot enter legacy overwrite editor and remain intact',async()=>{
  for(const data of [{supervisor_signature:'Signed'},{signIns:[{signature:'Signed'}]},{signIns:{}},null]){
    assert.equal(dailySafetyRequiresRevision(data),true);
    const rows=[{id:'signed',projectId:'p',formKey:'daily-safety-meeting',documentData:data}],before=JSON.stringify(rows),f=dailySafetyEditor(rows);
    const prompts=[];f.c.prompt=text=>{prompts.push(text);return null;};
    await f.c.editFieldFormDailySafety('signed');
    assert.equal(f.c.editingFieldFormId,'OLD_ID');assert.deepEqual(f.actions,[]);assert.equal(JSON.stringify(rows),before);
    assert.equal(prompts.length,1);assert.match(prompts[0],/separate unsigned correction/);
  }
});

test('signed edit cannot overwrite through actual save even if editor invocation is bypassed',async()=>{
  const f=queuedSaveScreenFixture(true);f.c.editingFieldFormId='old';f.c.editingFieldFormProjectId='p';
  f.inputs.supervisor_signature='Signed';let updates=0;f.c.updateDoc=async()=>updates++;
  const before=JSON.stringify(f.inputs);await f.run('manual');
  assert.equal(updates,0);assert.equal(f.calls.writes.length,0);assert.equal(JSON.stringify(f.inputs),before);
  assert.equal(f.calls.toasts.at(-1),DAILY_SAFETY_REVISION_REQUIRED);
});

test('direct report and manual JHA entry points gate before provider effects; secure ports include delivery hold',async()=>{
  const c={...workflowPorts,PAL_FIELD_WORKFLOW_DELIVERY_MODE:'hold'};vm.createContext(c);
  vm.runInContext(section(home,'    async function saveDailyReportToFirestore()', '    window.saveForm ='),c);
  assert.equal((await c.saveDailyReportToFirestore()).reason,'workflow-hold');
  for(const name of ['saveDailyReportV2','saveManualDailySafetySheet','submitJhaToProject','uploadJhaFile']){
    const start=page.indexOf('  async function '+name+'(');assert.ok(start>0);
    assert.match(page.slice(start,start+260),/fieldWorkflowWriteAllowed\(PAL_FIELD_WORKFLOW_DELIVERY_MODE,'legacy'\)/);
  }
  assert.ok(home.includes("readActivationMode:()=>fieldWorkflowWriteAllowed(PAL_FIELD_WORKFLOW_DELIVERY_MODE,'secure')"));
  assert.ok(home.includes("result.reason === 'workflow-hold'"));
});

test('late report acknowledgement cannot update replacement project photos or audit and transport errors stay fixed',async()=>{
  const m=photoReportSaveFixture(),ack=Promise.withResolvers(),entered=Promise.withResolvers();
  m.c.protectedRecords.save=async(id,kind,value)=>{m.reports.push({path:['projects',id,kind],value});entered.resolve();await ack.promise;return{id:'synthetic-committed'};};
  const pending=m.c.saveDailyReportV2();m.gate.resolve();await entered.promise;
  m.c.currentProject={id:'project-B',name:'B'};ack.resolve();await pending;
  assert.equal(m.reports.length,1);assert.equal(m.updates.length,0);assert.equal(m.audits.length,0);assert.deepEqual(m.messages,[]);
  const failed=photoReportSaveFixture();failed.c.uploadBytes=async()=>{throw Error('PRIVATE_PROVIDER_DETAIL');};
  await failed.c.saveDailyReportV2();assert.equal(failed.messages.length,1);assert.match(failed.messages[0],/not confirmed/);
  assert.doesNotMatch(failed.messages[0],/PRIVATE/);assert.equal(failed.reports.length,0);assert.equal(failed.get('save-daily-report-btn').disabled,false);
});

test('JHA UI validator rejects the exact configured strict Storage size boundary',()=>{
  const c={JHA_UPLOAD_MAX_BYTES:25*1024*1024,JHA_ALLOWED_UPLOAD_EXTENSIONS:['pdf']};vm.createContext(c);
  vm.runInContext(section(page,'  function validateJhaUploadFile(', '  async function uploadJhaFile('),c);
  const limit=c.JHA_UPLOAD_MAX_BYTES;
  assert.equal(c.validateJhaUploadFile({name:'synthetic.pdf',size:limit-1}), '');
  assert.match(c.validateJhaUploadFile({name:'synthetic.pdf',size:limit}), /too large/);
  assert.match(c.validateJhaUploadFile({name:'synthetic.pdf',size:limit+1}),/too large/);
  const rules=fs.readFileSync(new URL('../storage.rules',import.meta.url),'utf8');
  assert.match(rules,/request\.resource\.size < maxBytes/);assert.match(rules,/isSafeUpload\(25 \* 1024 \* 1024\)/);
  assert.equal(limit<25*1024*1024,false); // Arithmetic projection, not rule-engine acceptance.
});

test('obsolete photo save completion cannot release a newer save button or publish its partial report',async()=>{
  const m=photoReportSaveFixture(),first=m.c.saveDailyReportV2(),secondGate=Promise.withResolvers();
  m.c.uploadBytes=async p=>{m.uploads.push(p);await secondGate.promise;};
  const second=m.c.saveDailyReportV2();m.gate.resolve();await first;
  assert.equal(m.get('save-daily-report-btn').disabled,true);assert.equal(m.reports.length,0);
  secondGate.resolve();await second;assert.equal(m.reports.length,1);
  assert.equal(m.get('save-daily-report-btn').disabled,false);assert.deepEqual(m.messages,['Daily report saved']);
});

test('weekly toolbox export respects cache precedence and exact fallback data', () => {
  const source = section(page,
    '  function findProjectFieldForm(',
    '  function openFieldFormDetail(');

  for (const useCache of [true, false]) {
    const makeRow = label => ({
      id: 'weekly-exact',
      projectId: 'project-a',
      formKey: 'weekly-toolbox-talk',
      documentData: {
        topic: `Incident Reporting — ${label}`,
        languages: label === 'CACHE' ? ['English'] : ['Polish'],
        rows: [{
          row: 1,
          printName: `Synthetic ${label}`,
          signature: `Synthetic mark ${label}`
        }]
      }
    });
    const cached = makeRow('CACHE');
    const fallback = makeRow('FALLBACK');
    const cacheBefore = JSON.stringify(cached);
    const fallbackBefore = JSON.stringify(fallback);
    const expected = useCache ? cacheBefore : fallbackBefore;
    const stored = JSON.stringify([fallback]);
    const selectors = [], downloads = [], messages = [];
    let datasetReads = 0, generatorCalls = 0;
    let routedArgument, argumentAtEntry;

    const list = {
      dataset: {
        get fieldFormMap() {
          datasetReads++;
          return stored;
        }
      }
    };
    const c = {
      canUseLegacyFieldForm,
      currentProjectFieldForms: useCache ? [cached] : [],
      document: {
        getElementById(id) {
          selectors.push(id);
          assert.equal(id, 'field-forms-list');
          return list;
        }
      },
      toast: value => messages.push(value),
      shareOrDownloadSafetySheet: () =>
        assert.fail('Unexpected daily-safety route'),
      shareProjectJha: () => assert.fail('Unexpected JHA route'),
      savedPayrollExpenseExportDocument: value => {
        generatorCalls++;
        routedArgument = value; // Retain actual object, including parsed fallback.
        argumentAtEntry = JSON.stringify(value);
        assert.equal(argumentAtEntry, expected);
        return {
          fileName: 'synthetic-toolbox.html',
          html: 'NO_REAL_EXPORT'
        };
      },
      downloadHtmlDocument: (...args) => downloads.push(args)
    };

    vm.createContext(c);
    vm.runInContext(source, c, { timeout: 200 });
    c.saveFieldFormDocumentToFiles('weekly-exact');

    assert.deepEqual(selectors, ['field-forms-list']);
    assert.equal(datasetReads, useCache ? 0 : 1);
    assert.equal(generatorCalls, 1);
    if (useCache) assert.equal(routedArgument, cached);
    else assert.notEqual(routedArgument, fallback);

    // Check the actual routed object after the remaining router code ran.
    assert.equal(JSON.stringify(routedArgument), argumentAtEntry);
    assert.equal(JSON.stringify(routedArgument), expected);
    assert.equal(JSON.stringify(cached), cacheBefore);
    assert.equal(JSON.stringify(fallback), fallbackBefore);
    assert.deepEqual(downloads, [[
      'synthetic-toolbox.html',
      'NO_REAL_EXPORT',
      'Document saved to files.'
    ]]);
    assert.deepEqual(messages, []);
  }
});
