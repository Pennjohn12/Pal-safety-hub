import fs from 'node:fs';
import {createHash} from 'node:crypto';
const root=new URL('../',import.meta.url);
export function buildIssue2MfaBrowserFixture({navigation=false}={}){
  const files=['projects.html','assets/js/security/privileged-sms-mfa.js',
    'assets/js/security/privileged-sms-mfa-sdk-adapter.js','assets/js/security/project-mfa-verification.js',
    'assets/js/security/project-record-client.js','assets/js/security/project-access-panel.js',
    'assets/js/security/project-payroll-panel.js','tests/issue2-mfa-browser-harness.js'];
  if(navigation)files.push('tests/issue2-project-listener-harness.js');
  const source=Object.fromEntries(files.map(file=>[file,fs.readFileSync(new URL(file,root),'utf8')]));
  const page=source[files[0]],names=['openCurrentProjectPayroll','openCurrentProjectAccess'];
  const extract=name=>{const start=page.search(new RegExp('^  (?:async )?function '+name+'\\(','m'));if(start<0)throw Error('Missing page caller');const tail=page.slice(start),end=/^  }\r?$/m.exec(tail);if(!end)throw Error('Missing caller boundary');return tail.slice(0,end.index+end[0].length);};
  const detail=navigation?['openProject','refreshProjectDetail','backToProjects','canUserAccessProject','isCurrentProjectAdmin']:[];
  const markup=navigation?'<section id="view-detail" hidden><h2 id="detail-project-name"></h2>'+
    '<button id="project-access-admin-button" hidden>Project access</button><button id="project-payroll-read-button" hidden>View Protected Payroll</button>'+
    ['detail-project-meta','detail-info-name','detail-info-job','detail-info-location','detail-info-status','detail-info-created-by'].map(id=>'<div id="'+id+'"></div>').join('')+'</section>':'';
  // Module closures preserve private names such as deny/UID across the two
  // existing MFA modules. Only their explicit exports cross each closure.
  const module=(file,exports)=>'{\n'+source[file].replace(/^import[^\n]*\n/gm,'').replace(/^export /gm,'')+'\nObject.assign(window.__modules,{'+exports.join(',')+'});\n}\n';
  const scripts=['window.__modules={};',
    module(files[1],['createPrivilegedSmsMfaController']),
    'const {createPrivilegedSmsMfaController}=window.__modules;',
    module(files[2],['createPrivilegedSmsMfaSdkAdapter','validPhoneEnrollmentId']),
    'const {createPrivilegedSmsMfaSdkAdapter,validPhoneEnrollmentId}=window.__modules;',
    module(files[3],['createProjectMfaVerification']),
    'const {createProjectMfaVerification}=window.__modules;',
    module(files[4],['PROJECT_PERMISSION_LABELS','canApproveProjectAccess','canViewProjectPayroll','createProjectRecordClient']),
    'const {PROJECT_PERMISSION_LABELS,canApproveProjectAccess,canViewProjectPayroll,createProjectRecordClient}=window.__modules;',
    module(files[5],['openProjectAccessPanel']),
    'const {openProjectAccessPanel}=window.__modules;',
    module(files[6],['openProjectPayrollPanel']),
    'const {openProjectPayrollPanel}=window.__modules;',
    ...names.map(extract),source[files[7]],
    ...(navigation?['{',...detail.map(extract),source[files[8]],'}']:[])].join('\n');
  if(/<\/script/i.test(scripts))throw Error('Script boundary');
  const html='<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">'+
    '<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; script-src \'unsafe-inline\'; style-src \'unsafe-inline\'; connect-src \'none\'; img-src data:; object-src \'none\'; base-uri \'none\'; form-action \'none\'">'+
    '<title>Issue 2 identity verification check</title><style>body{font:16px Arial;padding:20px;color:#18324c}button{margin:8px 5px;padding:10px;max-width:100%;white-space:normal}input,textarea,select{font:inherit;max-width:100%;box-sizing:border-box}label{display:block;margin:12px 0}dialog::backdrop{background:#0005}[hidden]{display:none!important}</style></head><body>'+
    '<h1>Project identity verification</h1><p>Synthetic accounts, passwords, codes and records only. No Firebase services are connected.</p>'+markup+'<button id="sample-payroll">Protected payroll</button><button id="sample-access">Project access</button><p id="sample-status"></p><script>'+scripts+'</script></body></html>';
  return {html,functions:[...names,...detail],sourcePins:files.map(file=>({file,sha256:createHash('sha256').update(source[file]).digest('hex')}))};
}
