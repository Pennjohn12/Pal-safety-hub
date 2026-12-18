// Surround the real page navigation and access handlers with synthetic snapshots.
// The scoped history and storage objects never persist a project to the profile.
const noop=()=>{},history={replaceState:noop},localStorage={setItem:noop};
const linkedFieldHistoryPage=null,ordinaryFieldHistory=null,activeProjectRecordBrowserMonths={};
let unsubProjectDetail=null,currentProjectDoc=null,requestedProjectId=null;
let currentProjectFieldForms,currentProjectDocs,currentProjectPhotos,currentProjectReports;
let activeProjectFieldFormFilter,activeProjectDashboardSection,activeProjectDashboardPreviewMode,activeFieldFormsBrowserMonth;
const invalidateSensitiveDocumentReviewContext=noop,closeProtectedPayrollReview=noop,closeProjectSectionWindow=noop;
const loadProjectDocs=noop,loadProjectPhotos=noop,loadProjectReports=noop,loadProjectFieldForms=noop,loadProjectForemen=noop;
const updateProjectSummary=noop,updateProjectFieldFormSummary=noop,syncSignedTicketRequestsForProject=async()=>{};
const esc=String,capitalize=String,isOfficeRole=()=>false;
const detailNode=document.getElementById('view-detail');
document.getElementById('sample-access').hidden=true;
document.getElementById('sample-payroll').hidden=true;
function showView(id){
  projectMfaVerification.cancel();
  detailNode.hidden=id!=='view-detail';
  detailNode.classList.toggle('active',!detailNode.hidden);
}
let listener;
function onSnapshot(ref,next,error){
  if(ref.name!=='projects'||ref.id!=='job')throw Error('Unexpected subscription');
  const entry=listener={next,error,closed:false};
  return ()=>{entry.closed=true;};
}
window.issue2ProjectFixture={
  async open(mode){
    resetIdentitySample(mode);
    await openProject('job',structuredClone(currentProject));
    if(listener?.closed!==false||detailNode.hidden)throw Error('Project not loaded');
  },
  async revokePayroll(){
    const changed={...currentProject,accessVersion:5,approvedMemberUids:['admin'],
      approvedAccess:{admin:{permissions:['formsRead'],approvedBy:'admin'}}};
    await listener.next({exists:()=>true,data:()=>changed});
  },
  deny(){listener.error({code:'permission-denied',message:'Synthetic private denial'});},
  missing(){return listener.next({exists:()=>false});},
  async reopen(){
    const previous=listener;
    await openProject('job',structuredClone(currentProject));
    previous.error({code:'permission-denied'});
    if(!previous.closed||listener.closed||detailNode.hidden)throw Error('Lost the new listener');
  },
  closed(){return listener.closed&&currentProject===null&&currentProjectDoc===null&&detailNode.hidden;}
};
