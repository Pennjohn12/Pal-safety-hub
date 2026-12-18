export async function openProjectPayrollPanel({ document, projectName, current, load, schedule = setInterval, unschedule = clearInterval }) {
  if (!current()) return;
  const dialog = document.createElement('dialog');
  dialog.style.cssText = 'width:min(94vw,1000px);max-height:85vh;overflow:auto;overflow-wrap:anywhere;border:1px solid #bbc7d4;border-radius:12px;padding:20px';
  const title = document.createElement('h2'); title.textContent = 'Protected payroll — ' + projectName;
  const note = document.createElement('p'); note.textContent = 'Original signed records are preserved. Attributed time corrections are shown separately. This view requires payroll permission and recent identity verification.';
  const status = document.createElement('p'); status.textContent = 'Verifying access…'; status.setAttribute('role', 'status');
  const body = document.createElement('div'), close = document.createElement('button'); close.textContent = 'Close protected view';
  close.addEventListener('click', () => dialog.close());
  dialog.append(title, note, status, body, close); document.body.append(dialog); dialog.showModal();
  const deadline = Date.now() + 5 * 60 * 1000;
  const watch = schedule(() => { if (!current() || Date.now() >= deadline) dialog.close(); }, 250);
  dialog.addEventListener('close', () => { unschedule(watch); body.replaceChildren(); dialog.remove(); }, { once: true });
  const label = key => key.replace(/([a-z])([A-Z])/g, '$1 $2').replace(/_/g, ' ').replace(/^./, first => first.toUpperCase());
  const hidden = new Set(['source', 'dailyAccessSubmissionId', 'projectId', 'formId', 'submissionId', 'recordVersion', 'dailyAccessMaster']);
  const render = value => {
    const container = document.createElement('div');
    if (Array.isArray(value)) {
      value.forEach((row, index) => {
        const heading = document.createElement('h4'); heading.textContent = 'Entry ' + (index + 1);
        container.append(heading, render(row));
      });
    } else if (value && typeof value === 'object') {
      const list = document.createElement('dl');
      for (const [key, item] of Object.entries(value)) {
        if (hidden.has(key) || item === '') continue;
        const term = document.createElement('dt'); term.textContent = label(key); term.style.fontWeight = '600';
        const definition = document.createElement('dd'); definition.style.cssText = 'margin:4px 0 12px;overflow-wrap:anywhere';
        if (item && typeof item === 'object') definition.append(render(item));
        else definition.textContent = String(item ?? '');
        list.append(term, definition);
      }
      container.append(list);
    } else container.textContent = String(value ?? '');
    return container;
  };
  try {
    const rows = await load();
    if (!current() || !dialog.open) return;
    for (const row of rows) {
      const details = document.createElement('details'), summary = document.createElement('summary');
      summary.textContent = (row.formTitle || row.formKey) + ' — ' + (row.documentData?.date || row.localSubmittedAt || 'Saved record');
      const original = render(row.documentData || {});
      details.append(summary, original);
      if (row.timeCorrections?.length) {
        const heading = document.createElement('h3'); heading.textContent = 'Recorded corrections (original above unchanged)';
        const changes = render(row.timeCorrections); details.append(heading, changes);
      }
      body.append(details);
    }
    status.textContent = rows.length ? rows.length + ' authorized payroll records.' : 'No payroll records for this project.';
  } catch {
    if (!current() || !dialog.open) return;
    body.replaceChildren(); status.textContent = 'Payroll could not be opened. You need explicit project payroll permission and a recent MFA sign-in.';
  }
}
