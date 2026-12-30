const $=(id)=>document.getElementById(id);
const api=async(path,options={})=>{const r=await fetch(path,{headers:{'Content-Type':'application/json'},...options});const d=await r.json();if(!r.ok)throw new Error(d.error||'Request failed');return d};
const short=v=>v?v.length>24?v.slice(0,12)+'...'+v.slice(-10):v:'-';
const escapeHtml=value=>String(value??'').replace(/[&<>"']/g,char=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[char]));
function showPage(name){document.querySelectorAll('.page').forEach(p=>p.classList.remove('active'));$(name).classList.add('active');document.querySelectorAll('.nav').forEach(n=>n.classList.toggle('active',n.dataset.page===name));const titles={overview:'System Overview',issue:'Department Dashboard',citizen:'Citizen Verification',explorer:'Public Transparency Log',monitor:'Independent Monitor',attack:'Attack Simulation Console'};$('pageTitle').textContent=titles[name];if(name==='issue')loadIssued();if(name==='explorer')loadLeaves();if(name==='overview')loadOverview();if(name==='monitor')runMonitor()}
document.querySelectorAll('.nav').forEach(n=>n.onclick=()=>showPage(n.dataset.page));
async function loadOverview(){
  const [stats,checkpoint,audit,docs]=await Promise.all([api('/api/stats'),api('/api/checkpoint'),api('/api/audit'),api('/api/documents')]);
  $('stats').innerHTML=[['documents','Synthetic records indexed'],['leaves','Transparency leaves'],['departments','Departments'],['amendments','Amendments'],['revocations','Revocations']].map(([k,l])=>`<div class="stat"><b data-count="${stats[k]||0}">0</b><span>${l}</span></div>`).join('');
  $('stats').querySelectorAll('[data-count]').forEach(node=>animateCount(node,Number(node.dataset.count)));
  $('latestCheckpoint').innerHTML=`<b>Size ${checkpoint.treeSize}</b><br><br>Root: <span>${short(checkpoint.merkleRoot)}</span><br>Log: ${checkpoint.logId}<br>Signature: ${checkpoint.signatureValid?'VALID':'INVALID'}<br>Timestamp: ${checkpoint.timestamp}`;
  $('recentAudit').innerHTML=audit.slice(0,5).map(a=>`<div class="timeline-item"><b>${escapeHtml(a.eventType)}</b><span>${escapeHtml(a.documentId||'System')} · ${escapeHtml(short(a.evidence))}</span></div>`).join('');
  renderUsageChart(docs);
}
function animateCount(node,target){const started=performance.now(),duration=650;function frame(now){const progress=Math.min((now-started)/duration,1);node.textContent=Math.round(target*(1-Math.pow(1-progress,3)));if(progress<1)requestAnimationFrame(frame)}requestAnimationFrame(frame)}
function renderUsageChart(docs){
  const metric=$('usageMetric').value;
  const values=metric==='department'?docs.map(d=>d.department):metric==='category'?docs.map(d=>d.category):docs.map(d=>d.status);
  const counts=new Map();
  docs.forEach((doc,index)=>{const label=values[index]||'Unknown';if(!counts.has(label))counts.set(label,[]);counts.get(label).push(doc.id)});
  const groups=[...counts.entries()].sort((a,b)=>b[1].length-a[1].length||a[0].localeCompare(b[0]));
  const max=Math.max(1,...groups.map(([,ids])=>ids.length));
  $('usageChart').innerHTML=groups.map(([label,ids],index)=>`<button class="usage-row" data-group-index="${index}" aria-label="${escapeHtml(label)}: ${ids.length} synthetic records"><span class="usage-label">${escapeHtml(label)}</span><span class="usage-track"><span class="usage-fill" style="--bar-width:${Math.max(4,ids.length/max*100)}%;--bar-delay:${index*70}ms"></span></span><b>${ids.length}</b></button>`).join('');
  $('usageChart').querySelectorAll('.usage-row').forEach(row=>row.addEventListener('click',()=>{const [label,ids]=groups[Number(row.dataset.groupIndex)];$('usageDetails').textContent=`${label}: ${ids.length} synthetic records indexed (${ids.join(', ')}).`;document.querySelectorAll('.usage-row').forEach(item=>item.classList.toggle('selected',item===row))}));
  $('usageDetails').textContent=`${docs.length} synthetic demo records indexed. No real citizen records are included.`;
}
let registeredDocuments=[];
let activeReceipt=null;
function documentData(doc){try{return JSON.parse(doc.dataJson||'{}')}catch{return {}}}
async function loadIssued(){registeredDocuments=await api('/api/documents');renderIssuedDocuments()}
function renderIssuedDocuments(){
  const query=$('documentSearch').value.trim().toLowerCase();
  const status=$('documentStatusFilter').value;
  const rows=registeredDocuments.filter(doc=>{const data=documentData(doc);const haystack=[doc.id,doc.subjectName,doc.category,doc.department,data.district].join(' ').toLowerCase();return (!query||haystack.includes(query))&&(!status||doc.status===status)});
  $('issuedRecords').innerHTML=rows.length?`<table><thead><tr><th>Certificate ID</th><th>Citizen Name</th><th>Document Type</th><th>Department</th><th>Registration Date</th><th>Verification Status</th><th>Actions</th></tr></thead><tbody>${rows.map(doc=>{const data=documentData(doc);return `<tr><td>${escapeHtml(doc.id)}</td><td>${escapeHtml(doc.subjectName)}</td><td>${escapeHtml(doc.category)}</td><td>${escapeHtml(doc.department)}</td><td>${escapeHtml(new Date(data.registrationTimestamp||doc.issuedAt).toLocaleDateString())}</td><td><span class="record-status">${escapeHtml(doc.status)}</span></td><td class="row-actions"><button type="button" data-view="${escapeHtml(doc.id)}">View Details</button><button type="button" data-receipt="${escapeHtml(doc.id)}">Receipt</button><button type="button" data-verify="${escapeHtml(doc.id)}">Verify</button></td></tr>`}).join('')}</tbody></table>`:'<p class="muted empty-results">No matching registrations.</p>';
  $('issuedRecords').querySelectorAll('[data-view]').forEach(button=>button.onclick=()=>viewRegisteredDocument(button.dataset.view));
  $('issuedRecords').querySelectorAll('[data-receipt]').forEach(button=>button.onclick=()=>openDocumentReceipt(button.dataset.receipt));
  $('issuedRecords').querySelectorAll('[data-verify]').forEach(button=>button.onclick=()=>{showPage('citizen');$('verifyId').value=button.dataset.verify;verifyId(button.dataset.verify)});
}
$('documentSearch').addEventListener('input',renderIssuedDocuments);
$('documentStatusFilter').addEventListener('change',renderIssuedDocuments);
$('issueDate').value=new Date(Date.now()-new Date().getTimezoneOffset()*60000).toISOString().slice(0,10);
$('registrationForm').addEventListener('submit',async event=>{
  event.preventDefault();
  const button=$('issueButton');
  const file=$('certificatePdf').files[0];
  if(file&&(!file.name.toLowerCase().endsWith('.pdf')||file.size>1024*1024)){showRegistrationMessage('Use a PDF file no larger than 1 MB.','error');return}
  if($('expiryDate').value&&$('expiryDate').value<$('issueDate').value){showRegistrationMessage('Expiry Date must be on or after Issue Date.','error');return}
  button.disabled=true;button.textContent='Registering and signing...';$('receiptPreview').hidden=true;$('issueResult').innerHTML='';
  try{
    const body={
      department:$('department').value,
      category:$('category').value,
      holder:$('holder').value.trim(),
      citizenFullName:$('holder').value.trim(),
      district:$('district').value.trim(),
      issueDate:$('issueDate').value,
      issuedAt:new Date(`${$('issueDate').value}T12:00:00`).toISOString(),
      registrationTimestamp:new Date().toISOString(),
      remarks:$('remarks').value.trim()
    };
    if($('expiryDate').value)body.expiryDate=$('expiryDate').value;
    if(file){body.certificatePdfFileName=file.name;body.certificatePdfDataUrl=await fileAsDataUrl(file)}
    const doc=await api('/api/issue',{method:'POST',body:JSON.stringify(body)});
    $('certificateId').value=doc.id;$('actionDocumentId').value=doc.id;
    showRegistrationMessage(`Document ${doc.id} registered, hashed, signed, and appended to the transparency log.`,'success');
    let receipt={documentId:doc.id,recordHash:doc.recordHash,proof:[],checkpoint:null};
    try{receipt=await api('/api/receipt/'+encodeURIComponent(doc.id))}catch(receiptError){receipt.checkpoint=await api('/api/checkpoint').catch(()=>null);receipt.receiptNotice=`Detailed proof endpoint unavailable: ${receiptError.message}`}
    renderIssuedReceipt(doc,receipt);
    await loadIssued();
  }catch(e){showRegistrationMessage(`Registration failed: ${e.message}`,'error')}
  finally{button.disabled=false;button.textContent='Register Document'}
});
function showRegistrationMessage(message,type){$('issueResult').innerHTML=`<div class="${type==='success'?'success':'alert-box'} registration-message">${escapeHtml(message)}</div>`}
async function fileAsDataUrl(file){const bytes=new Uint8Array(await file.arrayBuffer());let binary='';for(let offset=0;offset<bytes.length;offset+=8192)binary+=String.fromCharCode(...bytes.subarray(offset,offset+8192));return `data:application/pdf;base64,${btoa(binary)}`}
function buildReceipt(doc,receipt){
  const verificationUrl=new URL('/?verify='+encodeURIComponent(doc.id),location.origin).href;
  const qrUrl=new URL('/api/qr?data='+encodeURIComponent(verificationUrl),location.origin).href;
  const data=documentData(doc);
  return {documentId:doc.id,documentType:doc.category,department:doc.department,registrationTimestamp:data.registrationTimestamp||doc.issuedAt,recordHash:doc.recordHash,proof:receipt.proof||[],checkpoint:receipt.checkpoint||null,verificationUrl,qrUrl,district:data.district,holder:doc.subjectName,receiptNotice:receipt.receiptNotice||''};
}
function renderIssuedReceipt(doc,receipt){
  activeReceipt=buildReceipt(doc,receipt);
  const checkpointText=activeReceipt.checkpoint?`Signed checkpoint · tree size ${activeReceipt.checkpoint.treeSize}`:'Checkpoint information is temporarily unavailable';
  $('receiptPreview').innerHTML=`<div class="receipt-heading"><div class="receipt-brand-mark">BTL</div><div><p class="eyebrow">BHARAT TRUST LOG</p><h3>Document Verification Receipt</h3></div><span class="receipt-chip">REGISTERED</span></div><div class="receipt-content"><div class="receipt-fields"><p><span>Certificate ID</span><strong>${escapeHtml(activeReceipt.documentId)}</strong></p><p><span>Document Type</span><strong>${escapeHtml(activeReceipt.documentType)}</strong></p><p><span>Issuing Department</span><strong>${escapeHtml(activeReceipt.department)}</strong></p><p><span>Registration Timestamp</span><strong>${escapeHtml(activeReceipt.registrationTimestamp)}</strong></p><p><span>SHA-256 Hash</span><code>${escapeHtml(short(activeReceipt.recordHash))}</code></p><p><span>Transparency Proof</span><strong>${activeReceipt.proof.length} inclusion steps · ${escapeHtml(checkpointText)}</strong></p></div><img class="receipt-qr" src="${escapeHtml(activeReceipt.qrUrl)}" alt="QR code linking to citizen verification for ${escapeHtml(activeReceipt.documentId)}"></div>${activeReceipt.receiptNotice?`<p class="muted receipt-note">${escapeHtml(activeReceipt.receiptNotice)}</p>`:''}<div class="receipt-actions"><button type="button" data-receipt-pdf>Download Receipt as PDF</button><button type="button" data-qr-png>Download QR Code as PNG</button><button type="button" data-print-receipt>Print Receipt</button><button type="button" data-copy-url>Copy Verification URL</button></div><p class="copy-status muted" aria-live="polite"></p>`;
  $('receiptPreview').hidden=false;
  $('receiptPreview').querySelector('[data-receipt-pdf]').onclick=()=>printReceipt(activeReceipt);
  $('receiptPreview').querySelector('[data-print-receipt]').onclick=()=>printReceipt(activeReceipt);
  $('receiptPreview').querySelector('[data-qr-png]').onclick=()=>downloadQrPng(activeReceipt);
  $('receiptPreview').querySelector('[data-copy-url]').onclick=()=>copyVerificationUrl(activeReceipt);
}
async function openDocumentReceipt(id){try{const doc=await api('/api/document/'+encodeURIComponent(id));let receipt={proof:[],checkpoint:null};try{receipt=await api('/api/receipt/'+encodeURIComponent(id))}catch(receiptError){receipt.receiptNotice=`Detailed proof endpoint unavailable: ${receiptError.message}`;try{receipt.checkpoint=await api('/api/checkpoint')}catch(checkpointError){receipt.receiptNotice+=` · Checkpoint unavailable: ${checkpointError.message}`}}renderIssuedReceipt(doc,receipt);$('receiptPreview').scrollIntoView({behavior:'smooth',block:'center'})}catch(e){showRegistrationMessage(`Could not load receipt: ${e.message}`,'error')}}
async function viewRegisteredDocument(id){try{const doc=await api('/api/document/'+encodeURIComponent(id));const data=documentData(doc);const image=typeof data.imageUrl==='string'&&data.imageUrl.startsWith('data:image/')?`<img class="document-image" src="${escapeHtml(data.imageUrl)}" alt="Synthetic certificate image">`:'';const pdfButton=data.certificatePdfDataUrl?`<button type="button" data-download-pdf>Download uploaded PDF (${escapeHtml(data.certificatePdfFileName||'certificate.pdf')})</button>`:'';$('documentDetails').innerHTML=`<div class="success detail-card"><div><p class="eyebrow">RECORD DETAILS</p><h3>${escapeHtml(doc.id)} · ${escapeHtml(doc.category)}</h3><p><b>Name:</b> ${escapeHtml(doc.subjectName)}</p><p><b>Department:</b> ${escapeHtml(doc.department)}</p><p><b>District:</b> ${escapeHtml(data.district||'Not supplied')}</p><p><b>Issue date:</b> ${escapeHtml(data.issueDate||doc.issuedAt)}</p><p><b>Expiry date:</b> ${escapeHtml(data.expiryDate||'None')}</p><p><b>Remarks:</b> ${escapeHtml(data.remarks||'None')}</p><p class="hash">${escapeHtml(doc.recordHash)}</p>${pdfButton}</div>${image}</div>`;const downloadButton=$('documentDetails').querySelector('[data-download-pdf]');if(downloadButton)downloadButton.onclick=()=>downloadCertificatePdf(data);$('documentDetails').scrollIntoView({behavior:'smooth',block:'nearest'})}catch(e){$('documentDetails').innerHTML=`<div class="alert-box">${escapeHtml(e.message)}</div>`}}
function downloadCertificatePdf(data){const parts=data.certificatePdfDataUrl.split(',');const binary=atob(parts[1]);const bytes=new Uint8Array(binary.length);for(let i=0;i<binary.length;i++)bytes[i]=binary.charCodeAt(i);const blob=new Blob([bytes],{type:'application/pdf'});const link=document.createElement('a');link.href=URL.createObjectURL(blob);link.download=data.certificatePdfFileName||'certificate.pdf';link.click();setTimeout(()=>URL.revokeObjectURL(link.href),1000)}
function printReceipt(receipt){const popup=window.open('','_blank','width=800,height=900');if(!popup){$('issueResult').innerHTML='<div class="alert-box">Allow pop-ups to print or save this receipt as PDF.</div>';return}popup.document.write(`<!doctype html><html><head><title>${escapeHtml(receipt.documentId)} receipt</title><style>body{font-family:Arial,sans-serif;color:#10243a;padding:34px}.head{display:flex;align-items:center;gap:14px;border-bottom:5px solid #16844b;padding-bottom:15px}.mark{width:48px;height:48px;border-radius:50%;display:grid;place-items:center;background:#0c2948;color:white;font-weight:bold}.tricolor{height:5px;background:linear-gradient(90deg,#ff9933 0 33%,#fff 33% 66%,#138808 66%);border:1px solid #ddd}.row{display:flex;justify-content:space-between;gap:24px;padding:12px 0;border-bottom:1px solid #ddd}.row span{color:#5d7186}.hash{font-family:monospace;overflow-wrap:anywhere}.qr{width:190px;height:190px;object-fit:contain;margin:24px auto;display:block}.note{font-size:12px;color:#666}</style></head><body><div class=\"head\"><div class=\"mark\">BTL</div><div><small>BHARAT TRUST LOG</small><h2>Document Verification Receipt</h2></div></div><div class=\"tricolor\"></div>${[['Certificate ID',receipt.documentId],['Document Type',receipt.documentType],['Issuing Department',receipt.department],['Registration Timestamp',receipt.registrationTimestamp],['SHA-256 Hash',receipt.recordHash],['Verification URL',receipt.verificationUrl]].map(([k,v])=>`<div class=\"row\"><span>${escapeHtml(k)}</span><strong class=\"${k==='SHA-256 Hash'?'hash':''}\">${escapeHtml(v)}</strong></div>`).join('')}<img class=\"qr\" src=\"${escapeHtml(receipt.qrUrl)}\"><p class=\"note\">Synthetic demonstration receipt. Verify against the signed transparency checkpoint.</p></body></html>`);popup.document.close();setTimeout(()=>{popup.focus();popup.print()},500)}
async function downloadQrPng(receipt){try{const response=await fetch(receipt.qrUrl);if(!response.ok)throw new Error('QR image could not be generated');const blob=await response.blob();const link=document.createElement('a');link.href=URL.createObjectURL(blob);link.download=`${receipt.documentId}-verification-qr.png`;link.click();setTimeout(()=>URL.revokeObjectURL(link.href),1000)}catch(e){$('receiptPreview').querySelector('.copy-status').textContent=e.message}}
async function copyVerificationUrl(receipt){const status=$('receiptPreview').querySelector('.copy-status');try{await navigator.clipboard.writeText(receipt.verificationUrl);status.textContent='Verification URL copied.'}catch{const input=document.createElement('textarea');input.value=receipt.verificationUrl;document.body.appendChild(input);input.select();document.execCommand('copy');input.remove();status.textContent='Verification URL copied.'}}
$('correctButton').onclick=async()=>{const id=$('actionDocumentId').value;if(!id)return alert('Enter a document ID');try{await api('/api/correct',{method:'POST',body:JSON.stringify({documentId:id,reason:$('actionReason').value,changes:{holder:$('holder').value+' (Corrected)'}})});await loadIssued();alert(`${id} corrected with a new immutable version`)}catch(e){alert(e.message)}};
$('revokeButton').onclick=async()=>{const id=$('actionDocumentId').value;if(!id)return alert('Enter a document ID');try{await api('/api/revoke',{method:'POST',body:JSON.stringify({documentId:id,reason:$('actionReason').value})});await loadIssued();alert(`${id} revoked`)}catch(e){alert(e.message)}};
$('verifyButton').onclick=()=>verifyId($('verifyId').value.trim());
async function verifyId(id){
  if(!id){$('verificationResult').innerHTML='<div class="alert-box"><b>Enter a document ID</b><p>Use the ID shown on the issued document or receipt.</p></div>';return}
  $('verificationResult').innerHTML='Fetching record from the database...';
  let doc;
  try{
    doc=await api('/api/document/'+encodeURIComponent(id));
    const data=JSON.parse(doc.dataJson||'{}');
    const imageUrl=typeof data.imageUrl==='string'&&data.imageUrl.startsWith('data:image/')?data.imageUrl:'';
    $('verificationResult').innerHTML=`<div class="success document-result"><div><p class="eyebrow">DATABASE RECORD · ${escapeHtml(doc.id)}</p><h3>${escapeHtml(doc.category)}</h3><p><b>Department:</b> ${escapeHtml(doc.department)}</p><p><b>Synthetic holder:</b> ${escapeHtml(doc.subjectName)}</p><p><b>Issued:</b> ${escapeHtml(doc.issuedAt)}</p><p><b>Record status:</b> ${escapeHtml(doc.status)}</p><p><b>Version:</b> ${escapeHtml(doc.currentVersion)}</p><p class="hash">SHA-256: ${escapeHtml(doc.recordHash)}</p></div>${imageUrl?`<img class="document-image" src="${escapeHtml(imageUrl)}" alt="Synthetic document image for ${escapeHtml(doc.id)}">`:''}</div><div id="cryptoResult" class="muted">Checking cryptographic verification...</div>`;
  }catch(e){$('verificationResult').innerHTML=`<div class="alert-box"><b>NOT FOUND</b><p>No database record was found for ${escapeHtml(id)}.</p></div>`;return}
  try{
    const r=await api('/api/verify',{method:'POST',body:JSON.stringify({documentId:doc.id})});
    const cls=r.status==='VERIFIED'?'success':'alert-box';
    $('cryptoResult').className=cls;
    $('cryptoResult').innerHTML=`<b>${escapeHtml(r.status)}</b><p>${escapeHtml(r.evidence||'Record hash and transparency inclusion checked.')}</p>${r.versions?`<p>History: ${r.versions.map(v=>escapeHtml(v.version+' '+v.eventType)).join(' → ')}</p>`:''}${r.status==='VERIFIED'?`<button onclick="downloadReceipt('${escapeHtml(doc.id)}')">Download verification receipt</button>`:''}`;
    if(r.status==='VERIFIED'){
      try{
        const proof=await api('/api/proof/'+encodeURIComponent(doc.id));
        $('verificationResult').innerHTML+=`<div class="success"><b>Merkle inclusion proof</b><p>Proof steps: ${proof.proof.length}</p><p class="hash">Trusted root: ${escapeHtml(proof.root)}</p><img alt="QR verification receipt" src="/api/qr?data=${encodeURIComponent(location.origin+'/api/receipt/'+encodeURIComponent(doc.id))}"></div>`;
      }catch(proofError){$('verificationResult').innerHTML+=`<div class="alert-box"><b>Proof unavailable</b><p>${escapeHtml(proofError.message)}</p></div>`}
    }
  }catch(e){$('cryptoResult').className='verification-note';$('cryptoResult').textContent=`Record found. Cryptographic verification is temporarily unavailable: ${e.message}`}
}
$('receiptButton').onclick=()=>{$('receiptFile').files[0]?.text().then(text=>{try{const r=JSON.parse(text);verifyId(r.documentId)}catch(e){$('verificationResult').innerHTML='<div class="alert-box"><b>INCOMPLETE PROOF</b><p>The uploaded receipt is not valid JSON.</p></div>'}})};
async function downloadReceipt(id){const r=await api('/api/receipt/'+id);saveReceipt(id,r)}
function saveReceipt(id,receipt){const blob=new Blob([JSON.stringify(receipt,null,2)],{type:'application/json'});const a=document.createElement('a');a.href=URL.createObjectURL(blob);a.download=id+'-verification-receipt.json';a.click();URL.revokeObjectURL(a.href)}
async function loadLeaves(){const [leaves,checkpoint]=await Promise.all([api('/api/leaves'),api('/api/checkpoint')]);$('leafTable').innerHTML=`<p><b>Latest root:</b> <span class="hash">${checkpoint.merkleRoot}</span></p><table><thead><tr><th>Seq</th><th>Document</th><th>Event</th><th>Record hash</th></tr></thead><tbody>${leaves.map(l=>`<tr><td>${l.seq}</td><td>${l.documentId}</td><td>${l.eventType}</td><td class="hash">${l.recordHash}</td></tr>`).join('')}</tbody></table>`}
$('usageMetric').onchange=()=>api('/api/documents').then(renderUsageChart).catch(e=>$('usageDetails').textContent=e.message);
async function runMonitor(){const button=$('runMonitor');if(button){button.disabled=true;button.textContent='Recomputing integrity...'}try{renderMonitor(await api('/api/monitor'))}catch(e){$('monitorResult').innerHTML=`<div class="alert-box"><b>Monitor unavailable</b><p>${escapeHtml(e.message)}</p></div>`}finally{if(button){button.disabled=false;button.textContent='Run reconciliation'}}}
$('runMonitor').onclick=runMonitor;
function renderMonitor(alerts){$('monitorResult').innerHTML=alerts.map(a=>`<div class="${a.detectionStatus==='CLEAR'?'success':'alert-box'}"><b>${escapeHtml(a.detectionStatus||'ALERT')} ${a.attackCategory?`· ${escapeHtml(a.attackCategory)}`:''}</b><p>${escapeHtml(a.evidence||'')}</p>${a.affectedRecordId?`<p>Record: <code>${escapeHtml(a.affectedRecordId)}</code></p>`:''}${a.expectedHash?`<p class="hash">Expected: ${escapeHtml(a.expectedHash)}<br>Observed: ${escapeHtml(a.observedHash)}</p>`:''}<small>${escapeHtml(a.detectedAt||'')}</small></div>`).join('')}
document.querySelectorAll('[data-attack]').forEach(button=>button.onclick=async()=>{button.disabled=true;const original=button.textContent;button.textContent='Simulating...';$('attackResult').innerHTML='Running attack in isolated transaction...';try{const result=await api('/api/attack',{method:'POST',body:JSON.stringify({type:button.dataset.attack})});renderAttackResult(result)}catch(e){$('attackResult').innerHTML=`<div class="alert-box"><b>Simulation failed</b><p>${escapeHtml(e.message)}</p><p class="muted">Restart the backend to load the attack sandbox.</p></div>`}finally{button.disabled=false;button.textContent=original}});
function renderAttackResult(result){
  const detections=result.detection||[];
  $('attackResult').innerHTML=`<div class="simulation-outcome"><div><p class="eyebrow">SIMULATION COMPLETE · ${result.sandboxRolledBack?'RECORD CHANGES ROLLED BACK':'CHECK RESULT'}</p><h4>${escapeHtml(result.outcome)}</h4><p>Affected synthetic record: <code>${escapeHtml(result.affectedRecordId||'checkpoint pair')}</code></p></div></div>${detections.map(item=>`<div class="${item.detectionStatus==='CLEAR'?'success':'alert-box'}"><b>${escapeHtml(item.detectionStatus||'ALERT')} · ${escapeHtml(item.attackCategory||'Monitor result')}</b><p>${escapeHtml(item.evidence||'')}</p>${item.expectedHash?`<p class="hash">Expected: ${escapeHtml(item.expectedHash)}<br>Observed: ${escapeHtml(item.observedHash)}</p>`:''}</div>`).join('')}${result.conflictingCheckpoints?`<div class="split-view"><b>Conflicting signed checkpoint evidence · size ${result.conflictingCheckpoints.treeSize}</b><p>Root A: <code>${escapeHtml(result.conflictingCheckpoints.firstRoot)}</code> · signature ${result.conflictingCheckpoints.firstSignatureValid?'VALID':'INVALID'}</p><p>Root B: <code>${escapeHtml(result.conflictingCheckpoints.secondRoot)}</code> · signature ${result.conflictingCheckpoints.secondSignatureValid?'VALID':'INVALID'}</p></div>`:''}`;
  loadOverview().catch(()=>{});
}
loadOverview();
const verificationLinkId=new URLSearchParams(location.search).get('verify');
if(verificationLinkId){showPage('citizen');$('verifyId').value=verificationLinkId;verifyId(verificationLinkId)}
setInterval(()=>{if($('overview').classList.contains('active'))loadOverview().catch(()=>{})},15000);

const promotionQuotes=[
  'Trust every record. Verify every change.',
  'Tampering is inevitable. Undetected tampering is not.',
  'One signature. One root. Publicly verifiable truth.',
  'From issuance to correction, every action leaves evidence.',
  'Security that lets citizens verify, not merely trust.'
];
let quoteIndex=0;
setInterval(()=>{
  const quote=$('visionQuote');
  if(!quote)return;
  quote.classList.add('quote-out');
  setTimeout(()=>{
    quoteIndex=(quoteIndex+1)%promotionQuotes.length;
    quote.textContent=promotionQuotes[quoteIndex];
    quote.classList.remove('quote-out');
  },350);
},4200);
