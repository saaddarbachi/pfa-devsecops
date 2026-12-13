const $ = id => document.getElementById(id);
const PAGE_SIZE = 10;
let page = 1, activeFilters = {}, currentItems = [];
const scannerLabels = {"trivy-image":"Trivy Image","trivy-dependency":"Trivy Dependencies","checkov":"Checkov","owasp-zap":"OWASP ZAP","semgrep":"Semgrep","gitleaks":"Gitleaks","trivy":"Trivy"};
const severityLabels = {CRITICAL:"Critical",HIGH:"High",MEDIUM:"Medium",LOW:"Low",INFO:"Informational",UNKNOWN:"Unknown"};
const severityOrder = ["CRITICAL","HIGH","MEDIUM","LOW","INFO","UNKNOWN"];
function esc(v){return String(v ?? "").replace(/[&<>"]/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;"}[c]));}
function scannerName(v){return scannerLabels[v]||v||"Unknown";}
function getFilters(){return {search:$("search").value.trim(),severity:$("severity-filter").value,scanner:$("scanner-filter").value,status:$("status-filter").value};}
function params(extra={}){return new URLSearchParams({...activeFilters,...extra}).toString();}
function renderSummary(s){
 $("total-findings").textContent=s.total;
 $("high-count").textContent=s.by_severity.HIGH||0;
 $("info-count").textContent=s.by_severity.INFO||0;
 $("unknown-count").textContent=s.by_severity.UNKNOWN||0;
 const entries=severityOrder.map(k=>[k,s.by_severity[k]||0]).filter(x=>x[1]), max=Math.max(1,...entries.map(x=>x[1]));
 $("severity-chart").innerHTML=entries.map(([k,n])=>`<div class="severity-row"><div class="severity-label"><span>${severityLabels[k]}</span><strong>${n}</strong></div><div class="bar-track"><div class="bar-fill bar-${k}" style="width:${n/max*100}%"></div></div></div>`).join("")||'<p>No findings.</p>';
 $("scanner-list").innerHTML=["trivy-image","trivy-dependency","checkov","owasp-zap","semgrep","gitleaks"].map((k,i)=>`<div class="scanner-item"><div class="scanner-name"><span class="scanner-mark">0${i+1}</span>${scannerName(k)}</div><span class="scanner-count">${s.by_scanner[k]||0}</span></div>`).join("");
  renderScannerPage(s);
}

const scannerDescriptions = {
 "trivy-image": {
   purpose: "Container image vulnerability scanning",
   detail: "Identifies vulnerabilities in operating-system packages and application dependencies inside container images."
 },
 "trivy-dependency": {
   purpose: "Software Composition Analysis",
   detail: "Checks project dependencies for known security vulnerabilities."
 },
 "checkov": {
   purpose: "Infrastructure as Code security",
   detail: "Checks infrastructure configuration against security and compliance policies."
 },
 "owasp-zap": {
   purpose: "Dynamic Application Security Testing",
   detail: "Analyzes the running web application for potential security weaknesses."
 },
 "semgrep": {
   purpose: "Static Application Security Testing",
   detail: "Analyzes source code to identify security vulnerabilities and insecure coding patterns."
 },
 "gitleaks": {
   purpose: "Secret Detection",
   detail: "Scans source code and Git history for exposed credentials, tokens and sensitive secrets."
 }
};

function renderScannerPage(s) {
 const grid = $("scanner-detail-grid");
 if (!grid) return;

 const keys = ["trivy-image","trivy-dependency","checkov","owasp-zap","semgrep","gitleaks"];
 const total = keys.reduce((n,k) => n + (s.by_scanner[k] || 0), 0);

 $("scanner-total").textContent = keys.length;
 $("scanner-findings-total").textContent = total;

 grid.innerHTML = keys.map((key,index) => {
   const count = s.by_scanner[key] || 0;
   const meta = scannerDescriptions[key];

   return `
     <article class="scanner-detail-card">
       <div class="scanner-detail-top">
         <span class="scanner-mark">0${index+1}</span>
         <span class="scanner-detail-type">SECURITY SCANNER</span>
       </div>
       <h2>${esc(scannerName(key))}</h2>
       <p class="scanner-purpose">${esc(meta.purpose)}</p>
       <p class="scanner-description">${esc(meta.detail)}</p>
       <div class="scanner-detail-bottom">
         <div>
           <strong>${count}</strong>
           <span>FINDINGS</span>
         </div>
         <button class="scanner-open-findings" data-scanner="${key}">
           VIEW FINDINGS →
         </button>
       </div>
     </article>`;
 }).join("");

 grid.querySelectorAll(".scanner-open-findings").forEach(button => {
   button.addEventListener("click", () => {
     $("scanner-filter").value = button.dataset.scanner;
     page = 1;
     switchView("findings");
     loadFindings();
   });
 });
}

function switchView(name) {
 const allowed = ["overview","findings","scanners"];
 if (!allowed.includes(name)) name = "overview";

 document.querySelectorAll(".page-view").forEach(view => {
   view.classList.toggle("active", view.id === name + "-view");
 });

 document.querySelectorAll(".nav-link[data-view]").forEach(link => {
   const active = link.dataset.view === name;
   link.classList.toggle("active", active);
   if (active) link.setAttribute("aria-current","page");
   else link.removeAttribute("aria-current");
 });

 if (name === "overview") loadV3Intelligence();
 if (name === "findings") loadFindings();
 if (name === "scanners") loadSummary();

 window.scrollTo({top:0,behavior:"smooth"});
}

document.querySelectorAll(".nav-link[data-view]").forEach(link => {
 link.addEventListener("click", event => {
   event.preventDefault();
   const name = link.dataset.view;
   history.replaceState(null,"","#"+name);
   switchView(name);
 });
});

function ensureV2Controls(){
 if(!$("vanta-export")){const a=document.createElement("a");a.id="vanta-export";a.className="vanta-export";a.textContent="↓ EXPORT CSV";a.href="/api/findings/export";const f=document.querySelector(".filters");f.parentNode.insertBefore(a,f);}
 if(!$("vanta-pagination")){const n=document.createElement("div");n.id="vanta-pagination";n.className="vanta-pagination";document.querySelector(".table-wrap").insertAdjacentElement("afterend",n);}
}
function renderPagination(d){
 const n=$("vanta-pagination");n.innerHTML=`<button id="vanta-prev" ${d.page<=1?"disabled":""}>← Previous</button><span>PAGE <b>${d.page}</b> OF <b>${d.pages}</b> · ${d.total} RESULTS</span><button id="vanta-next" ${d.page>=d.pages?"disabled":""}>Next →</button>`;
 $("vanta-prev").onclick=()=>{if(page>1){page--;loadFindings();}};
 $("vanta-next").onclick=()=>{if(page<d.pages){page++;loadFindings();}};
}
function renderFindings(d){
 currentItems=d.items;$("finding-count").textContent=d.total;
 const first=d.total?(d.page-1)*d.per_page+1:0;
 $("table-summary").textContent=`Showing ${first}–${Math.min(d.page*d.per_page,d.total)} of ${d.total} findings`;
 $("findings-body").innerHTML=d.items.length?d.items.map((f,i)=>`<tr>
 <td><span class="finding-title">${esc(f.title)}</span><span class="finding-id">${esc(f.finding_id)}</span></td>
 <td class="scanner-cell">${esc(scannerName(f.scanner))}</td>
 <td><span class="pill pill-${esc(f.severity)}">${esc(f.severity)}</span></td>
 <td><span class="pill pill-${esc(f.status)}">${esc(f.status)}</span></td>
 <td class="location-cell" title="${esc(f.location)}">${esc(f.location||"—")}</td>
 <td><button class="detail-button" data-i="${i}">VIEW ↗</button></td></tr>`).join(""):'<tr><td colspan="6">No findings match your filters.</td></tr>';
 document.querySelectorAll(".detail-button").forEach(b=>b.onclick=()=>openDetails(currentItems[+b.dataset.i]));
 renderPagination(d);
}

function renderDescription(value) {
 const lines = String(value || "—").split(/\r?\n/);
 return `<div class="finding-description">${lines.map(line =>
   `<div>${esc(line) || "&nbsp;"}</div>`
 ).join("")}</div>`;
}

function openDetails(f){
 $("detail-content").innerHTML=`<h2>${esc(f.title)}</h2><p><span class="pill pill-${esc(f.severity)}">${esc(f.severity)}</span></p>
 ${[["IDENTIFIER",f.finding_id],["SCANNER",scannerName(f.scanner)],["STATUS",f.status],["PACKAGE",f.package||"—"],["LOCATION",f.location||"—"],["DESCRIPTION",renderDescription(f.description)],["FIRST SEEN",f.first_seen||"—"],["LAST SEEN",f.last_seen||"—"]].map(([k,v])=>`<div class="detail-field"><label>${esc(k)}</label><div class="detail-value">${k === "DESCRIPTION" ? v : esc(v)}</div></div>`).join("")}
 <div class="detail-field"><label>UPDATE STATUS</label><textarea id="vanta-comment" class="status-comment" placeholder="Add an audit note (optional)"></textarea><select id="vanta-status" class="status-select">${["OPEN","IN PROGRESS","FIXED","FALSE POSITIVE"].map(s=>`<option ${s===f.status?"selected":""}>${s}</option>`).join("")}</select><button id="vanta-save" class="save-status">SAVE STATUS</button><p id="vanta-message"></p></div>`;
 $("detail-content").insertAdjacentHTML("beforeend", '<div class="detail-field"><label>STATUS HISTORY</label><div id="vanta-history" class="vanta-history">Loading history…</div></div>');
 $("detail-overlay").classList.add("open");
 fetch(`/api/findings/${f.id}/history`).then(r=>r.json()).then(events=>{
   const target=$("vanta-history");
   target.innerHTML=events.length?events.map(e=>`<div class="history-entry"><strong>${esc(e.old_status)} → ${esc(e.new_status)}</strong><small>${esc(e.changed_at)}</small><p>${esc(e.comment||"No comment")}</p></div>`).join(""):'<p>No status changes recorded yet.</p>';
 }).catch(()=>{$("vanta-history").textContent="History unavailable";});
 $("vanta-save").onclick=async()=>{const b=$("vanta-save"),m=$("vanta-message");b.disabled=true;b.textContent="SAVING...";try{
 const r=await fetch(`/api/findings/${f.id}/status`,{method:"PATCH",headers:{"Content-Type":"application/json"},body:JSON.stringify({status:$("vanta-status").value,comment:$("vanta-comment").value})});
 const x=await r.json();if(!r.ok)throw Error(x.error||"Update failed");m.textContent="Status updated.";await Promise.all([loadSummary(),loadFindings(),loadV3Intelligence()]);const fresh=currentItems.find(z=>z.id===f.id);if(fresh)openDetails(fresh);
 }catch(e){m.textContent=e.message;b.disabled=false;b.textContent="SAVE STATUS";}};
}
async function loadSummary(){const r=await fetch("/api/summary");if(!r.ok)throw Error("Summary API error");renderSummary(await r.json());}
async function loadFindings(){activeFilters=getFilters();const r=await fetch("/api/findings?"+params({page,per_page:PAGE_SIZE}));if(!r.ok)throw Error("Findings API error");renderFindings(await r.json());}
async function loadDashboard(){try{ensureV2Controls();await Promise.all([loadSummary(),loadFindings()]);if($("system-status"))$("system-status").textContent="Online";}catch(e){if($("system-status"))$("system-status").textContent="Unavailable";$("findings-body").innerHTML=`<tr><td colspan="6">${esc(e.message)}</td></tr>`;}}
let timer;["search","severity-filter","scanner-filter","status-filter"].forEach(id=>$(id).addEventListener(id==="search"?"input":"change",()=>{clearTimeout(timer);timer=setTimeout(()=>{page=1;loadFindings();},id==="search"?250:0);}));
$("close-detail").addEventListener("click",()=>$("detail-overlay").classList.remove("open"));
$("detail-overlay").addEventListener("click",e=>{if(e.target===$("detail-overlay"))$("detail-overlay").classList.remove("open");});
loadDashboard();


async function loadV3Intelligence(){
  try{
    const r = await fetch("/api/summary");
    if(!r.ok) return;

    const s = await r.json();

    if($("v3-fixed"))
      $("v3-fixed").textContent = s.fixed;

    if($("v3-active"))
      $("v3-active").textContent = s.active;

    if($("v3-resolution"))
      $("v3-resolution").textContent =
        `Resolution rate ${s.resolution_rate}%`;

    if($("v3-duration"))
      $("v3-duration").textContent =
        s.average_scan_duration === null
          ? "—"
          : `${s.average_scan_duration}s`;

    if($("v3-mttr"))
      $("v3-mttr").textContent =
        s.mttr_days === null
          ? "—"
          : `${s.mttr_days} days`;

    if($("v3-false-positive-rate"))
      $("v3-false-positive-rate").textContent =
        `${s.false_positive_rate}%`;

    if($("v3-false-positive-count"))
      $("v3-false-positive-count").textContent =
        `False positives: ${s.false_positive_count}`;

    if($("v3-scan-list"))
      $("v3-scan-list").innerHTML =
        s.recent_scans.length
          ? s.recent_scans.map(x => `
              <div class="v3-scan-row">
                <strong>${esc(x.scanner)}</strong>
                <span>${esc(x.report_name || "Report")}</span>
                <small>${esc(x.findings_count)} findings</small>
                <small>${esc(x.started_at)}</small>
              </div>
            `).join("")
          : "No scan history recorded yet. New scans will appear here.";

  } catch(e) {
    console.error("VANTA V3 metrics:", e);
  }
}


loadV3Intelligence();

const initialView = location.hash.replace("#","");
switchView(["overview","findings","scanners"].includes(initialView) ? initialView : "overview");

async function syncGithubActions() {
    const button = $("github-sync-btn");
    const icon = $("github-sync-icon");
    const status = $("github-sync-status");

    if (!button || button.disabled) return;

    button.disabled = true;
    icon.textContent = "⟳";
    status.textContent = "Synchronizing...";

    try {
        const response = await fetch("/api/github/sync", {
            method: "POST"
        });

        const data = await response.json();

        if (!response.ok) {
            throw new Error(data.error || "Synchronization failed");
        }

        const imported = data.imported?.length || 0;
        const skipped = data.skipped?.length || 0;
        const errors = data.errors?.length || 0;

        status.textContent =
            `Imported: ${imported} | Skipped: ${skipped} | Errors: ${errors}`;

        await Promise.all([
            loadSummary(),
            loadFindings(),
            loadV3Intelligence()
        ]);

    } catch (error) {
        status.textContent = "Sync failed: " + error.message;
        console.error("VANTA GitHub sync:", error);
    } finally {
        button.disabled = false;
        icon.textContent = "↻";
    }
}

$("github-sync-btn").addEventListener("click", syncGithubActions);
