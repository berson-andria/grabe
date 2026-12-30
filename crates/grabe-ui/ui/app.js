"use strict";
// Log text is attacker controlled. Every displayed value enters the DOM via textContent.
const { invoke } = window.__TAURI__.core;
const $ = (id) => document.getElementById(id);
const feed = $("feed"), detail = $("detail");
const records = new Map();
let highSeq = 0, demoRecords = [], demoIndex = 0, demoTimer = null, paused = false, demoMode = false;
let descriptions = {};
const node = (tag, cls, text) => { const e = document.createElement(tag); if (cls) e.className = cls; if (text !== undefined) e.textContent = String(text); return e; };
const path = (s) => { const bits = String(s || "").split(/[\\/]/); return bits[bits.length - 1] || "(unknown)"; };
const eventBody = (r) => r.record?.kind === "Event" ? r.record : null;
function explainTag(tag) { return tag === "UNRESOLVED" ? "Evidence could not be resolved; this is uncertainty, not a clean result." : tag; }
function renderAlert(r) {
  const b = eventBody(r); if (!b || b.decision === "Allow") return null;
  const ev = b.event, raw = ev.event, level = typeof b.decision === "object" ? (b.decision.Alert || Object.keys(b.decision)[0]) : b.decision;
  const card = node("article", `card ${String(level).toLowerCase()}`); card.dataset.eventId = String(ev.id);
  const head = node("div", "card-head"); head.append(node("span", "level", level)); head.append(node("span", "score", `score ${Number(ev.score).toFixed(2)}`));
  head.append(node("time", "time", b.timestamp)); card.append(head);
  const process = node("div", "process"); process.append(node("strong", "", path(raw.exe_path))); process.append(node("small", "", `from ${path(raw.parent_exe)} · pid ${raw.pid}`)); card.append(process);
  const actions = [...records.values()].filter((x) => x.record?.kind === "ContainmentAction" && x.record.event_id === ev.id);
  if (actions.length) card.append(node("span", "contained", "CONTAINED"));
  const tags = node("div", "tags"); [...(ev.tags ? tagNames(ev.tags) : []), ...(b.extra_tags || [])].forEach((tag) => { const chip = node("span", "tag", tag); if (tag === "UNRESOLVED") chip.title = explainTag(tag); tags.append(chip); }); if (tags.childNodes.length) card.append(tags);
  (ev.matched_rules || []).forEach((id) => card.append(node("p", "rule", `${id} · ${descriptions[id] || "Description unavailable"}`)));
  card.addEventListener("click", () => showDetail(r)); return card;
}
function tagNames(bits) {
  const names = ["REVERSE_SHELL","DATA_EXFIL","DOWNLOAD_EXEC","PERSISTENCE","RECON","OBFUSCATED","PRIV_ESC","SANDBOX_EVASION","INJECTED_CODE","MULTI_STAGE","KNOWN_THREAT","UNRESOLVED","SANDBOX_TIMEOUT","EVENT_LOSS","NLP_UNAVAILABLE","CONTENT_TRUNCATED","CMDLINE_UNAVAILABLE","PARENT_UNKNOWN","HASH_UNAVAILABLE","CRITICAL_HIT"];
  return names.filter((_, i) => (Number(bits) & (1 << i)) !== 0);
}
function showDetail(r) {
  const b = eventBody(r); if (!b) return; const ev = b.event, raw = ev.event; detail.replaceChildren();
  const dl = node("dl", "kv");
  const fields = [["Sequence", r.seq], ["Event ID", ev.id], ["Time", b.timestamp], ["Decision", JSON.stringify(b.decision)], ["Score", ev.score], ["PID", raw.pid], ["PPID", raw.ppid], ["UID", raw.uid], ["Event kind", JSON.stringify(raw.event_kind)], ["Executable", raw.exe_path], ["Parent executable", raw.parent_exe], ["Working directory", raw.cwd], ["Timestamp ns", raw.timestamp_ns], ["Cgroup", raw.cgroup_id], ["Session", raw.session_id], ["Calling address", raw.calling_address], ["Flags", raw.flags], ["Tags", tagNames(ev.tags).join(", ")], ["Extra tags", (b.extra_tags || []).join(", ")], ["Matched rules", (ev.matched_rules || []).join(", ")], ["Suppressed by", b.suppressed_by || "—"]];
  for (const [k,v] of fields) { dl.append(node("dt", "", k), node("dd", "", v ?? "—")); } detail.append(dl);
  const cmd = node("pre", "cmd", raw.cmdline || "(empty or unavailable)"); cmd.hidden = true; const reveal = node("button", "", "Show command line"); reveal.setAttribute("aria-expanded", "false"); reveal.onclick = () => { cmd.hidden = !cmd.hidden; reveal.textContent = cmd.hidden ? "Show command line" : "Hide command line"; reveal.setAttribute("aria-expanded", String(!cmd.hidden)); }; detail.append(reveal, cmd);
  detail.append(node("h3", "", "Process tree · ±60 seconds")); detail.append(buildTree(r));
}
function buildTree(selected) {
  const target = eventBody(selected); const time = Date.parse(target.timestamp); const nearby = [...records.values()].filter((r) => { const b = eventBody(r); return b && Math.abs(Date.parse(b.timestamp)-time) <= 60000; }).map((r) => ({r,b:eventBody(r)}));
  const focus = nearby.find((x) => x.r.seq === selected.seq); const parentIds = new Set(nearby.map((x) => x.b.event.event.ppid));
  const roots = nearby.filter((x) => !nearby.some((y) => y.b.event.event.pid === x.b.event.event.ppid));
  const ul = node("ul", "tree"); const add = (host, item, seen) => { if (seen.has(item.b.event.event.pid)) return; seen.add(item.b.event.event.pid); const li = node("li", item.r.seq === selected.seq ? "selected" : "", `${path(item.b.event.event.exe_path)} · pid ${item.b.event.event.pid} ← ${item.b.event.event.ppid}`); host.append(li); const children = nearby.filter((x) => x.b.event.event.ppid === item.b.event.event.pid); if (children.length) { const sub = node("ul", "tree"); li.append(sub); children.forEach((child) => add(sub, child, seen)); } };
  roots.forEach((item) => add(ul,item,new Set())); if (focus && !ul.childNodes.length) add(ul,focus,new Set()); if (!ul.childNodes.length) ul.append(node("li","muted","No nearby process records.")); return ul;
}
function timeAgo(iso) { if (!iso) return "—"; const seconds = Math.max(0, Math.floor((Date.now()-Date.parse(iso))/1000)); return seconds < 60 ? `${seconds}s ago` : seconds < 3600 ? `${Math.floor(seconds/60)}m ago` : `${Math.floor(seconds/3600)}h ago`; }
function renderAll() {
  const ordered = [...records.values()].sort((a,b) => b.seq-a.seq); feed.replaceChildren(); let alerts = 0;
  for (const r of ordered) { const card = renderAlert(r); if (card) { feed.append(card); alerts++; } }
  $("empty").hidden = alerts > 0; $("feed-count").textContent = `${alerts} alert${alerts===1?"":"s"} · ${ordered.length} records`;
  let loss=0, heartbeat=0, restarts=0, latest=null, contained=[];
  for (const r of records.values()) { const x=r.record; if (x.kind === "EventLoss") loss += Number(x.count || 0); if (x.kind === "HookHeartbeatLost") heartbeat++; if (x.kind === "DaemonRestarted") restarts++; const t=Date.parse(x.timestamp); if (Number.isFinite(t) && (latest===null || t>latest)) latest=t; if (x.kind === "ContainmentAction") contained.push(x); }
  $("loss").textContent=String(loss); $("heartbeat").textContent=String(heartbeat); $("restarts").textContent=String(restarts); $("age").textContent=latest===null?"—":timeAgo(new Date(latest).toISOString());
  const status=$("status"); status.className="pill"; status.textContent=records.size?"Log data loaded":"No log data";
  renderContainment(contained);
}
function renderContainment(items) { const host=$("containment"); host.replaceChildren(); const latencies=items.map(x=>Number(x.latency_ms)).sort((a,b)=>a-b); for (const x of [...items].reverse()) { const row=node("div","contain-row"); row.append(node("strong","",`Event ${x.event_id} · ${String(x.mode)} · ${String(x.outcome)}`),node("span","",`${x.latency_ms} ms · ${x.reason ?? "no reason"}`)); host.append(row); } const median=latencies.length?(latencies.length%2?latencies[(latencies.length-1)/2]:(latencies[latencies.length/2-1]+latencies[latencies.length/2])/2):null; $("latency").textContent=`Median ${median===null?"—":median+" ms"} · maximum ${latencies.length?Math.max(...latencies)+" ms":"—"}`; }
function ingest(rows) { for (const r of rows) { if (r.seq > highSeq) highSeq=r.seq; records.set(r.seq,r); } renderAll(); }
async function poll() { if (demoMode) return; try { const result=await invoke("read_log",{dataDir:$("data-dir").value,fromSeq:highSeq+1,limit:5000}); ingest(result.records || []); } catch (e) { $("status").textContent="Log unavailable"; $("status").className="pill amber"; } }
async function cli(action,id="0") { return invoke("run_cli",{action,id,dataDir:$("data-dir").value}); }
async function verify() { const out=$("verify-result"); out.textContent="Verifying audit chain…"; try { const r=await cli("verify"); if (r.exit_code === 0) out.textContent=`OK · ${r.stdout.trim()}`; else { const bad=r.stdout.match(/first bad seq:\s*(\S+)/i); out.textContent=bad && bad[1] !== "none" ? `FAILED · first bad sequence ${bad[1]}` : `FAILED · ${r.stdout.trim() || `CLI exited ${r.exit_code}`}`; } out.className="notice"; } catch(e) { out.textContent=String(e); } }
async function loadSuppressions() { const host=$("suppressions"),msg=$("suppression-message"); try { const r=await cli("list-suppressions"); host.replaceChildren(); if (r.exit_code !== 0) { msg.textContent=r.stdout.trim() || `CLI exited ${r.exit_code}`; return; } msg.textContent=r.stdout.trim() || "No suppressions."; r.stdout.trim().split(/\r?\n/).filter(Boolean).forEach((line)=>{const m=line.match(/^(\S+)/);if(!m)return;const row=node("div","supp-row");row.append(node("span","",line));const b=node("button","quiet","Remove");b.onclick=async()=>{try{const res=await cli("remove-suppression",m[1]);msg.textContent=res.stdout.trim()||`CLI exited ${res.exit_code}`;await loadSuppressions();}catch(e){msg.textContent=String(e);}};row.append(b);host.append(row);}); } catch(e) { host.replaceChildren(); msg.textContent=String(e); } }
async function suppress() { const msg=$("suppression-message"); try { const r=await cli("suppress",$("suppress-id").value); msg.textContent=r.stdout.trim()||`CLI exited ${r.exit_code}`; await loadSuppressions(); } catch(e) { msg.textContent=String(e); } }
function startReplay() { clearInterval(demoTimer); const speed=Number($("speed").value); demoTimer=setInterval(()=>{if(paused)return;const batch=Math.max(1,speed);for(let i=0;i<batch&&demoIndex<demoRecords.length;i++)ingest([demoRecords[demoIndex++]]);if(demoIndex>=demoRecords.length){clearInterval(demoTimer);demoTimer=null;$("pause-demo").disabled=true;$("demo-state").textContent="Replay complete.";}},1000); }
async function loadDemo() { try { const result=await invoke("load_demo",{dir:$("demo-dir").value}); demoMode=true;records.clear();highSeq=0;demoRecords=(result.records||[]).sort((a,b)=>a.seq-b.seq);demoIndex=0;$("demo-state").textContent=`Loaded ${demoRecords.length} records. Playing at ${$("speed").value}×.`;$("pause-demo").disabled=false;paused=false;$("pause-demo").textContent="Pause";startReplay(); } catch(e) { $("demo-state").textContent=String(e); } }
$("verify").onclick=verify; $("suppress").onclick=suppress; $("refresh-suppressions").onclick=loadSuppressions; $("load-demo").onclick=loadDemo; $("speed").onchange=()=>{if(demoTimer)startReplay();}; $("pause-demo").onclick=()=>{paused=!paused;$("pause-demo").textContent=paused?"Resume":"Pause";}; $("close-detail").onclick=()=>detail.textContent="Select an alert to inspect its full event fields and nearby process tree.";
$("data-dir").onchange=()=>{if(demoMode){demoMode=false;clearInterval(demoTimer);demoTimer=null;}records.clear();highSeq=0;renderAll();poll();};
if (window.__TAURI__?.core) {
  invoke("get_startup_status").then((status) => {
    $("data-dir").value = status.data_dir;
    if (status.demo_dir) $("demo-dir").value = status.demo_dir;
    const cli = status.cli_found ? "CLI found" : "CLI not found";
    const logs = status.has_records ? "log directory has records" : status.no_log_message;
    const location = status.data_dir_exists ? `Data directory: ${status.data_dir} (from ${status.data_dir_source})` : `Data directory does not exist: ${status.data_dir} (from ${status.data_dir_source}). Start the daemon or choose an existing directory.`;
    $("environment-status").textContent = `${location} · ${cli} · ${logs}`;
    poll();
  }).catch((error) => { $("environment-status").textContent = String(error); });
  invoke("read_threat_descriptions",{threatsDir:"threats"}).then((d)=>{descriptions=d;}).catch(()=>{});
  loadSuppressions();
  setInterval(poll,1000);
}
