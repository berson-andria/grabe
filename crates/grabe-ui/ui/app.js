"use strict";
// SECURITY: alert text (commands, paths) is attacker-influenced. Only ever use
// textContent / createElement here — never innerHTML.
const { invoke } = window.__TAURI__.core;
const { listen } = window.__TAURI__.event;

const listEl = document.getElementById("list");
const emptyEl = document.getElementById("empty");
const statusEl = document.getElementById("status");
const demoEl = document.getElementById("demo");

function el(tag, cls, text) {
  const e = document.createElement(tag);
  if (cls) e.className = cls;
  if (text !== undefined) e.textContent = text;
  return e;
}

function card(a) {
  const c = el("div", `card ${a.decision.toLowerCase()}${a.acknowledged ? " acked" : ""}`);

  const top = el("div", "row");
  top.append(el("span", "badge", a.decision));
  top.append(el("span", "", `score ${a.score.toFixed(2)}`));
  if (a.timestamp) top.append(el("span", "muted", a.timestamp));
  c.append(top);

  if (a.tags.length) {
    const tags = el("div", "tags");
    a.tags.forEach((t) => tags.append(el("span", "tag", t)));
    c.append(tags);
  }

  c.append(el("pre", "cmd", a.cmdline || "(empty command line)"));
  c.append(el("div", "meta", `pid ${a.pid} · ${a.exe_path}${a.cwd ? " · cwd " + a.cwd : ""}`));
  if (a.truncated) c.append(el("div", "meta", "some fields were truncated"));

  if (!a.acknowledged) {
    const err = el("div", "err");
    err.hidden = true;
    const actions = el("div", "actions");
    const once = el("button", "", "Allow once");
    const always = el("button", "primary", "Always allow");
    const lock = (v) => { once.disabled = v; always.disabled = v; };
    once.onclick = () => { lock(true); invoke("allow_once", { key: a.key }); };
    always.onclick = async () => {
      lock(true);
      err.hidden = true;
      try { await invoke("always_allow", { key: a.key }); }
      catch (e) { err.textContent = String(e); err.hidden = false; lock(false); }
    };
    actions.append(once, always);
    c.append(actions, err);
  }
  return c;
}

function render(view) {
  statusEl.className = `pill ${view.status}`;
  statusEl.textContent = view.status_text;
  demoEl.hidden = !view.demo;
  const open = view.alerts.filter((a) => !a.acknowledged);
  const done = view.alerts.filter((a) => a.acknowledged).slice(0, 20);
  listEl.replaceChildren(...open.map(card), ...done.map(card));
  emptyEl.hidden = view.alerts.length > 0;
}

listen("alerts-changed", (e) => render(e.payload));
invoke("get_state").then(render);
