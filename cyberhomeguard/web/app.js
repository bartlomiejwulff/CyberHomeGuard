"use strict";
/* Names and domains come from foreign devices: text only enters the document via textContent, never as HTML. */
const $ = s => document.querySelector(s);
const SVG = "http://www.w3.org/2000/svg";
const S = { tab: "overview", range: "today", device: null, status: null, filter: "open", search: "" };
const LANGS = { en: "English", de: "Deutsch", pl: "Polski" };
const LOCALE = { en: "en-GB", de: "de-DE", pl: "pl-PL" };
let LANG = "en", CAT = {};

function h(tag, attrs, ...kids) {
  const [name, ...cls] = tag.split(".");
  const el = document.createElement(name || "div");
  if (cls.length) el.className = cls.join(" ");
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v === null || v === undefined || v === false) continue;
    if (k.startsWith("on")) el.addEventListener(k.slice(2), v);
    else if (k === "value" || k === "checked" || k === "disabled") el[k] = v;
    else el.setAttribute(k, v === true ? "" : v);
  }
  el.append(...kids.flat(3).filter(x => x !== null && x !== undefined && x !== false && x !== 0));
  return el;
}
function svg(tag, attrs, ...kids) {
  const el = document.createElementNS(SVG, tag);
  for (const [k, v] of Object.entries(attrs || {})) el.setAttribute(k, v);
  el.append(...kids);
  return el;
}

/* ------------------------------------------------------------ languages */
function T(key, p = {}) {
  const text = CAT[key] ?? key;
  return text.replace(/\{(\w+)(?::(\w+))?\}/g, (_, k, f) => {
    const v = p[k];
    if (v === undefined || v === null) return "";
    return f === "bytes" ? bytes(v) : f === "n" ? nf(v, 0) : label(v);
  });
}
/* Findings and some targets are labels: "~key|arg|arg" -> label.<key> */
function label(v) {
  if (typeof v !== "string" || !v.startsWith("~")) return String(v);
  const [key, ...args] = v.slice(1).split("|");
  return T("label." + key, Object.fromEntries(args.map((a, i) => ["a" + i, a])));
}
function savedLang() { try { return localStorage.getItem("chg.lang"); } catch { return null; } }
async function loadLang(lang) {
  LANG = LANGS[lang] ? lang : "en";
  try { CAT = await (await fetch(`i18n/${LANG}.json`)).json(); } catch { CAT = {}; }
  document.documentElement.lang = LANG;
  document.title = "CyberHomeGuard";
}
async function setLang(lang) {
  try { localStorage.setItem("chg.lang", lang); } catch {}
  await loadLang(lang);
  if (S.status) refresh(true); else login(true);
}
function langPicker() {
  return h("label.lang", {}, h("span.sr", {}, T("ui.language")),
    h("select", { onchange: e => setLang(e.target.value), "aria-label": T("ui.language") },
      Object.entries(LANGS).map(([k, t]) => h("option", { value: k, selected: k === LANG }, t))));
}

/* ------------------------------------------------------------ formats */
const nf = (n, d) => Number(n).toLocaleString(LOCALE[LANG], { maximumFractionDigits: d, minimumFractionDigits: 0 });
function bytes(n) {
  const u = ["B", "KB", "MB", "GB", "TB"]; let i = 0;
  while (n >= 1000 && i < 4) { n /= 1000; i++; }
  return nf(n, i < 2 || n >= 100 ? 0 : 1) + " " + u[i];
}
const two = n => String(n).padStart(2, "0");
function when(ts) {
  if (!ts) return T("ui.never");
  const d = new Date(ts * 1000), s = Date.now() / 1000 - ts;
  if (s >= 0 && s < 60) return T("ui.just_now");
  if (s >= 0 && s < 3600) return T("ui.min_ago", { n: Math.floor(s / 60) });
  const t = two(d.getHours()) + ":" + two(d.getMinutes());
  const day = x => new Date(x.getFullYear(), x.getMonth(), x.getDate()).getTime();
  const diff = Math.round((day(new Date()) - day(d)) / 864e5);
  if (diff === 0) return T("ui.today_at", { t });
  if (diff === 1) return T("ui.yesterday_at", { t });
  return d.toLocaleDateString(LOCALE[LANG], { day: "numeric", month: "numeric" }) + ", " + t;
}
const category = k => T("category." + k);

/* ------------------------------------------------------------ server */
async function api(path, body) {
  let r;
  const headers = { "X-Lang": LANG };
  try {
    r = await fetch("api/" + path, body === undefined ? { headers } : {
      method: "POST", headers: { ...headers, "Content-Type": "application/json", "X-CyberHomeGuard": "1" }, body: JSON.stringify(body) });
  } catch { throw new Error(T("ui.unreachable")); }
  const data = await r.json().catch(() => ({}));
  if (r.status === 401) { login(data.configured); throw new Error("logged-out"); }
  if (!r.ok) throw new Error(data.error || T("ui.unknown_error"));
  return data;
}
let toastTimer;
function toast(text) {
  const t = $("#toast"); t.textContent = text; t.classList.add("on");
  clearTimeout(toastTimer); toastTimer = setTimeout(() => t.classList.remove("on"), 4500);
}
async function act(path, body, done) {
  try { const r = await api(path, body); if (done) toast(typeof done === "function" ? done(r) : done); }
  catch (e) { if (e.message !== "logged-out") toast(e.message); }
  await refresh(true);
}

/* ------------------------------------------------------------ dialogs */
function ask({ title, text, body, ok, stop }) {
  return new Promise(res => {
    const d = $("#dlg"), close = v => { d.close(); res(v); };
    d.replaceChildren(h("form", { onsubmit: e => { e.preventDefault(); close(true); } },
      h("h2", {}, title), text && h("p", {}, text), body,
      h("div.acts", {}, h("button.btn", { type: "button", onclick: () => close(false) }, T("ui.cancel")),
        h("button.btn" + (stop ? ".stop" : ".main"), { type: "submit" }, ok))));
    d.oncancel = () => res(false);
    d.showModal();
  });
}
function durationSelect() {
  return h("select", {}, [["60", T("ui.dur_hour")], ["1440", T("ui.dur_day")], ["10080", T("ui.dur_week")], ["", T("ui.dur_forever")]]
    .map(([v, t]) => h("option", { value: v }, t)));
}
async function blockDialog(dev, name, domain, alertId) {
  const sel = durationSelect();
  const yes = await ask({
    title: domain ? T("ui.block_domain_q") : T("ui.block_device_q"),
    text: domain ? T("ui.block_domain_text", { domain }) : T("ui.block_device_text", { name }),
    body: h("label.field", {}, h("span", {}, T("ui.duration")), sel), ok: T("ui.block"), stop: true });
  if (!yes) return;
  const minutes = sel.value ? Number(sel.value) : null;
  if (alertId) await act("alert", { id: alertId, action: "block", minutes }, T("ui.blocked"));
  else await act("block", { id: dev, domain, minutes }, T("ui.blocked"));
}
/* Turns one kind of alert off, for the devices of the card or everywhere. */
async function muteDialog(rules, devices) {
  const names = devices.map(d => d.name || T("ui.deleted_device")).join(", ");
  const rule = h("select", {}, rules.map(r => h("option", { value: r.id }, r.title)));
  const only = h("option", { value: "device" }, T("ui.mute_only", { name: names }));
  const scope = h("select", {}, only, h("option", { value: "all" }, T("ui.mute_everywhere")));
  const fit = () => { only.disabled = rule.value === "new_device"; if (only.disabled) scope.value = "all"; };  // a device is new only once
  rule.onchange = fit;
  fit();
  const yes = await ask({ title: T("ui.mute_q"), text: T("ui.mute_text"), ok: T("ui.dont_report"), body: [
    h("label.field", {}, h("span", {}, T("ui.mute_what")), rule), h("label.field", {}, h("span", {}, T("ui.mute_where")), scope)] });
  if (yes) await act("mute", { rule: rule.value, on: true, ...(scope.value === "all" ? {} : { devices: devices.map(d => d.id) }) }, T("ui.no_longer_reported"));
}
async function setMode(m) {
  if (m === S.status.mode) return;
  const go = m === "action"
    ? await ask({ title: T("ui.action_q"), text: T("ui.action_text"), ok: T("ui.action_on") })
    : await ask({ title: T("ui.monitor_q"), text: S.status.blocks ? T("ui.monitor_release", { n: S.status.blocks }) : T("ui.monitor_text"),
        ok: T("ui.monitor_on") });
  if (go) await act("mode", { mode: m }, r => r.failed ? T("ui.monitor_failed", { n: r.failed })
    : m === "action" ? T("ui.action_is_on") : T("ui.monitor_is_on"));
}

/* ------------------------------------------------------------ chart */
function chart(data, key, days) {
  const box = h("div.chart"), tip = h("div.tip", { hidden: true });
  const lbl = t => { const d = new Date(t * 1000);
    return days === 1 ? T("ui.hour", { h: d.getHours() }) : d.toLocaleDateString(LOCALE[LANG], { day: "numeric", month: "numeric" }); };
  const full = p => `${lbl(p.t)}: ${bytes(p[key])}`;
  const draw = () => {
    const W = box.clientWidth || 600, H = 170, L = 58, B = 24, Tp = 8;
    const max = Math.max(...data.map(p => p[key]), 1);
    const unit = 10 ** Math.floor(Math.log10(max));
    const top = [1, 2, 4, 5, 10].map(f => f * unit).find(v => v >= max);
    const n = days === 1 ? 24 : data.length, step = (W - L) / n, bw = Math.min(24, Math.max(2, step - 2));
    const y = v => Tp + (H - Tp - B) * (1 - v / top);
    const s = svg("svg", { viewBox: `0 0 ${W} ${H}`, height: H, role: "img",
      "aria-label": T("ui.chart_label", { max: bytes(max === 1 ? 0 : max) }) });
    for (const f of [0, .5, 1]) s.append(
      svg("line", { class: "g", x1: L, x2: W, y1: y(top * f), y2: y(top * f) }),
      svg("text", { x: L - 8, y: y(top * f) + 4, "text-anchor": "end" }, bytes(top * f)));
    const every = Math.max(1, Math.ceil(n / Math.floor((W - L) / 58)));
    for (let i = 0; i < n; i += every) {
      const t = data[i] ? data[i].t : data[0].t + i * 3600;
      s.append(svg("text", { x: L + step * (i + .5), y: H - 5, "text-anchor": "middle" }, lbl(t)));
    }
    data.forEach((p, i) => {
      const x = L + step * i + (step - bw) / 2, y0 = y(0), y1 = Math.min(y(p[key]), p[key] ? y0 - 1 : y0), r = Math.min(4, bw / 2, y0 - y1);
      const col = svg("g", { class: "col" },
        svg("path", { class: "b", d: `M${x} ${y0}V${y1 + r}Q${x} ${y1} ${x + r} ${y1}H${x + bw - r}Q${x + bw} ${y1} ${x + bw} ${y1 + r}V${y0}Z` }),
        svg("rect", { class: "hit", x: L + step * i, y: 0, width: step, height: H - B }));
      const show = () => { tip.textContent = full(p); tip.hidden = false;
        s.querySelectorAll(".on").forEach(e => e.classList.remove("on")); col.classList.add("on");
        const half = tip.offsetWidth / 2; tip.style.left = Math.min(W - half, Math.max(half, x + bw / 2)) + "px"; };
      col.addEventListener("pointerenter", show); col.addEventListener("pointerdown", show);
      s.append(col);
    });
    s.addEventListener("pointerleave", () => { tip.hidden = true; s.querySelectorAll(".on").forEach(e => e.classList.remove("on")); });
    box.replaceChildren(s, tip);
  };
  new ResizeObserver(draw).observe(box);
  return h("div", {}, box, h("details", {}, h("summary", {}, T("ui.as_table")), h("div.scroll", {},
    h("table", {}, h("tbody", {}, data.map(p => h("tr", {}, h("td", {}, lbl(p.t)), h("td.r.num", {}, bytes(p[key])))))))));
}
const days = () => ({ today: 1, 7: 7, 30: 30 })[S.range];
function charts(series) {
  const c = S.status && S.status.coverage;
  return [h("div.grid", {},
    h("section.card", {}, h("header", {}, h("h2", {}, T("ui.sent"))), chart(series, "up", days())),
    h("section.card", {}, h("header", {}, h("h2", {}, T("ui.received"))), chart(series, "down", days()))),
    h("p.small.muted.note", {}, T("ui.volume_note") + (c !== null && c !== undefined && c < 95 ? " " + T("ui.volume_note_pct", { n: c }) : ""))];
}
function bars(items, name, onclick) {
  const max = Math.max(...items.map(i => i.up), 1);
  return items.map(i => {
    const fill = h("i"); fill.style.width = (100 * i.up / max) + "%";
    return h(onclick ? "button.bar" : "div.bar", onclick ? { onclick: () => onclick(i) } : {},
      h("span.brk", {}, name(i), i.threat && [" ", h("span.tag.bad", {}, T("ui.threat_list"))], i.tracker && [" ", h("span.tag", {}, T("ui.tracking"))]),
      h("span.num", {}, bytes(i.up)), h("span.track", {}, fill));
  });
}

/* ------------------------------------------------------------ views */
const BAD = ["malware", "password", "wrong_protocol", "personal_data", "cert_problem"];
const MORE = ["protocol", "tls", "certificate", "software", "request", "fingerprint"];
function findings(z) {
  const short = [z.type && T("type." + z.type),
    z.interval && T("ui.every", { t: z.interval < 120 ? Math.round(z.interval) + " s" : Math.round(z.interval / 60) + " min" }),
    ...z.findings.filter(b => b.kind === "protocol").map(b => b.value).slice(0, 3)].filter(Boolean);
  const bad = z.findings.filter(b => BAD.includes(b.kind));
  const rest = MORE.map(k => [k, z.findings.filter(b => b.kind === k).map(b => b.value)]).filter(([, v]) => v.length);
  return [short.length ? h("div.small", {}, short.join(", ")) : null,
    bad.length ? h("div", {}, bad.slice(0, 5).map(b => h("span.tag.bad", {}, `${T("finding." + b.kind)}: ${b.value}`))) : null,
    rest.length ? h("details", {}, h("summary", {}, T("ui.from_content")), h("dl.facts", {}, rest.map(([k, v]) =>
      [h("dt", {}, T("finding." + k)), h("dd.brk", {}, v.slice(0, 12).join(", ") + (v.length > 12 ? T("ui.and_more", { n: v.length - 12 }) : ""))]))) : null];
}
function rangePicker() {
  return h("div.seg", { role: "group", "aria-label": T("ui.period") }, [["today", T("ui.today")], ["7", T("ui.days7")], ["30", T("ui.days30")]].map(([v, t]) =>
    h("button", { "aria-pressed": String(S.range === v), onclick: () => { S.range = v; refresh(true); } }, t)));
}
function modeBar() {
  const s = S.status, on = s.mode === "action";
  const text = on ? [T("ui.mode_action") + " ", h("span.muted", {}, s.blocks ? T("ui.blocks_active", { n: s.blocks }) : T("ui.nothing_blocked"))]
    : [T("ui.mode_monitor") + " ", h("span.muted", {}, T("ui.nothing_is_blocked"))];
  return h("section.mode" + (on ? ".action" : ""), { "aria-label": T("ui.mode") }, h("p", {}, text),
    h("div.seg", { role: "group", "aria-label": T("ui.choose_mode") }, [["monitor", "Monitor"], ["action", "Action"]].map(([v, t]) =>
      h("button", { "aria-pressed": String(s.mode === v), onclick: () => setMode(v) }, t))));
}
const RATE = () => ({ open: T("ui.rate_open"), harmless: T("ui.rate_harmless"), confirmed: T("ui.rate_confirmed") });
const levelChip = lvl => h("span.chip.chip-" + lvl, {}, T(`level.${lvl}`));

function incidentItem(v, withDevice = true) {
  const single = v.alert !== null, span = v.first < v.last - 90 ? T("ui.span", { a: when(v.first), b: when(v.last) }) : when(v.last);
  const many = (v.devices || []).length > 1, quick = single && v.state === "open" && !many;
  const seen = async () => {  // all devices of the card at once
    for (const id of v.ids || [v.id]) { try { await api("incident", { id, action: "seen" }); } catch (e) { if (e.message !== "logged-out") toast(e.message); } }
    await refresh(true);
  };
  return h("li.alert", {},
    h("div.head", {}, levelChip(v.level), h("span.lvl.lvl-" + v.level, {}, v.title + (many ? " · " + T("ui.n_devices", { n: v.devices.length }) : "")),
      withDevice && !many && h("button.linkbtn.brk", { onclick: () => openDevice(v.device_id) }, v.device || T("ui.deleted_device")),
      h("span.when.small.muted", {}, span + (v.count > v.alerts ? `, ${nf(v.count, 0)}×` : ""))),
    v.text ? h("p.brk", {}, v.text) : h("p.brk", {}, v.targets.map(label).join(", ") + (v.targets_total > v.targets.length ? T("ui.and_more", { n: v.targets_total - v.targets.length }) : "")),
    single && v.note && !many ? h("p.small.muted.brk", {}, v.note) : null,
    many && h("p.devs", {}, h("span.small.muted", {}, T("ui.details_for") + " "), v.devices.map((d, i) => [i ? ", " : "",
      h("button.linkbtn.brk", { onclick: () => openIncident(d.incident) }, d.name || T("ui.deleted_device"))])),
    h("div.acts", {},
      !many && h("button.btn.main", { onclick: () => openIncident(v.id) }, T("ui.details")),
      quick && h("button.btn.stop", { onclick: () => blockDialog(v.device_id, v.device, v.scope_domain ? v.domain : null, v.alert) }, T("ui.block_dots")),
      quick && h("button.btn", { onclick: () => act("alert", { id: v.alert, action: "reject" }, T("ui.not_blocked")) }, T("ui.dont_block")),
      v.new && h("button.btn", { onclick: seen }, T("ui.seen")),
      (v.new || v.open) && v.rules.length > 0 && h("button.btn", { onclick: () => muteDialog(v.rules, v.devices) }, T("ui.mute_dots")),
      v.rating !== "open" && h("span.tag", {}, RATE()[v.rating])));
}

function behaviourCard(p) {
  const row = (k, v, more) => h("div.kv", {}, h("span.muted", {}, T(k)), h("span.num", {}, v, more ? h("div.small.muted", {}, more) : null));
  return h("section.card", {}, h("header", {}, h("h2", {}, T("ui.behaviour"))),
    h("p.small.muted", {}, !p.watched ? T("ui.behaviour_unwatched") : p.learning ? T("ui.behaviour_learning") : T("ui.behaviour_text")),
    row("ui.usual_targets", p.targets === null ? T("ui.still_learning") : nf(p.targets, 0), T("ui.alarm_from", { v: nf(p.targets_limit, 0) })),
    row("ui.usual_upload", bytes(p.upload), T("ui.alarm_from", { v: bytes(p.upload_limit) })),
    row("ui.ports_used", p.ports.length ? h("span.wrap", {}, p.ports.join(", ")) : "–"),
    p.rhythms ? row("ui.rhythms", nf(p.rhythms, 0)) : null);
}

/* ------------------------------------------------------------ incident */
const time2 = ts => { const d = new Date(ts * 1000); return two(d.getHours()) + ":" + two(d.getMinutes()); };
function evLine(e) {
  if (e.kind === "connection" || e.remote) {
    return [h("td.num", {}, time2(e.time)),
      h("td", {}, T(e.direction === "in" ? "ui.inbound" : "ui.outbound"),
        e.reason ? h("div.small.muted", {}, (e.sure === false ? T("ui.guessed") : "") + T("reason." + e.reason)) : null,
        e.answer ? h("div.small.muted", {}, T("ui.answer", { a: T("answer." + e.answer) })) : null),
      h("td.brk", {}, e.remote, e.name && e.name !== e.remote ? h("div.small.muted.brk", {}, e.name) : null),
      h("td.num", {}, `${e.proto || ""} ${e.remote_port ?? ""}`, e.local_port ? h("div.small.muted", {}, T("ui.on_device", { port: e.local_port })) : null),
      h("td.r.num.hide-s", {}, e.sent !== undefined ? `↑ ${bytes(e.sent)}` : "", h("br"), e.received !== undefined ? `↓ ${bytes(e.received)}` : "")];
  }
  const KEYS = ["name", "blocked", "ip", "mac", "count", "example", "interval", "port", "service", "target", "bytes", "sent_hour", "previous_max",
    "finding", "hosts", "ports", "usual", "examples", "sent_today", "first_seen", "fetched", "passed_on"];
  const val = (k, v) => typeof v === "boolean" ? T(v ? "ui.yes" : "ui.no") : ["bytes", "sent_hour", "previous_max", "sent_today", "fetched", "passed_on"].includes(k) ? bytes(v)
    : ["interval", "hosts", "ports", "usual", "count"].includes(k) ? nf(v, 0) : k === "first_seen" ? when(v) : Array.isArray(v) ? v.join(", ") : label(v);
  const parts = Object.entries(e).filter(([k, v]) => KEYS.includes(k) && v !== null && v !== "").map(([k, v]) => `${T("ev." + k)}: ${val(k, v)}`);
  return [h("td.num", {}, time2(e.time)), h("td.brk", { colspan: 4 }, (e.kind === "look_back" ? T("ui.look_back") : "") + (parts.join(", ") || "–"))];
}
function copyBtn(text) {
  return h("button.linkbtn.small", { onclick: async () => { try { await navigator.clipboard.writeText(text); toast(T("ui.copied")); } catch { toast(T("ui.copy_failed")); } } }, T("ui.copy"));
}
function guide(x) {
  return [x.meaning && h("p", {}, x.meaning),
    x.harmless && h("p.small.muted.gap", {}, h("strong", {}, T("ui.harmless_if")), x.harmless),
    x.steps.length ? [h("h3", {}, T("ui.what_now")), h("ol.steps", {}, x.steps.map(s => h("li", {}, s)))] : null,
    x.commands.length ? h("details", {}, h("summary", {}, T("ui.commands")), x.commands.map(b => h("div.cmd", {}, h("div.small.muted", {}, b.title, " · ", copyBtn(b.command)), h("pre", {}, b.command)))) : null];
}
function openIncident(id) { S.incident = id; S.tab = "incident"; history.pushState(pos(), "", "#incident-" + id); scrollTo(0, 0); refresh(true); }

function alertItem(a, withDevice = true, seen = true) {
  const open = a.state === "open", fresh = a.state === "new";
  return h("li.alert", {},
    h("div.head", {}, levelChip(a.level), h("span.lvl.lvl-" + a.level, {}, a.title),
      withDevice && h("button.linkbtn.brk", { onclick: () => openDevice(a.device_id) }, a.device || T("ui.deleted_device")),
      h("span.when.small.muted", {}, when(a.last_ts) + (a.count > 1 ? `, ${nf(a.count, 0)}×` : ""))),
    h("p.brk", {}, a.text), a.note && h("p.small.muted.brk", {}, a.note),
    (open || fresh) && h("div.acts", {},
      open && h("button.btn.stop", { onclick: () => blockDialog(a.device_id, a.device, a.scope_domain ? a.domain : null, a.id) }, T("ui.block_dots")),
      open && h("button.btn", { onclick: () => act("alert", { id: a.id, action: "reject" }, T("ui.not_blocked")) }, T("ui.dont_block")),
      fresh && seen && h("button.btn", { onclick: () => act("alert", { id: a.id, action: "seen" }) }, T("ui.seen")),
      ["threat", "residential_proxy", "suspicious_ip"].includes(a.rule) && h("button.btn", { onclick: async () => {
        if (await ask({ title: T("ui.false_alarm_q"), text: T("ui.false_alarm_text", { domain: a.domain }), ok: T("ui.dont_report") }))
          act("alert", { id: a.id, action: "exception" }, T("ui.no_longer_reported")); } }, T("ui.false_alarm")),
      a.rule === "strict_list" && h("button.btn", { onclick: async () => {
        await act("target", { id: a.device_id, domain: a.domain, allowed: true }, T("ui.now_allowed", { domain: a.domain }));
        await act("alert", { id: a.id, action: open ? "reject" : "seen" }); } }, T("ui.allow_permanently"))));
}
function delta(now, old) {
  if (!old) return T("ui.no_comparison");
  const p = Math.round(100 * (now - old) / old);
  return T(S.range === "today" ? "ui.vs_yesterday" : "ui.vs_before", { p: `${p > 0 ? "+" : p < 0 ? "−" : "±"}${nf(Math.abs(p), 0)}` });
}
/* ------------------------------------------------------------ settings */
const sleep = ms => new Promise(r => setTimeout(r, ms));
const OPT = { en: "English", de: "Deutsch", pl: "Polski", starttls: "STARTTLS", ssl: "SSL/TLS" };
const HINT = { "module.fritzbox.host": "192.168.178.1", "module.mail.server": "mail.example.org", "module.mail.from": "cyberhomeguard@example.org",
  "module.mail.to": "you@example.org", "module.adguard.url": "http://192.168.178.53", // inside Home Assistant the page has the address of Home Assistant, but links in mails need the own one
  "web.address": location.pathname === "/" ? location.origin : `http://${location.hostname}:8090` };
function cfgFields(section, only) {
  const inputs = {};
  const rows = section.fields.filter(f => !only || only.includes(f.path)).map(f => {
    let el;
    if (f.type === "bool") el = h("input", { type: "checkbox", checked: !!f.value });
    else if (f.type === "choice") el = h("select", {}, f.options.map(o => h("option", { value: o, selected: o === f.value }, OPT[o] || T("cfg.opt." + o))));
    else if (f.type === "int") el = h("input", { type: "number", min: f.min, max: f.max, value: f.value });
    else el = h("input", { type: f.type === "secret" ? "password" : "text", value: f.value, autocomplete: f.type === "secret" ? "new-password" : "off",
      spellcheck: "false", placeholder: f.type === "secret" ? (f.set ? T("ui.unchanged") : "") : HINT[f.path] || "" });
    inputs[f.path] = [f, el];
    const name = T("cfg." + f.path), help = CAT["cfg." + f.path + ".help"];
    return f.type === "bool" ? h("label.check", {}, el, h("span", {}, name, help ? [h("br"), h("span.small.muted", {}, help)] : null))
      : h("label.field", {}, h("span", {}, name), el, help ? h("small.help", {}, help) : null);
  });
  const values = () => Object.fromEntries(Object.entries(inputs).map(([p, [f, el]]) =>
    [p, f.type === "bool" ? el.checked : f.type === "int" ? Number(el.value) : el.value]));
  return { rows, values };
}
async function waitRestart(run) {  // until the service answers that is not the one from before
  toast(T("ui.restarting"));
  for (let i = 0; i < 90; i++) {
    await sleep(1000);
    try { const r = await (await fetch("health", { cache: "no-store" })).json(); if (r.ok && r.run !== run) return true; } catch {}
  }
  return false;
}
async function saveConfig(values) {
  let r;
  try { r = await api("config", { values }); } catch (e) { if (e.message !== "logged-out") toast(e.message); return false; }
  toast(T(!r.run || await waitRestart(r.run) ? "ui.saved_restarted" : "ui.restart_slow"));
  return true;
}
function resultLine(el, fn) {  // runs fn, shows its text or the error in el
  return async () => {
    el.className = "small muted"; el.textContent = T("ui.checking");
    try { el.textContent = await fn(); el.className = "small ok"; } catch (e) { el.textContent = e.message; el.className = "err"; }
  };
}
const fritzCheck = values => async () => {
  const r = await api("fritzcheck", { values });
  return T("ui.fritz_ok", { model: r.model, version: r.version, n: r.devices });
};
const mailTest = values => async () => { await api("testmail", { values }); return T("ui.test_sent"); };
function fritzTestBox(t, onUse) {
  if (t && t.running) {
    setTimeout(() => S.tab === "setup" || S.tab === "system" ? refresh(true) : null, 3000);
    return h("div", {}, h("p", {}, T("ui.test_running")), h("pre.out", {}, t.lines.slice(-12).join("\n")));
  }
  if (!t) return null;
  const good = t.code === 0, kids = [];
  kids.push(h("p", { class: good ? "ok" : "err" }, good ? T("ui.test_good") : t.acceleration ? T("fb.accel_on") : T("ui.test_bad")));
  if (t.interface) kids.push(h("p", {}, T("ui.test_interface", { iface: t.interface }), " ",
    onUse && h("button.btn", { onclick: () => onUse(t.interface) }, T("ui.use_it"))));
  kids.push(h("details", {}, h("summary.small", {}, T("ui.test_details", { when: when(t.done) })), h("pre.out", {}, t.lines.join("\n"))));
  return h("div", {}, kids);
}
async function startFritzTest() {
  try { await api("fritztest", {}); } catch (e) { return toast(e.message); }
  refresh(true);
}

function updateNote(s) {
  if (!s.update) return null;
  return h("div.notice", {}, T("ui.update", { v: s.update, now: s.version }), " ", h("code", {}, s.update_command), " ",
    h("a", { href: "https://github.com/bartlomiejwulff/CyberHomeGuard/releases", target: "_blank", rel: "noopener noreferrer" }, T("ui.whats_new")));
}

function movedNote(s) {
  return s.moved && h("div.notice", {}, T("ui.moved"), " ", h("button.linkbtn", { onclick: async () => {
    if (!await ask({ title: T("ui.moved_resume"), text: T("ui.moved_resume_text"), ok: T("ui.moved_resume") })) return;
    try { await waitRestart((await api("resume", {})).run); } catch (e) { toast(e.message); }
    refresh(true); } }, T("ui.moved_resume")));
}
function transferBox() {  // take over the data of another installation
  const address = h("input", { type: "text", placeholder: "192.168.178.50", spellcheck: "false", autocomplete: "off" });
  const pw = h("input", { type: "password", autocomplete: "off" }), out = h("p.small.muted", { role: "status" });
  const btn = h("button.btn", { onclick: async () => {
    if (!await ask({ title: T("ui.transfer"), text: T("ui.transfer_q"), ok: T("ui.transfer_start") })) return;
    btn.disabled = true; out.className = "small muted"; out.textContent = T("ui.transfer_running");
    try {
      const { run } = await api("transfer", { address: address.value, password: pw.value });
      for (;;) {
        await sleep(2000);
        let now;
        try { now = await (await fetch("health", { cache: "no-store" })).json(); } catch { continue; }  // starting anew
        if (now.run !== run) break;
        const t = await api("transfer");
        if (t.error) throw new Error(t.error);
      }
      S.tab = "overview"; S.step = null; history.replaceState(pos(), "", "#overview");
      toast(T("ui.transfer_done")); login(true);
    } catch (e) { if (e.message !== "logged-out") { out.className = "err"; out.textContent = e.message; btn.disabled = false; } }
  } }, T("ui.transfer_start"));
  return h("details.cfg", {}, h("summary", {}, T("ui.transfer")), h("p.small.muted", {}, T("ui.transfer_text")),
    h("label.field", {}, h("span", {}, T("ui.transfer_address")), address),
    h("label.field", {}, h("span", {}, T("ui.transfer_password")), pw), out, h("div.acts", {}, btn));
}

function goSystem(part) { S.part = part; go("system"); }

const views = {
  async overview() {
    if (S.status.setup === "running" && !S.setupShown) { S.setupShown = true; S.tab = "setup"; return views.setup(); }
    const d = await api("overview?range=" + S.range), s = S.status;
    const source = s.modules.some(m => m.name !== "mail" && m.name !== "webhook");
    const stale = s.capture && Date.now() / 1000 - s.last_packet > 120 && Date.now() / 1000 - s.since > 60;
    return [h("div.top", {}, h("h1", {}, T("ui.overview")), rangePicker()), modeBar(),
      updateNote(s), movedNote(s),
      !source && !s.moved && h("div.notice", {}, T("ui.no_source")),
      stale && h("div.notice", {}, s.last_packet ? T("ui.no_packets", { when: when(s.last_packet) }) + " " : T("ui.no_packets_yet") + " ",
        s.fault ? s.fault.replace(/[.?]?$/, m => (m || ".") + " ") : "",
        h("button.linkbtn", { onclick: () => goSystem("settings") }, T("ui.check_modules"))),
      s.check === "on" ? h("div.notice", {}, T("fb.accel_on"))
        : s.check !== "ok" && s.coverage !== null && s.coverage < 60 && h("div.notice", {}, T("ui.low_coverage", { n: s.coverage }) + " " + s.coverage_why),
      s.setup === "running" && h("div.notice.calm", {}, T("ui.setup_unfinished"), " ", h("button.linkbtn", { onclick: () => go("setup") }, T("ui.setup_continue"))),
      s.learning_days > 0 && h("div.notice.calm", {}, T("ui.learning_phase", { n: s.learning_days })),
      source && !s.modules.some(m => m.name === "mail" || m.name === "webhook") && h("div.notice.calm", {}, T("ui.no_mail"), " ", h("button.linkbtn", { onclick: () => goSystem("settings") }, T("ui.set_up_mail"))),
      s.lag > 30 && h("div.notice", {}, T("ui.lagging", { n: nf(s.lag, 0) })),
      h("div.stack", {}, h("section.card", {}, h("header", {}, h("h2", {}, T("ui.open_alerts")),
        s.new > d.incidents.length && h("button.linkbtn", { onclick: () => go("alerts") }, T("ui.see_all", { n: s.new }))),
        d.incidents.length ? h("ul.rows", {}, d.incidents.map(v => incidentItem(v))) : h("p.empty", {}, T("ui.nothing_unusual")))),
      h("div.tiles", {},
        h("div.tile", {}, h("span.small", {}, T("ui.sent")), h("b", {}, bytes(d.up)), h("span.small.muted", {}, delta(d.up, d.up_prev))),
        h("div.tile", {}, h("span.small", {}, T("ui.received")), h("b", {}, bytes(d.down)), h("span.small.muted", {}, delta(d.down, d.down_prev))),
        h("div.tile", {}, h("span.small", {}, T("ui.active_devices")), h("b", {}, nf(d.active, 0)), h("span.small.muted", {}, T("ui.with_tracking", { n: d.trackers }))),
        h("div.tile", {}, h("span.small", {}, T("ui.blocked_lookups")), h("b", {}, nf(d.blocked, 0)), h("span.small.muted", {}, T("ui.via_dns")))),
      charts(d.series),
      h("div.grid", {},
        h("section.card", {}, h("header", {}, h("h2", {}, T("ui.top_senders"))), d.devices.length
          ? bars(d.devices, g => g.name, g => openDevice(g.id)) : h("p.empty", {}, T("ui.no_data_yet"))),
        h("section.card", {}, h("header", {}, h("h2", {}, T("ui.where_to"))), d.targets.length
          ? bars(d.targets, z => label(z.domain)) : h("p.empty", {}, T("ui.no_data_yet"))))];
  },

  async devices() {
    const d = await api("devices?range=" + S.range);
    const table = () => {
      const q = S.search.toLowerCase();
      const rows = d.devices.filter(g => !q || [g.display, g.ip4, g.mac, g.hostname].some(x => (x || "").toLowerCase().includes(q)));
      return rows.length ? h("table", {}, h("thead", {}, h("tr", {}, h("th", {}, T("ui.device")), h("th.hide-s", {}, T("ui.category")),
        h("th.hide-s", {}, T("ui.last_active")), h("th.r", {}, T("ui.sent")), h("th.r.hide-s", {}, T("ui.received")))),
        h("tbody", {}, rows.map(g => h("tr.go", { onclick: () => openDevice(g.id) },
          h("td.brk", {}, h("button.linkbtn.brk", {}, g.display), h("div.small.muted", {}, g.ip4 || T("ui.ipv6_only")),
            h("div", {}, g.blocked ? h("span.tag", {}, T("ui.blocked_tag")) : null, g.strict ? h("span.tag", {}, T("ui.strict_tag")) : null,
              g.alerts ? h("span.tag", {}, T("ui.alerts_count", { n: g.alerts })) : null)),
          h("td.hide-s", {}, category(g.category)), h("td.hide-s", {}, when(g.last_seen)),
          h("td.r.num", {}, bytes(g.up)), h("td.r.num.hide-s", {}, bytes(g.down))))))
        : h("p.empty", {}, d.devices.length ? T("ui.no_match") : T("ui.no_devices"));
    };
    const box = h("div", {}, table());
    return [h("div.top", {}, h("h1", {}, T("ui.devices")), rangePicker()),
      h("section.card", {}, h("label.field", {}, h("span", {}, T("ui.search")),
        h("input", { type: "search", value: S.search, oninput: e => { S.search = e.target.value; box.replaceChildren(table()); } })), box)];
  },

  async device() {
    const d = await api(`device?id=${S.device}&range=${S.range}`), g = d.device, s = S.status, act_ = s.mode === "action";
    const save = body => act("device", { id: g.id, ...body }, T("ui.saved"));
    const learning = g.learn_until > Date.now() / 1000;
    const check = (key, title, text) => h("label.check", {}, h("input", { type: "checkbox", checked: !!g[key],
      onchange: e => save({ [key]: e.target.checked }) }), h("span", {}, title, h("br"), h("span.small.muted", {}, text)));
    const name = h("input", { type: "text", value: g.name || "", placeholder: g.hostname || g.ip4 || "", maxlength: 60,
      onchange: e => save({ name: e.target.value }) });
    const blockable = z => act_ && s.domain_blockable && !/^[\d.:a-f]*[:.][\d:a-f]+$|^~/.test(z.domain);
    return [h("button.linkbtn", { onclick: () => go("devices") }, T("ui.all_devices")),
      h("div.top", {}, h("h1.brk", {}, g.display), rangePicker()),
      learning && h("div.notice", {}, T("ui.learning", { n: Math.ceil((g.learn_until - Date.now() / 1000) / 86400) })),
      charts(d.series),
      d.incidents.length ? h("div.stack", {}, h("section.card", {}, h("header", {}, h("h2", {}, T("ui.alerts"))),
        h("ul.rows", {}, d.incidents.slice(0, 6).map(v => incidentItem(v, false))))) : null,
      h("div.stack", {}, h("section.card", {}, h("header", {}, h("h2", {}, T("ui.targets")), h("span.small.muted", {}, T("ui.providers", { n: d.targets.length }))),
        h("p.small.muted", {}, g.content ? T("ui.content_on") : T("ui.content_off", { category: category(g.category) })),
        d.targets.length ? h("table", {}, h("thead", {}, h("tr", {}, h("th", {}, T("ui.target")), h("th.r", {}, T("ui.sent")), h("th.r.hide-s", {}, T("ui.received")),
          h("th.r.hide-s", {}, T("ui.connections")), (act_ && s.domain_blockable || !!g.strict) && h("th", {}, ""))),
          h("tbody", {}, d.targets.map(z => {
            const more = z.hosts.filter(x => x !== z.domain);
            return h("tr", {}, h("td.brk", {}, label(z.domain), " ", z.threat && h("span.tag.bad", { title: z.threat }, T("ui.threat_list")), z.tracker && h("span.tag", {}, T("ui.tracking")),
              z.blocked ? h("span.tag", {}, T("ui.times_blocked", { n: nf(z.blocked, 0) })) : null, g.strict && z.allowed === 0 ? h("span.tag", {}, T("ui.not_approved")) : null,
              findings(z),
              more.length ? h("div.small.muted.brk", {}, more.slice(0, 4).map(label).join(", ") + (more.length > 4 ? T("ui.and_more", { n: more.length - 4 }) : "")) : null),
              h("td.r.num", {}, bytes(z.up)), h("td.r.num.hide-s", {}, bytes(z.down)), h("td.r.num.hide-s", {}, nf(z.conns, 0)),
              (act_ && s.domain_blockable || !!g.strict) && h("td.r", {},
                z.block ? h("button.linkbtn", { onclick: () => act("release", { id: z.block }, T("ui.released")) }, T("ui.release"))
                  : g.strict && !z.allowed ? h("button.linkbtn", { onclick: () => act("target", { id: g.id, domain: z.domain, allowed: true }, T("ui.allowed")) }, T("ui.allow"))
                  : blockable(z) ? h("button.linkbtn", { onclick: () => blockDialog(g.id, g.display, z.domain) }, T("ui.block")) : null));
          }))) : h("p.empty", {}, T("ui.no_connections")))),
      h("div.grid", {},
        h("section.card", {}, h("header", {}, h("h2", {}, T("ui.monitoring"))),
          check("strict", T("ui.strict"), T("ui.strict_text")),
          check("protected", T("ui.never_block"), T("ui.never_block_text")),
          check("muted", T("ui.no_alerts"), T("ui.no_alerts_text")),
          d.block ? h("div.acts", {}, h("button.btn.main", { onclick: () => act("release", { id: d.block }, T("ui.device_free")) }, T("ui.release_internet")))
            : act_ && s.device_blockable && !g.protected ? h("div.acts", {}, h("button.btn.stop", { onclick: () => blockDialog(g.id, g.display, null) }, T("ui.disconnect"))) : null),
        behaviourCard(g.profile),
        h("section.card", {}, h("header", {}, h("h2", {}, T("ui.properties"))),
          h("label.field", {}, h("span", {}, T("ui.name")), name),
          h("label.field", {}, h("span", {}, T("ui.category")), h("select", { value: g.category_manual ? g.category : "auto", onchange: e => save({ category: e.target.value }) },
            h("option", { value: "auto", selected: !g.category_manual }, g.category_manual ? T("ui.category_auto") : T("ui.category_auto_is", { category: category(g.category) })),
            s.categories.map(k => h("option", { value: k, selected: !!g.category_manual && k === g.category }, category(k))))),
          !g.category_manual && h("p.small.muted", {}, T("clue." + (g.category_by || "nothing"))),
          h("p.small.muted.brk", {}, [g.vendor && T("ui.vendor", { vendor: g.vendor }), g.mac && `MAC ${g.mac}`, ...g.addresses].filter(Boolean).join(", ")),
          h("p.small.muted", {}, T("ui.first_seen", { when: when(g.first_seen) }))))];
  },

  async alerts() {
    const d = await api("alerts?filter=" + S.filter);
    return [h("div.top", {}, h("h1", {}, T("ui.alerts")), h("div.seg", { role: "group", "aria-label": T("ui.filter") }, [["open", T("ui.open")], ["all", T("ui.all")]].map(([v, t]) =>
      h("button", { "aria-pressed": String(S.filter === v), onclick: () => { S.filter = v; refresh(true); } }, t)))),
      h("section.card", {}, d.incidents.length ? h("ul.rows", {}, d.incidents.map(v => incidentItem(v)))
        : h("p.empty", {}, S.filter === "open" ? T("ui.no_open_alerts") : T("ui.no_alerts_yet")),
        d.below ? h("p.small.muted", {}, T("ui.below_threshold", { n: d.below }), " ",
          h("button.linkbtn", { onclick: () => { S.filter = "all"; refresh(true); } }, T("ui.show_all"))) : null),
      d.incidents.some(v => v.new) && h("div.acts", {}, h("button.btn", { onclick: () => act("alert", { action: "all_seen" }, T("ui.all_marked_seen")) }, T("ui.mark_all_seen"))),
      d.blocked.length ? h("section.card", {}, h("header", {}, h("h2", {}, T("ui.blocked_threats")), h("span.small.muted", {}, T("ui.counted_only"))),
        h("p.small.muted", {}, T("ui.blocked_threats_text")),
        h("details", {}, h("summary", {}, T("ui.show_blocked", { n: nf(d.blocked.reduce((s, r) => s + r.n, 0), 0), k: d.blocked.length })),
          h("div.scroll", {}, h("table", {}, h("thead", {}, h("tr", {}, h("th", {}, T("ui.device")), h("th", {}, "Domain"), h("th.r", {}, T("ui.count")), h("th.r.hide-s", {}, T("ui.last")))),
            h("tbody", {}, d.blocked.map(r => h("tr", {}, h("td", {}, h("button.linkbtn", { onclick: () => openDevice(r.device_id) }, r.device || "–")),
              h("td.brk", {}, r.domain), h("td.r.num", {}, nf(r.n, 0)), h("td.r.hide-s", {}, when(r.last))))))))) : null];
  },

  async incident() {
    const d = await api("incident?id=" + S.incident), g = d.device;
    const order = ["critical", "warning", "info"];
    const span = d.last - d.first > 90 ? T("ui.span", { a: when(d.first), b: when(d.last) }) : when(d.first);
    const top = d.alerts.reduce((a, b) => order.indexOf(a.level) <= order.indexOf(b.level) ? a : b);
    const note = h("textarea", { rows: 3, maxlength: 2000, "aria-label": T("ui.note"), placeholder: T("ui.note_placeholder") }); note.value = d.note || "";
    const SHOWN = 3, row = a => {
      const evs = a.details.events || [];
      return [alertItem(a, false, d.alerts.length === 1), evs.length ? h("li.events", {}, h("details", {},
        h("summary", {}, (evs.length > 1 ? T("ui.events_n", { n: evs.length }) : T("ui.event")) + (a.count > evs.length ? T("ui.of_n", { n: nf(a.count, 0) }) : "")),
        a.details.list ? h("p.small", {}, T("ui.list"), a.details.list) : null,
        h("div.scroll", {}, h("table.ev", {}, h("thead", {}, h("tr", {}, h("th", {}, T("ui.time")), h("th", {}, T("ui.direction")), h("th", {}, T("ui.remote")), h("th", {}, "Port"), h("th.r.hide-s", {}, T("ui.volume")))),
          h("tbody", {}, evs.slice().reverse().map(e => h("tr", {}, evLine(e)))))))) : null];
    };
    const rules = [...new Map(d.alerts.filter(a => a.level !== "critical").map(a => [a.rule, { id: a.rule, title: a.title }])).values()];
    // what waits for a decision first, then by severity
    const alerts = d.alerts.slice().sort((a, b) => (b.state === "open") - (a.state === "open") || order.indexOf(a.level) - order.indexOf(b.level));
    return [h("button.linkbtn", { onclick: () => go("alerts") }, T("ui.all_alerts")),
      h("div.top", {}, h("h1.brk", {}, d.title)),
      h("p.muted.lead", {}, h("button.linkbtn", { onclick: () => openDevice(g.id) }, g.display || T("ui.deleted_device")),
        ` · ${span}` + (g.ip4 ? ` · ${g.ip4}` : ""), d.rating !== "open" ? [" ", h("span.tag", {}, RATE()[d.rating])] : null),
      h("div.meaning.meaning-" + top.level, {}, levelChip(top.level), " ", T(`level.${top.level}.meaning`)),

      h("div.stack", {}, h("section.card", {}, h("header", {}, h("h2", {}, T("ui.rating"))),
        h("div.acts", {}, h("div.seg", { role: "group", "aria-label": T("ui.rating") }, Object.entries(RATE()).map(([k, t]) =>
          h("button", { "aria-pressed": String(d.rating === k), onclick: () => act("incident", { id: d.id, rating: k }, T("ui.saved")) }, t))),
          d.alerts.length > 1 && d.alerts.some(a => a.state === "new") && h("button.btn", { onclick: () => act("incident", { id: d.id, action: "seen" }, T("ui.marked_seen")) }, T("ui.mark_all_seen")),
          g.id && rules.length > 0 && h("button.btn", { onclick: () => muteDialog(rules, [{ id: g.id, name: g.display }]) }, T("ui.mute_dots"))),
        h("details", { open: d.note ? true : null }, h("summary", {}, T("ui.note")), note,
          h("div.acts", {}, h("button.btn", { onclick: () => act("incident", { id: d.id, note: note.value }, T("ui.note_saved")) }, T("ui.save_note")))))),

      h("div.stack", {}, d.guidance.slice(0, 1).map(x => h("section.card", {},
          h("header", {}, h("h2", {}, d.guidance.length > 1 ? T("ui.guidance_for", { title: x.title }) : T("ui.guidance"))), guide(x)))),

      h("div.stack", {}, h("section.card", {}, h("header", {}, h("h2", {}, d.alerts.length > 1 ? T("ui.alerts_n", { n: d.alerts.length }) : T("ui.alert"))),
        h("ul.rows", {}, alerts.slice(0, SHOWN).map(row)),
        alerts.length > SHOWN && h("details", {}, h("summary", {}, T("ui.more_alerts", { n: alerts.length - SHOWN })), h("ul.rows", {}, alerts.slice(SHOWN).map(row))))),

      d.guidance.length > 1 && h("div.stack", {}, h("section.card", {}, h("header", {}, h("h2", {}, T("ui.more_guidance"))),
          h("ul.rows", {}, d.guidance.slice(1).map(x => h("li.events", {}, h("details", {}, h("summary", {}, x.title), h("div.gap", {}, guide(x)))))))),

      h("details.tech", {}, h("summary", {}, T("ui.technical")),
      d.remotes.length ? h("div.stack", {}, h("section.card", {}, h("header", {}, h("h2", {}, T("ui.remotes"))),
        h("ul.rows", {}, d.remotes.map(c => h("li", {},
          h("div.head", {}, h("strong.brk", {}, c.value), " ", copyBtn(c.value), c.list ? h("span.tag.bad", {}, c.list) : null),
          h("dl.facts", {},
            c.ip ? [h("dt", {}, T("ui.name")), h("dd.brk", {}, c.name || T("ui.none_registered"))] : null,
            c.ip ? [h("dt", {}, T("ui.network")), h("dd.brk", {}, c.asn ? `AS${c.asn} ${c.operator}, ${c.country}` : T("ui.unknown"))] : null,
            h("dt", {}, T("ui.other_devices")), h("dd.brk", {}, c.others.length ? c.others.join(", ") : T("ui.none_recently"))),
          h("p.small", {}, T("ui.look_up"), c.links.map((l, i) => [i ? " · " : "", h("a", { href: l.url, target: "_blank", rel: "noopener noreferrer" }, l.title)]))))),
        h("p.small.muted", {}, T("ui.local_data_note")))) : null,

      h("div.stack", {}, h("section.card", {}, h("header", {}, h("h2", {}, T("ui.timeline")), h("span.small.muted", {}, T("ui.ten_minutes"))),
        d.timeline.length ? h("div.scroll.tall", {}, h("table", {}, h("thead", {}, h("tr", {}, h("th", {}, T("ui.time")), h("th", {}, ""), h("th", {}, T("ui.target")), h("th.r", {}, T("ui.volume")))),
          h("tbody", {}, d.timeline.map(r => h("tr" + (r.hit ? ".hit" : ""), {},
            h("td.num", {}, time2(r.minute * 60)),
            h("td", { title: { out: T("ui.outbound"), in: T("ui.inbound"), dns: T("ui.dns_lookup") }[r.dir] }, { out: "↑", in: "↓", dns: "?" }[r.dir]),
            h("td.brk", {}, r.dir === "dns" ? `DNS: ${r.host}` : label(r.host), r.dir !== "dns" ? h("span.small.muted", {}, ` · ${r.port}`) : null),
            h("td.r.num", {}, r.dir === "dns" ? `${r.dns}×` : `↑ ${bytes(r.up)} ↓ ${bytes(r.down)}`))))))
          : h("p.empty", {}, T("ui.no_history")))),

      d.evidence.length ? h("div.stack", {}, h("section.card", {}, h("header", {}, h("h2", {}, T("ui.evidence"))),
        h("p.small.muted", {}, T("ui.evidence_text")),
        h("ul.rows", {}, d.evidence.map(b => h("li", {}, h("a.brk", { href: b.url, download: "" }, b.name), h("span.small.muted", {}, " · " + T("ui.packets", { n: nf(b.packets, 0) }))))))) : null)];
  },

  async blocks() {
    const d = await api("blocks"), on = d.blocks.filter(b => b.state !== "released"), old = d.blocks.filter(b => b.state === "released");
    const row = b => h("li.alert", {}, h("div.head", {}, b.domain ? h("strong.brk", {}, b.domain) : h("button.linkbtn.brk", { onclick: () => openDevice(b.device_id) }, b.device || T("ui.deleted_device")),
      h("span.brk", {}, T(b.domain ? "ui.for_all_devices" : "ui.whole_device")), h("span.when.small.muted", {}, when(b.created))),
      h("p.small.muted", {}, T(b.origin === "auto" ? "ui.blocked_auto" : "ui.blocked_manual") + ", " +
        (b.state === "released" ? T("ui.released_again") : b.until ? T("ui.ends", { when: when(b.until) }) : T("ui.no_end"))),
      b.state === "error" && h("p.small", {}, T("ui.release_error", { error: b.error })),
      b.state !== "released" && h("div.acts", {}, h("button.btn", { onclick: () => act("release", { id: b.id }, T("ui.released")) }, T("ui.release"))));
    return [h("div.top", {}, h("h1", {}, T("ui.blocks")), on.length > 1 && h("button.btn", { onclick: async () => {
      if (await ask({ title: T("ui.release_all_q"), text: T("ui.release_all_text", { n: on.length }), ok: T("ui.release_all") })) act("release", { all: true }, T("ui.all_released")); } }, T("ui.release_all"))),
      modeBar(),
      h("div.stack", {}, h("section.card", {}, h("header", {}, h("h2", {}, T("ui.active"))), on.length ? h("ul.rows", {}, on.map(row)) : h("p.empty", {}, T("ui.nothing_blocked_list"))),
        old.length ? h("section.card", {}, h("header", {}, h("h2", {}, T("ui.earlier_blocks"))), h("ul.rows", {}, old.slice(0, 20).map(row))) : null,
        d.log.length ? h("section.card", {}, h("header", {}, h("h2", {}, T("ui.log"))), h("ul.rows", {}, d.log.map(p =>
          h("li", {}, h("span.brk", {}, p.text), h("div.small.muted", {}, `${p.who} · ${when(p.ts)}`))))) : null)];
  },

  async setup() {
    const c = await api("config"), sec = id => c.sections.find(x => x.id === id);
    const STEPS = ["fritzbox", "test", "mail", "done"];
    const step = STEPS.includes(S.step) ? S.step : "fritzbox";
    const to = k => { S.step = k; try { sessionStorage.setItem("chg.step", k); } catch {} scrollTo(0, 0); refresh(true); };
    const head = h("ol.steps", {}, STEPS.map(k => h("li", { class: k === step ? "on" : null }, T(`ui.step_${k}`))));
    const out = h("p.small.muted", { role: "status" });
    let body;
    if (step === "fritzbox") {
      const f = cfgFields(sec("fritzbox"), ["module.fritzbox.host", "module.fritzbox.user", "module.fritzbox.password"]);
      body = [h("p.intro", {}, T("ui.setup_fritz_text")), h("ol.small", {}, h("li", {}, T("ui.setup_fritz_1")), h("li", {}, T("ui.setup_fritz_2"))),
        f.rows, out, h("div.acts", {}, h("button.btn", { onclick: resultLine(out, () => fritzCheck(f.values())()) }, T("ui.check_connection")),
          h("button.btn.main", { onclick: async () => { if (await saveConfig(f.values())) to("test"); } }, T("ui.save_next"))), transferBox()];
    } else if (step === "test") {
      const t = c.fritztest;
      body = [h("p.intro", {}, T("ui.setup_test_text")), fritzTestBox(t, async iface => { if (await saveConfig({ "module.fritzbox.interface": iface })) to("mail"); }),
        h("div.acts", {}, !(t && t.running) && h("button.btn" + (t ? "" : ".main"), { onclick: startFritzTest }, t ? T("ui.test_again") : T("ui.test_start")),
          h("button.btn", { onclick: () => to("mail") }, t && !t.running ? T("ui.next") : T("ui.skip")))];
    } else if (step === "mail") {
      const f = cfgFields(sec("mail"), ["module.mail.server", "module.mail.port", "module.mail.encryption", "module.mail.user",
        "module.mail.password", "module.mail.from", "module.mail.to"]);
      const vals = () => ({ ...f.values(), "module.mail.enabled": true });
      body = [h("p.intro", {}, T("ui.setup_mail_text")), f.rows, out,
        h("div.acts", {}, h("button.btn", { onclick: resultLine(out, () => mailTest(vals())()) }, T("ui.send_test")),
          h("button.btn.main", { onclick: async () => { if (await saveConfig(vals())) to("done"); } }, T("ui.save_next")),
          h("button.btn", { onclick: () => to("done") }, T("ui.skip")))];
    } else {
      body = [h("p.intro", {}, T("ui.setup_done_text", { n: 14 })),
        h("div.acts", {}, h("button.btn.main", { onclick: async () => { await api("setupdone", {}).catch(() => {}); S.step = null; go("overview"); } }, T("ui.to_overview")))];
    }
    return [h("div.top", {}, h("h1", {}, T("ui.setup"))), head, h("section.card", {}, h("header", {}, h("h2", {}, T(`ui.step_${step}`))), body)];
  },

  async system() {
    const d = await api("settings"), s = S.status, save = settingsSaver(d);
    const num = (k, t) => h("label.field", {}, h("span", {}, t), h("input", { type: "number", min: 1, max: 100000, value: d.values[k],
      onchange: e => save({ values: { [k]: Number(e.target.value) } }) }));
    const CONSENT = ["phone", "computer"];
    const PARTS = { settings: T("ui.settings"), alerts: T("ui.part_alerts"), expert: T("ui.part_expert") };
    const part = PARTS[S.part] ? S.part : "settings";
    const head = [h("div.top", {}, h("h1", {}, T("ui.system"))), h("div.seg.parts", { role: "group", "aria-label": T("ui.system") },
      Object.entries(PARTS).map(([k, t]) => h("button", { "aria-pressed": String(part === k), onclick: () => { S.part = k; refresh(true); } }, t)))];
    if (part === "settings") return [...head,
      h("div.stack", {},
        h("section.card", {}, h("header", {}, h("h2", {}, T("ui.modules"))), s.modules.length ? h("ul.rows", {}, s.modules.map(m => h("li", {},
          h("strong", {}, m.title), " ", h("span.tag", {}, m.ok ? T("ui.running") : T("ui.faulty")), h("div.brk", {}, m.status),
          m.abilities.length ? h("div.small.muted", {}, T("ui.can", { list: m.abilities.join(", ") })) : null,
          m.name === "mail" && h("div.acts", {}, h("button.btn", { onclick: () => act("testmail", {}, T("ui.test_sent")) }, T("ui.send_test")))))) : h("p.empty", {}, T("ui.no_modules"))),
        await settingsCard(),
        s.modules.some(m => m.name === "fritzfilter") && await fritzfilterCard(),
        h("section.card", {}, h("header", {}, h("h2", {}, T("ui.transfer_title"))), transferBox()),
        updateNote(s),
        h("p.small.muted", {}, T("ui.version", { v: s.version, since: when(s.since), packets: nf(s.packets, 0), dns: nf(s.dns, 0) })),
        h("div.acts", {}, langPicker(), h("button.btn", { onclick: logout }, T("ui.logout"))))];
    if (part === "alerts") return [...head,
      h("div.stack", {},
        h("section.card", {}, h("header", {}, h("h2", {}, T("ui.alerts"))),
          h("label.field", {}, h("span", {}, T("ui.notify_from")),
            h("select", { onchange: e => save({ values: { notify_from: e.target.value } }) }, ["critical", "warning", "info"].map(l =>
              h("option", { value: l, selected: (d.values.notify_from || "warning") === l }, T(`ui.notify_${l}`)))),
            h("small.help", {}, T("ui.notify_help"))),
          h("ul.levels", {}, ["critical", "warning", "info"].map(l => h("li", {}, levelChip(l), " ", T(`level.${l}.meaning`)))),
          h("details.cfg", {}, h("summary", {}, T("ui.rules_detail")), h("p.small.muted", {}, T("ui.rules_mail_note")), s.mode === "monitor"
          ? h("p.small.muted", {}, T("ui.rules_monitor")) : null,
          h("ul.rows", {}, Object.entries(d.rules).map(([k, r]) => h("li.rule", {},
            h("label.check", {}, h("input", { type: "checkbox", checked: r.enabled, onchange: e => {
              e.target.closest("li").querySelector("select").disabled = !e.target.checked;
              save({ rules: { [k]: { enabled: e.target.checked } } }); } }),
              h("span", {}, levelChip(r.level), " ", h("span.lvl.lvl-" + r.level, {}, r.title), h("br"), h("span.small.muted", {}, r.info))),
            h("select", { "aria-label": T("ui.reaction", { title: r.title }), disabled: !r.enabled, onchange: e => save({ rules: { [k]: { action: e.target.value } } }) },
              [["report", T("ui.report_only")], ["ask", T("ui.propose_block")], r.auto && ["block", T("ui.block_auto")]].filter(Boolean).map(([v, t]) =>
                h("option", { value: v, selected: v === r.action }, t))),
            h("label.check", {}, h("input", { type: "checkbox", checked: r.mail, onchange: e => save({ rules: { [k]: { mail: e.target.checked } } }) }), T("ui.mail"))))))),
        d.muted.length ? h("section.card", {}, h("header", {}, h("h2", {}, T("ui.muted_alerts"))), h("ul.rows", {}, d.muted.map(m =>
          h("li.bar", {}, h("span.brk", {}, m.title, " · ", m.device), h("button.linkbtn", { onclick: () =>
            act("mute", { rule: m.rule, devices: [m.device_id], on: false }, T("ui.reported_again")) }, T("ui.report_again")))))) : null,
        h("section.card", {}, h("header", {}, h("h2", {}, T("ui.blocks"))),
          h("label.check", {}, h("input", { type: "checkbox", checked: !!d.values.device_block, onchange: async e => { const box = e.target;
            if (box.checked && !await ask({ title: T("ui.device_block_q"), text: T("ui.device_block_text"), ok: T("ui.turn_on") })) { box.checked = false; return; }
            save({ values: { device_block: box.checked } }); } }),
            h("span", {}, T("ui.device_block"), h("br"), h("span.small.muted", {}, T("ui.device_block_help")))),
          h("div.grid.gap", {}, num("block_minutes", T("ui.block_minutes")))),
        d.exceptions.length ? h("section.card", {}, h("header", {}, h("h2", {}, T("ui.false_alarms"))), h("ul.rows", {}, d.exceptions.map(x =>
          h("li.bar", {}, h("span.brk", {}, x), h("button.linkbtn", { onclick: () => act("exception", { remove: x }, T("ui.reported_again")) }, T("ui.report_again")))))) : null)];
    return [...head, h("p.intro", {}, T("ui.expert_text")),
      h("div.stack", {},
        h("section.card", {}, h("header", {}, h("h2", {}, T("ui.thresholds"))),
          h("div.grid", {}, num("upload_min_mb", T("ui.upload_min")), num("upload_factor", T("ui.upload_factor")),
            num("max_targets", T("ui.max_targets")), num("new_target_upload_mb", T("ui.new_target_upload"))),
          h("p.small", {}, T("ui.behaviour_for")),
          d.categories.map(k => h("label.check", {}, h("input", { type: "checkbox", checked: d.values.categories.includes(k),
            onchange: e => save({ values: { categories: e.target.checked ? [...d.values.categories, k] : d.values.categories.filter(x => x !== k) } }) }), category(k)))),
        h("section.card", {}, h("header", {}, h("h2", {}, T("ui.content_analysis"))),
          h("p.small.muted", {}, T("ui.content_text")),
          d.categories.filter(k => k !== "unknown").map(k => h("label.check", {}, h("input", { type: "checkbox", checked: d.values.content_categories.includes(k),
            onchange: async e => { const box = e.target, on = box.checked;
              if (on && CONSENT.includes(k) && !await ask({ title: T("ui.content_q", { category: category(k) }), ok: T("ui.turn_on"),
                text: T("ui.content_consent") })) { box.checked = false; return; }
              save({ values: { content_categories: on ? [...d.values.content_categories, k] : d.values.content_categories.filter(x => x !== k) } }); } }), category(k))),
          h("label.check", {}, h("input", { type: "checkbox", checked: d.values.evidence !== false, onchange: e => save({ values: { evidence: e.target.checked } }) }),
            h("span", {}, T("ui.store_evidence"), h("br"), h("span.small.muted", {}, T("ui.store_evidence_text")))),
          h("label.check", {}, h("input", { type: "checkbox", checked: !!d.values.report_blocked, onchange: e => save({ values: { report_blocked: e.target.checked } }) }),
            h("span", {}, T("ui.report_blocked"), h("br"), h("span.small.muted", {}, T("ui.report_blocked_text"))))))];
  },
};

/* Saves without building the page anew: the control already shows the new value, and a rebuild would fold the rules,
   move the page and drop what is typed elsewhere. One after the other, so that quick changes do not overwrite each other. */
function settingsSaver(d) {
  let last = Promise.resolve();
  return b => {
    Object.assign(d.values, b.values);  // the lists of categories build on it
    return last = last.then(async () => {
      try {
        await api("settings", b);
        toast(T("ui.saved"));
        if (b.values && ("notify_from" in b.values || "device_block" in b.values)) {  // badge in the menu, buttons for blocking
          S.status = await api("status");
          $(".shell > nav")?.replaceWith(shell());
        }
      } catch (e) {
        if (e.message === "logged-out") return;
        toast(e.message);
        await refresh(true);  // not saved: show what really applies
      }
    });
  };
}

async function settingsCard() {
  const c = await api("config");
  return h("section.card", {}, h("header", {}, h("h2", {}, T("ui.settings"))), h("p.small.muted", {}, T("ui.settings_text")),
    c.sections.map(sec => {
      const f = cfgFields(sec), out = h("p.small.muted", { role: "status" }), extra = [];
      if (sec.id === "fritzbox") {
        extra.push(h("button.btn", { onclick: resultLine(out, () => fritzCheck(f.values())()) }, T("ui.check_connection")));
      }
      if (sec.id === "mail") extra.push(h("button.btn", { onclick: resultLine(out, () => mailTest(f.values())()) }, T("ui.send_test")));
      return h("details.cfg", { open: sec.id === "fritzbox" && c.fritztest && c.fritztest.running ? true : null },
        h("summary", {}, T("cfg.section." + sec.id)),
        f.rows, out,
        h("div.acts", {}, h("button.btn.main", { onclick: async () => { if (await saveConfig(f.values())) refresh(true); } }, T("ui.save")), extra),
        sec.id === "fritzbox" && h("div.gap", {}, h("p.small.muted", {}, T("ui.test_text")),
          fritzTestBox(c.fritztest, async iface => { if (await saveConfig({ "module.fritzbox.interface": iface })) refresh(true); }),
          !(c.fritztest && c.fritztest.running) && h("div.acts", {}, h("button.btn", { onclick: startFritzTest }, T("ui.test_start")))));
    }));
}

async function fritzfilterCard() {
  const d = await api("fritzfilter"), box = d.box || {};
  const name = [box.model, box.fritzos && "FRITZ!OS " + box.fritzos].filter(Boolean).join(", ");
  return h("section.card", {}, h("header", {}, h("h2", {}, T("ff.title")), h("span.small.muted", {}, T("ff.size", { n: nf(d.total, 0), mb: nf(d.bytes / 1e6, 1) }))),
    box.support && h("p.intro", { class: box.support === "yes" ? "intro ok" : "intro" }, T("ff.support_" + box.support, { box: name })),
    h("ol", {}, h("li", {}, T("ff.step1")), h("li", {}, T("ff.step2"), h("div.bar", {}, h("code.brk.small", {}, d.url), copyBtn(d.url))), h("li", {}, T("ff.step3"))),
    h("p.intro", { class: d.fetched ? "intro ok" : "intro" }, d.fetched ? T("ff.fetched", { when: when(d.fetched.time) }) : T("ff.not_fetched")),
    d.monitor && (d.pro || d.add_detected) && h("p.intro", {}, T("ff.monitor")),
    d.pro && h("p.small", {}, d.pro.loaded ? T("ff.pro_loaded", { when: when(d.pro.loaded) }) : T("ff.pro_missing"),
      d.pro.error && [" ", T("ff.pro_error", { error: d.pro.error })]),
    d.pro && h("p.small.muted", {}, T("ff.memory")),
    d.add_detected && h("p.small.muted", {}, T("ff.detected")),
    h("p.small.muted", {}, T("ff.note")),
    d.domains.length ? h("details", {}, h("summary.small", {}, T("ff.show_list")), h("pre.out", {}, d.domains.join("\n"))) : null);
}

/* ------------------------------------------------------------ shell */
const TABS = [["overview", "ui.overview", "M4 12 12 5l8 7M6 10.5V19h12v-8.5"], ["devices", "ui.devices", "M3 5h13v10H3zM7 19h5M19 9h2v10h-5v-2"],
  ["alerts", "ui.alerts", "M12 4a5 5 0 0 1 5 5c0 5 2 6 2 7H5c0-1 2-2 2-7a5 5 0 0 1 5-5zM10 19.5a2 2 0 0 0 4 0"],
  ["blocks", "ui.blocks", "M12 4a8 8 0 1 0 0 16 8 8 0 0 0 0-16zM6.5 6.5l11 11"], ["system", "ui.system", "M4 7h9M17 7h3M4 17h3M11 17h9M15 5v4M9 15v4"]];
function go(tab) { S.tab = tab; history.pushState({ ...pos() }, "", "#" + tab); scrollTo(0, 0); refresh(true); }
function openDevice(id) { S.device = id; S.tab = "device"; history.pushState(pos(), "", "#device-" + id); scrollTo(0, 0); refresh(true); }
const pos = () => ({ tab: S.tab, device: S.device, incident: S.incident });
function fromHash() {
  const hash = location.hash.slice(1), m = hash.match(/^device-(\d+)$/), v = hash.match(/^(?:incident|vorfall)-(\d+)$/);
  if (v) { S.tab = "incident"; S.incident = Number(v[1]); }
  else if (m) { S.tab = "device"; S.device = Number(m[1]); } else S.tab = views[hash] && hash !== "device" && hash !== "incident" ? hash : "overview";
  if (S.tab === "setup") { S.setupShown = true; try { S.step = sessionStorage.getItem("chg.step"); } catch {} }
}
addEventListener("popstate", () => { fromHash(); refresh(true); });
async function logout() { try { await api("logout", {}); } catch {} login(true); }

function shell() {
  const cur = S.tab === "device" ? "devices" : S.tab === "incident" ? "alerts" : S.tab;
  return h("nav", { "aria-label": T("ui.areas") }, h("div.logo", {}, h("img", { src: "icon.svg", alt: "" }), "CyberHomeGuard"),
    TABS.map(([k, t, d]) => h("button.tab", { "aria-current": cur === k ? "page" : null, onclick: () => go(k) },
      svg("svg", { viewBox: "0 0 24 24", "aria-hidden": "true" }, svg("path", { d })), h("span", {}, T(t)),
      k === "alerts" && S.status.new ? h("span.badge", { "aria-label": T("ui.n_open", { n: S.status.new }) }, S.status.new > 99 ? "99+" : String(S.status.new)) : null)),
    h("button.tab.logout", { onclick: logout }, T("ui.logout")));
}
let run = 0;
async function refresh(force) {
  const busy = document.activeElement && /INPUT|SELECT|TEXTAREA/.test(document.activeElement.tagName) || document.querySelector("details[open]");
  if (!force && (busy || $("#dlg").open || document.hidden || !S.status || S.tab === "setup")) return;
  const my = ++run;
  try {
    S.status = await api("status");
    const kids = (await views[S.tab]()).filter(Boolean);
    if (my !== run) return;
    const y = scrollY;
    $("#root").replaceChildren(h("div.shell", {}, shell(), h("main", {}, kids)));
    scrollTo(0, y);
  } catch (e) {
    if (e.message === "logged-out" || my !== run) return;
    if (S.status) toast(e.message); else $("#root").replaceChildren(h("main", {}, h("div.notice", {}, e.message)));
  }
}
let configured = true;
function login(ready) {
  S.status = null;
  if (ready !== undefined) configured = ready;
  const pw = h("input", { type: "password", autocomplete: "current-password", required: true }), err = h("p.err", { role: "alert" });
  $("#root").replaceChildren(h("div.login", {}, h("img", { src: "icon.svg", alt: "" }), h("h1", {}, "CyberHomeGuard"),
    configured === false ? setupForm()
      : h("form", { onsubmit: async e => { e.preventDefault(); err.textContent = "";
          try { await api("login", { password: pw.value }); refresh(true); } catch (x) { err.textContent = x.message; pw.select(); } } },
        h("label.field", {}, h("span", {}, T("ui.password")), pw), err, h("button.btn.main", { type: "submit" }, T("ui.login"))),
    h("div.gap", {}, langPicker())));
  if (configured !== false) pw.focus();
}
function setupForm() {
  const input = (type, extra) => h("input", { type, required: true, ...extra });
  const code = input("text", { inputmode: "numeric", autocomplete: "one-time-code", placeholder: "1234-5678" });
  const pw = input("password", { autocomplete: "new-password", minlength: 10 }), pw2 = input("password", { autocomplete: "new-password" });
  const err = h("p.err", { role: "alert" });
  return h("form", { onsubmit: async e => { e.preventDefault(); err.textContent = "";
      if (pw.value !== pw2.value) { err.textContent = T("ui.passwords_differ"); return; }
      try { await api("setup", { code: code.value, password: pw.value, language: LANG }); S.tab = "setup"; S.step = "fritzbox"; S.setupShown = true; refresh(true); }
      catch (x) { err.textContent = x.message; } } },
    h("p.intro", {}, T("ui.setup_intro")),
    h("label.field", {}, h("span", {}, T("ui.setup_code")), code, h("small.help", {}, T("ui.setup_code_help"))),
    h("label.field", {}, h("span", {}, T("ui.new_password")), pw, h("small.help", {}, T("ui.password_rule"))),
    h("label.field", {}, h("span", {}, T("ui.password_again")), pw2),
    err, h("button.btn.main", { type: "submit" }, T("ui.setup_start")));
}
(async () => {
  await loadLang(savedLang() || (navigator.language || "en").slice(0, 2));
  fromHash();
  refresh(true);
  setInterval(() => refresh(false), 20000);
})();
