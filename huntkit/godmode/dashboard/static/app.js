"use strict";

// HuntKit God Mode dashboard.
// The page reads JSON from the GET routes and changes the workspace only
// through the three POST actions (draft approval, verdict, plan step).
// Every value from the workspace (traffic, agent output, operator notes) goes
// into the page through textContent or setAttribute, never as markup.

const SVG = "http://www.w3.org/2000/svg";
const STAGES = ["surface", "lead", "finding", "evidence", "confirmed"];
const STEP_STATUSES = ["todo", "done", "skipped"];
const main = document.getElementById("main");
let state = { hosts: [], host: "", csrf: "" };

function el(tag, props, ...children) {
  const node = document.createElement(tag);
  for (const [key, value] of Object.entries(props || {})) {
    if (key === "class") node.className = value;
    else if (key === "onclick") node.addEventListener("click", value);
    else if (key === "onchange") node.addEventListener("change", value);
    else node.setAttribute(key, value);
  }
  for (const child of children.flat(Infinity)) {
    if (child === null || child === undefined || child === false) continue;
    node.append(child instanceof Node ? child : document.createTextNode(String(child)));
  }
  return node;
}

function svg(tag, attrs) {
  const node = document.createElementNS(SVG, tag);
  for (const [key, value] of Object.entries(attrs || {})) node.setAttribute(key, String(value));
  return node;
}

async function api(path, params) {
  const query = new URLSearchParams(params || {}).toString();
  const res = await fetch(path + (query ? "?" + query : ""), {
    credentials: "same-origin",
    headers: { Accept: "application/json" },
  });
  if (res.status === 401) throw new Error("Session expired. Open the URL printed by `huntkit godmode dashboard` again.");
  const body = await res.json();
  if (!res.ok) throw new Error(body.error || res.statusText);
  return body;
}

async function post(path, body) {
  const res = await fetch(path, {
    method: "POST",
    credentials: "same-origin",
    headers: { Accept: "application/json", "Content-Type": "application/json", "X-HuntKit-CSRF": state.csrf },
    body: JSON.stringify(body),
  });
  if (res.status === 401) throw new Error("Session expired. Open the URL printed by `huntkit godmode dashboard` again.");
  const type = res.headers.get("Content-Type") || "";
  const reply = type.startsWith("application/json") ? await res.json() : { error: await res.text() };
  if (!res.ok) throw new Error(reply.error || res.statusText);
  return reply;
}

// Run an action, show any error next to the control, then redraw the view.
async function act(status, path, body) {
  status.className = "status muted";
  status.textContent = "Saving…";
  try {
    await post(path, body);
    status.textContent = "";
    render();
  } catch (err) {
    status.className = "status error";
    status.textContent = err.message;
  }
}

function button(text, onclick, cls) {
  return el("button", { type: "button", class: "act" + (cls ? " " + cls : ""), onclick }, text);
}

function select(options, current, onchange) {
  const node = el("select", { onchange });
  for (const value of options) {
    const opt = el("option", { value }, value);
    if (value === current) opt.selected = true;
    node.append(opt);
  }
  return node;
}

function badge(text, cls) {
  return el("span", { class: "badge" + (cls ? " " + cls : "") }, text);
}

function table(headers, rows, onRow) {
  const head = el("tr", {}, headers.map((h) => el("th", {}, h)));
  const body = rows.map((row, i) => {
    const tr = el("tr", onRow ? { class: "click", onclick: () => onRow(i) } : {});
    for (const cell of row) tr.append(el("td", {}, cell));
    return tr;
  });
  return el("table", {}, el("thead", {}, head), el("tbody", {}, body));
}

function empty(text) {
  return el("div", { class: "empty" }, text);
}

function card(num, label, sub) {
  return el("div", { class: "card" }, el("div", { class: "num" }, num), el("div", { class: "label" }, label), sub ? el("div", { class: "sub" }, sub) : null);
}

function kv(pairs) {
  return el("div", { class: "kv" }, pairs.flatMap(([k, v]) => [el("div", { class: "k" }, k), el("div", {}, v)]));
}

function summarize(counts) {
  return Object.entries(counts || {}).map(([k, v]) => `${v} ${k}`).join(", ") || "none";
}

function hostPicker(onPick) {
  const select = el("select", { onchange: (e) => { state.host = e.target.value; onPick(); } }, el("option", { value: "" }, "all hosts"));
  for (const host of state.hosts) {
    const opt = el("option", { value: host }, host);
    if (host === state.host) opt.selected = true;
    select.append(opt);
  }
  return el("label", {}, "Host ", select);
}

function link(text, hash) {
  return el("a", { href: hash }, text);
}

// --- views ----------------------------------------------------------------------
async function overview() {
  const o = await api("/api/overview");
  state.hosts = o.hosts;
  const n = o.nodes;
  const total = STAGES.reduce((sum, s) => sum + o.stages[s], 0) || 1;
  const bar = el("div", { class: "bar" }, STAGES.map((s) => {
    const part = el("span", { class: "stage-" + s, title: `${s}: ${o.stages[s]}` });
    part.style.width = (100 * o.stages[s]) / total + "%";
    return part;
  }));
  const legend = el("div", { class: "legend" }, STAGES.map((s) => el("span", {}, badge(s, "stage-" + s), String(o.stages[s]))));
  return [
    el("h2", {}, "Workspace"),
    el("div", { class: "cards" },
      card(n.host, "hosts", o.scope.length ? "scope: " + o.scope.join(", ") : "no scope set"),
      card(n.endpoint, "endpoints", `${n.param} parameters`),
      card(n.signal, "live recon signals"),
      card(n.hypothesis, "hypotheses", `${o.investigations} investigation(s)`),
      card(n.draft, "Repeater drafts", summarize(o.drafts)),
      card(o.findings.total, "findings", summarize(o.findings.status)),
      card(n.evidence, "evidence items", summarize(o.findings.confidence)),
    ),
    el("h2", {}, "Attack paths by stage"),
    bar,
    legend,
    el("h2", {}, "Furthest along"),
    o.top_paths.length ? pathTable(o.top_paths) : empty("No attack paths yet: run recon, import traffic or open a finding."),
  ];
}

function pathTable(paths) {
  return table(
    ["stage", "playbook", "recon", "hosts", "endpoints", "leads", "findings", "next"],
    paths.map((p) => [
      badge(p.stage, "stage-" + p.stage),
      el("span", {}, el("strong", {}, p.playbook), el("div", { class: "muted" }, p.title)),
      p.severity || "-",
      el("span", { class: "mono host" }, p.hosts.join(" ")),
      String(p.endpoints.length),
      String(p.hypotheses.length + p.drafts.length),
      p.findings.length ? p.findings.map((f) => [link(f, "#/finding/" + encodeURIComponent(f)), " "]) : "-",
      el("span", { class: "mono muted" }, p.next),
    ]),
  );
}

async function paths() {
  const rows = await api("/api/paths", { host: state.host });
  const refuted = [...new Set(rows.flatMap((p) => p.refuted))];
  return [
    el("div", { class: "toolbar" }, hostPicker(render)),
    rows.length ? pathTable(rows) : empty("No attack paths for this selection."),
    refuted.length ? el("p", { class: "muted" }, "Refuted, not counted: " + refuted.join(", ")) : null,
  ];
}

async function graph() {
  const g = await api("/api/graph", { host: state.host });
  const side = el("div", { class: "side" }, el("p", { class: "muted" }, "Click a node to see its attributes and edges."));
  const tools = el("div", { class: "toolbar" }, hostPicker(render), el("span", { class: "muted" }, summarize(g.counts)));
  if (g.truncated) {
    return [tools, empty("The graph is too large to draw whole. Pick a host above.")];
  }
  if (!g.nodes.length) return [tools, empty("The graph is empty.")];

  const W = 220;
  const H = 24;
  const pos = new Map(g.nodes.map((n) => [n.id, n]));
  const root = svg("svg", { width: g.width, height: g.height, viewBox: `0 0 ${g.width} ${g.height}` });
  const edgeEls = [];
  for (const e of g.edges) {
    const a = pos.get(e.src);
    const b = pos.get(e.dst);
    if (!a || !b) continue;
    const [left, right] = a.x <= b.x ? [a, b] : [b, a];
    const x1 = left.x + (left.x === right.x ? 0 : W);
    const y1 = left.y + H / 2;
    const x2 = right.x;
    const y2 = right.y + H / 2;
    const mid = (x1 + x2) / 2 + (left.x === right.x ? -40 : 0);
    const path = svg("path", { class: "edge", d: `M${x1},${y1} C${mid},${y1} ${mid},${y2} ${x2},${y2}` });
    path.append(Object.assign(svg("title"), { textContent: e.rel }));
    edgeEls.push({ path, e });
    root.append(path);
  }
  for (const n of g.nodes) {
    const group = svg("g", { class: "node k-" + n.kind, transform: `translate(${n.x},${n.y})` });
    group.append(svg("rect", { width: W, height: H }));
    const text = svg("text", { x: 8, y: 16 });
    const label = `${n.kind}: ${n.label}`;
    text.textContent = label.length > 34 ? label.slice(0, 33) + "…" : label;
    const title = svg("title");
    title.textContent = n.id;
    group.append(text, title);
    group.addEventListener("click", () => {
      root.querySelectorAll(".node.sel").forEach((x) => x.classList.remove("sel"));
      group.classList.add("sel");
      for (const { path, e } of edgeEls) path.classList.toggle("hot", e.src === n.id || e.dst === n.id);
      showNode(side, n.id);
    });
    root.append(group);
  }
  return [tools, el("div", { class: "split" }, el("div", { class: "graphbox" }, root), side)];
}

async function showNode(side, id) {
  side.replaceChildren(el("p", { class: "muted" }, "Loading…"));
  try {
    const n = await api("/api/node", { id });
    const attrs = Object.entries(n.attrs).map(([k, v]) => [k, typeof v === "object" ? JSON.stringify(v) : String(v)]);
    const edges = [...n.out.map((e) => ["→ " + e.rel, e.dst]), ...n.in.map((e) => ["← " + e.rel, e.src])];
    const extra = n.kind === "finding" ? el("p", {}, link("Open finding", "#/finding/" + encodeURIComponent(id.split(":")[1]))) : null;
    side.replaceChildren(el("div", {},
      el("h2", {}, n.kind),
      el("p", { class: "mono" }, n.label),
      extra,
      attrs.length ? kv(attrs) : null,
      el("h2", {}, "Edges"),
      edges.length ? kv(edges.map(([k, v]) => [k, el("span", { class: "mono" }, v)])) : el("p", { class: "muted" }, "none"),
    ));
  } catch (err) {
    side.replaceChildren(el("p", { class: "error" }, err.message));
  }
}

async function findings() {
  const rows = await api("/api/findings");
  if (!rows.length) return empty("No findings yet. Open one with `huntkit godmode evidence new`.");
  return table(
    ["id", "title", "host", "severity", "confidence", "status", "evidence", "plan"],
    rows.map((f) => [
      el("span", { class: "mono" }, f.id),
      f.title,
      el("span", { class: "mono" }, f.host),
      f.severity,
      f.confidence + (f.tampered ? " (tampered)" : ""),
      badge(f.status, "status-" + f.status),
      String(f.evidence),
      f.plan ? `${f.plan.finished}/${f.plan.total}` : "-",
    ]),
    (i) => { location.hash = "#/finding/" + encodeURIComponent(rows[i].id); },
  );
}

async function findingView(id) {
  const d = await api("/api/finding", { id });
  const f = d.finding;
  const a = d.assessment;
  const detail = el("div", {});
  const evidence = d.evidence.length
    ? table(
        ["id", "kind", "request", "status", "intact", "captured", "note"],
        d.evidence.map((e) => [el("span", { class: "mono" }, e.id), e.kind, el("span", { class: "mono" }, `${e.method} ${e.url}`), String(e.status ?? "-"), e.intact ? "yes" : "CHANGED", e.captured, e.note]),
        (i) => showEvidence(detail, f.id, d.evidence[i].id),
      )
    : empty("No evidence yet.");
  const plan = d.plan
    ? [
        el("p", { class: "muted" }, `${d.plan.progress[0]}/${d.plan.progress[1]} finished` + (d.plan.author ? `, by ${d.plan.author}` : "") + (d.plan.playbook ? `, playbook ${d.plan.playbook}` : "")),
        table(
          ["step", "status", "kind", "title", "do", "supports if", "refutes if", "evidence"],
          d.plan.steps.map((s) => {
            const note = el("span", { class: "status" });
            const pick = select(STEP_STATUSES, s.status, (e) => act(note, "/api/actions/plan-step", { finding: f.id, step: s.id, status: e.target.value }));
            return [s.id, el("span", {}, pick, note), s.kind, s.title, s.guidance, s.expect, s.refute, el("span", { class: "mono" }, s.evidence.join(" "))];
          }),
        ),
      ]
    : empty("No plan. Create one with `godmode evidence plan new` or `godmode agents plan`.");
  return [
    el("p", {}, link("← Findings", "#/findings")),
    el("h2", {}, `${f.id} ${f.title}`),
    el("div", { class: "two" },
      kv([
        ["host", el("span", { class: "mono" }, f.host)],
        ["severity", f.severity],
        ["hypothesis", f.hypothesis || "-"],
        ["drafts", f.drafts.join(", ") || "-"],
        ["created", f.created],
      ]),
      kv([
        ["confidence", a.confidence],
        ["status", badge(a.status, "status-" + a.status)],
        ["why", a.reasons.join("; ") || "-"],
        ["verdict", d.verdict ? `${d.verdict.verdict} by ${d.verdict.actor}` + (d.verdict.indicator ? `, indicator: ${d.verdict.indicator}` : "") : "none"],
      ]),
    ),
    el("h2", {}, "Your verdict"),
    verdictForm(f.id, d.verdict),
    el("h2", {}, "Plan"),
    plan,
    el("h2", {}, "Evidence"),
    evidence,
    detail,
    el("h2", {}, "Timeline"),
    d.timeline.length
      ? table(["time", "actor", "action", "result"], d.timeline.map((t) => [t.ts, t.actor, t.action, t.outcome ?? (t.allowed ? "allowed" : "refused: " + (t.reason || ""))]))
      : empty("No audit entries."),
  ];
}

function verdictForm(findingId, current) {
  const status = el("span", { class: "status" });
  const indicator = el("input", { type: "text", maxlength: "2000", placeholder: "text the test response shows and the baseline does not", value: current ? current.indicator || "" : "" });
  const note = el("input", { type: "text", maxlength: "2000", placeholder: "why (optional)", value: current ? current.note || "" : "" });
  const choice = select(["confirmed", "refuted", "clear"], current ? current.verdict : "confirmed", () => {
    indicator.disabled = choice.value !== "confirmed";
    note.disabled = choice.value === "clear";
  });
  indicator.disabled = choice.value !== "confirmed";
  const save = () => act(status, "/api/actions/verdict", {
    finding: findingId,
    verdict: choice.value,
    indicator: choice.value === "confirmed" ? indicator.value : "",
    note: choice.value === "clear" ? "" : note.value,
  });
  return el("div", { class: "form" },
    el("label", {}, "Verdict ", choice),
    el("label", { class: "grow" }, "Indicator ", indicator),
    el("label", { class: "grow" }, "Note ", note),
    button("Save verdict", save, "primary"),
    status,
    el("p", { class: "muted full" }, "A confirmed verdict still needs evidence: the indicator has to appear in a stored test response and not in the baseline."),
  );
}

async function showEvidence(box, finding, id) {
  box.replaceChildren(el("p", { class: "muted" }, "Loading…"));
  try {
    const d = await api("/api/evidence", { finding, id });
    box.replaceChildren(
      el("h2", {}, `${id} (${d.item.kind}${d.item.intact ? "" : ", files changed after capture"})`),
      el("div", { class: "two" },
        el("div", {}, el("div", { class: "muted" }, "request (redacted)"), el("pre", {}, d.request)),
        el("div", {}, el("div", { class: "muted" }, "response (redacted)"), el("pre", {}, d.response)),
      ),
    );
  } catch (err) {
    box.replaceChildren(el("p", { class: "error" }, err.message));
  }
}

async function traffic() {
  const rows = await api("/api/endpoints");
  if (!rows.length) return empty("No traffic yet. Import some with `huntkit godmode traffic import`.");
  return table(
    ["endpoint", "hits", "statuses", "parameters"],
    rows.map((e) => [
      el("span", { class: "mono" }, e.key),
      String(e.hits),
      e.statuses.join(" "),
      e.params.map((p) => el("div", {}, el("span", { class: "mono" }, p.name), " ", el("span", { class: "muted" }, p.locations.join("/")), " ", p.hints.map((h) => badge(h)))),
    ]),
  );
}

// The status changes the draft store allows from each status.
const DRAFT_MOVES = {
  proposed: [["Approve", "approved"], ["Reject", "rejected"]],
  approved: [["Reject", "rejected"]],
  rejected: [["Approve", "approved"]],
  delivered: [["Send again", "approved"]],
};

function draftButtons(d) {
  const status = el("span", { class: "status" });
  const moves = (DRAFT_MOVES[d.status] || []).map(([label, to]) =>
    button(label, () => act(status, "/api/actions/draft-status", { id: d.id, status: to }), to === "approved" ? "primary" : ""));
  return el("span", { class: "actions" }, moves, status);
}

async function agents() {
  const [invs, drafts] = await Promise.all([api("/api/investigations"), api("/api/drafts")]);
  const invBlocks = invs.length
    ? invs.map((inv) => [
        el("h2", {}, `${inv.id} `, badge(inv.status), el("span", { class: "muted" }, ` ${inv.model}, ${inv.dropped} dropped`)),
        inv.error ? el("p", { class: "error" }, inv.error) : null,
        inv.hypotheses.length
          ? table(["confidence", "class", "title", "endpoint", "next check"], inv.hypotheses.map((h) => [h.confidence, h.bug_class, h.title, el("span", { class: "mono" }, h.endpoint), h.next_check]))
          : empty("No hypotheses."),
      ])
    : [empty("No investigations yet. Run `huntkit godmode agents run`.")];
  return [
    el("h2", {}, "Repeater drafts"),
    drafts.length
      ? table(["id", "status", "title", "request", "expect", "by", ""], drafts.map((d) => [el("span", { class: "mono" }, d.id), badge(d.status), d.title + (d.unsafe ? " (unsafe method)" : ""), el("span", { class: "mono" }, `${d.method} ${d.url}`), d.expect, d.author, draftButtons(d)]))
      : empty("No drafts."),
    invBlocks,
  ];
}

// --- routing --------------------------------------------------------------------
const VIEWS = { overview, paths, graph, findings, traffic, agents };

async function render() {
  const [, view, arg] = (location.hash || "#/overview").split("/");
  for (const a of document.querySelectorAll("#nav a")) {
    a.classList.toggle("active", a.dataset.view === (view === "finding" ? "findings" : view));
  }
  main.replaceChildren(el("p", { class: "muted" }, "Loading…"));
  try {
    if (!state.hosts.length && view !== "overview") state.hosts = (await api("/api/overview")).hosts;
    const content = view === "finding" ? await findingView(decodeURIComponent(arg || "")) : await (VIEWS[view] || overview)();
    main.replaceChildren(...[content].flat(Infinity).filter(Boolean));
  } catch (err) {
    main.replaceChildren(el("p", { class: "error" }, err.message));
  }
}

async function start() {
  try {
    const [o, session] = await Promise.all([api("/api/overview"), api("/api/session")]);
    state.hosts = o.hosts;
    state.csrf = session.csrf;
    document.getElementById("program").textContent = o.program;
  } catch (err) {
    main.replaceChildren(el("p", { class: "error" }, err.message));
    return;
  }
  document.getElementById("refresh").addEventListener("click", render);
  window.addEventListener("hashchange", render);
  render();
}

start();
