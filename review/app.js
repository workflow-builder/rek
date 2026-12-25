"use strict";

const $ = id => document.getElementById(id);
const { stages, levels, limits } = RekReview;
const actionNames = { assess: "Review severity", revision: "Add revision", check: "Record check", signoff: "Sign off" };
const past = { assess: "Severity reviewed", revision: "Revision added", check: "Check recorded", signoff: "Signed off" };
const icons = {
  plus: "M12 5v14M5 12h14", down: "m6 9 6 6 6-6", x: "M6 6l12 12M18 6 6 18",
  right: "m9 6 6 6-6 6", left: "m15 6-6 6 6 6", back: "M20 12H4m7-7-7 7 7 7",
  arrow: "M4 12h16m-7-7 7 7-7 7",
  upload: "M4 15v5h16v-5M12 15V3M6 9l6-6 6 6",
  download: "M4 15v5h16v-5M12 3v12m-6-6 6 6 6-6",
  shield: "M12 2 4 5v6q0 7 8 11 8-4 8-11V5z M9 12l2 2 4-4",
  search: "M17 10a7 7 0 1 1-14 0 7 7 0 1 1 14 0Zm-2 5 6 6",
  filter: "M3 6h18M6 12h12m-9 6h6", check: "m5 12 4 4 10-10",
  all: "m12 3 10 5-10 5L2 8zM2 12l10 5 10-5M2 16l10 5 10-5",
  review: "M20 12a8 8 0 1 1-16 0 8 8 0 1 1 16 0M12 8v5m0 3h.01",
  patch: "M20 12a8 8 0 1 1-8-8m4 1 1 .5m2.5 3 .25.5M12 8v4l3 2",
  checks: "M5 3h14M5 21h14M7 3v4l10 10v4M17 3v4L7 17v4",
  approval: "M4 4h12v5m-12-5v16h16v-8M9 11l3 3 9-9",
  closed: "M21 12a9 9 0 1 1-18 0 9 9 0 1 1 18 0M8 12l3 3 5-6",
  agent: "m10 3 2.4 6.6L19 12l-6.6 2.4L10 21l-2.4-6.6L1 12l6.6-2.4zM19 1v6m-3-3h6",
  guide: "M12 6C8 3 5 4 2 4v15q5-1 10 1 5-2 10-1V4q-5-1-10 2v14",
  commit: "M2 12h6m8 0h6M16 12a4 4 0 1 1-8 0 4 4 0 1 1 8 0",
  history: "M3 11a9 9 0 1 1 2 7M3 5v6h6m3-4v5l3 2",
  more: "M5 11h.1v1H5zM12 11h.1v1H12zM19 11h.1v1H19z"
};

function icon(name) {
  const ns = "http://www.w3.org/2000/svg";
  const svg = document.createElementNS(ns, "svg");
  svg.setAttribute("viewBox", "0 0 24 24");
  svg.setAttribute("aria-hidden", "true");
  svg.classList.add("ico");
  const path = document.createElementNS(ns, "path");
  path.setAttribute("d", icons[name]);
  svg.append(path);
  return svg;
}

// Imported values are always text nodes, never markup, URLs or commands.
function el(tag, cls, ...children) {
  const node = document.createElement(tag);
  if (cls) node.className = cls;
  node.append(...children);
  return node;
}

function control(cls, label, click, ...children) {
  const button = el("button", cls, ...children);
  button.type = "button";
  button.setAttribute("aria-label", label);
  button.title = label;
  button.onclick = click;
  return button;
}

const cap = value => value[0].toUpperCase() + value.slice(1);
const severity = item => item.assessment?.severity ?? item.issue.reported;
const badge = stage => el("span", "badge " + stage, el("i", "dot"), stages[stage]);
const muted = content => el("span", "muted", content);
const mono = content => el("span", "mono", content);
const mobile = () => matchMedia("(max-width: 820px)").matches;

let pack = RekExample.demo();
let report = RekReview.run(pack);
let isDemo = true;
let dirty = false;
let current = report.next;
let filter = "all";
let section = "Overview";
let noticeTimer;

function notify(message) {
  $("notice").textContent = message;
  $("notice").hidden = false;
  clearTimeout(noticeTimer);
  noticeTimer = setTimeout(() => { $("notice").hidden = true; }, 5000);
}

function selectIssue(id, focus = true) {
  current = id;
  section = "Overview";
  paint();
  if (focus && mobile()) {
    document.body.classList.add("reading");
    $("detail").focus();
    window.scrollTo(0, 0);
  }
}

function clearFilters() {
  filter = "all";
  $("query").value = "";
  $("level").value = "";
}

function showList() {
  document.body.classList.remove("reading");
  $("queue").querySelector('[aria-current="true"]')?.focus();
}

function renderStages() {
  const total = report.items.length;
  $("total").textContent = (total - report.counts.closed) + " open";
  $("stages").replaceChildren();
  for (const [key, label] of Object.entries({ all: "All issues", ...stages })) {
    const count = key === "all" ? total : report.counts[key];
    const button = control("stage " + key, label + " · " + count, () => {
      filter = key;
      paint();
    }, icon(key), el("span", "", label), el("strong", "", String(count)));
    button.setAttribute("aria-pressed", String(filter === key));
    $("stages").append(button);
  }
}

function levelIcon(value) {
  const symbol = el("span", "bars " + value, el("i"), el("i"), el("i"), el("i"));
  symbol.title = cap(value);
  symbol.setAttribute("aria-label", cap(value) + " severity");
  symbol.setAttribute("role", "img");
  return symbol;
}

function issueRow(item) {
  const { issue } = item;
  const meta = el("div", "meta", mono(issue.id), "·", el("span", "", issue.area));
  if (item.conflicts) meta.append(el("span", "failure", "Conflicting evidence"));
  if (item.failed) meta.append(el("span", "failure", "Failed check"));
  const button = control("issue", issue.id + " " + issue.title + ", " + severity(item) + ", " + stages[item.stage],
    () => selectIssue(issue.id), levelIcon(severity(item)),
    el("div", "issue-text", el("strong", "", issue.title), meta), badge(item.stage));
  button.setAttribute("aria-current", String(current === issue.id));
  return button;
}

function paint() {
  $("project").textContent = pack.project;
  $("demo").hidden = !isDemo;
  $("status").textContent = dirty ? "Unsaved changes" : "Local only";
  $("save").classList.toggle("changed", dirty);
  renderStages();
  const q = $("query").value.trim().toLowerCase();
  const level = $("level").value;
  const items = report.items.filter(item => {
    if (filter !== "all" && filter !== item.stage) return false;
    if (level && severity(item) !== level) return false;
    const { id, title, area, owner, summary } = item.issue;
    return [id, title, area, owner, summary].some(s => s.toLowerCase().includes(q));
  });
  const selected = items.find(item => item.issue.id === current) || items[0];
  if (selected?.issue.id !== current) section = "Overview";
  current = selected?.issue.id;
  const queue = $("queue");
  queue.replaceChildren(...items.map(issueRow));
  if (!selected) {
    const hasIssues = report.items.length > 0;
    queue.append(el("div", "empty", hasIssues ? "No issues match these filters." : "No issues in this workspace.",
      hasIssues ? control("btn", "Clear filters", () => { clearFilters(); paint(); }, "Clear filters")
        : control("btn", "New issue", newIssue, "New issue")));
    $("detail").replaceChildren(el("div", "empty", icon("all"), "Select an issue to review its evidence."));
    return;
  }
  renderDetail(selected, items);
  const row = queue.querySelector('[aria-current="true"]');
  if (row.offsetTop < queue.scrollTop || row.offsetTop + row.offsetHeight > queue.scrollTop + queue.clientHeight) {
    queue.scrollTop = row.offsetTop - 6;
  }
}

function renderDetail(item, items) {
  const { issue, patch, assessment, stage } = item;
  const index = items.indexOf(item);
  const header = el("div", "row detail-head",
    control("icon mobile", "Back to issues", showList, icon("back")), mono(issue.id), badge(stage));
  const nav = el("div", "row right");
  for (const [offset, side, label] of [[-1, "left", "Previous issue"], [1, "right", "Next issue"]]) {
    const target = items[index + offset];
    const button = control("icon", label, () => selectIssue(target.issue.id), icon(side));
    button.disabled = !target;
    nav.append(button);
  }
  nav.append(control("icon", "Issue actions", () => issueMenu(item), icon("more")));
  header.append(nav);
  const level = el("div", "value");
  if (assessment && issue.reported !== assessment.severity) level.append(muted(cap(issue.reported)), icon("arrow"));
  level.append(levelIcon(severity(item)), cap(severity(item)));
  const meta = el("div", "properties");
  for (const [label, value] of [
    ["Owner", issue.owner], ["Component", issue.area],
    [assessment ? "Severity · reviewed" : "Severity · reported", level],
    ["Revision", patch ? el("span", "row mono", icon("commit"), patch.revision) : "—"]
  ]) meta.append(el("div", "", muted(label), el("div", "value", value)));

  const tabs = el("div", "tabs");
  const body = el("div", "body");
  for (const [name, render] of Object.entries({ Overview: overview, "Agent decisions": decisions, History: historyView })) {
    const tab = control("tab", name, () => {
      section = name;
      renderDetail(item, items);
      $("detail").querySelector('[aria-pressed="true"]').focus({ preventScroll: true });
    }, name);
    if (name === "History") tab.append(el("small", "", String(item.history.length)));
    tab.setAttribute("aria-pressed", String(name === section));
    tabs.append(tab);
    if (name === section) render(body, item);
  }
  $("detail").replaceChildren(header, el("h2", "", issue.title), el("p", "summary", issue.summary), meta, tabs, body);
}

function overview(body, item) {
  const { action, checks, passed, reason, guide, patch } = item;
  const next = el("div", "next", icon(action ? "agent" : "closed"),
    el("div", "", el("strong", "", action ? "Next action" : "Review complete"), el("p", "", reason)));
  if (action) next.append(control("btn primary", actionNames[action], () => newEvent(item, action), actionNames[action], icon("arrow")));
  body.append(next);
  const progress = el("progress", "right");
  progress.max = checks.length;
  progress.value = passed;
  progress.setAttribute("aria-label", "Passing checks");
  body.append(el("div", "row check-title", el("h3", "", "Required checks"), progress, mono(passed + " / " + checks.length)));
  for (const { name, evidence } of checks) {
    const result = evidence?.result || "pending";
    const row = el("div", "check-row " + result,
      el("span", "marker", result === "pending" ? "" : icon(result === "pass" ? "check" : "x")),
      el("span", "", name), el("span", "right outcome", { pass: "Passed", fail: "Failed", conflict: "Conflict", pending: "Pending" }[result]));
    if (patch) {
      row.append(control("icon", "Record result for " + name, () => newEvent(item, "check", name), icon("plus")));
    }
    body.append(row);
  }
  const guideBlock = el("details", "guide",
    el("summary", "row", icon("guide"), "Guide · " + guide.name, el("span", "right", icon("down"))),
    el("p", "", guide.advice));
  if (item.related.length) {
    const related = el("div", "row related", muted("Previous work"));
    for (const id of item.related) {
      related.append(control("link", "Open " + id, () => { clearFilters(); selectIssue(id); }, id));
    }
    guideBlock.append(related);
  }
  body.append(guideBlock);
}

function decisions(body, item) {
  body.append(el("p", "intro", "Local rules evaluate this issue after each change. The first unmet requirement sets the next action."));
  const path = el("div", "flow");
  let reached = false;
  for (const [stage, name] of Object.entries(stages)) {
    const active = stage === item.stage;
    const state = active ? "active" : reached ? "later" : "done";
    path.append(el("div", "step " + stage + " " + state, icon(state === "done" ? "closed" : stage), name));
    if (active) reached = true;
  }
  body.append(path);
  for (const entry of item.trace) {
    body.append(el("div", "entry", icon("agent"), el("div", "", el("strong", "", entry.step), el("p", "", entry.detail))));
  }
}

function historyView(body, item) {
  if (!item.history.length) body.append(el("p", "intro", "No records yet. Start with a severity review."));
  for (const event of [...item.history].reverse()) {
    let label = past[event.type];
    if (event.type === "check") label = event.name + " · " + cap(event.result);
    if (event.type === "assess") label += " · " + cap(event.severity);
    if (event.revision) label += " · " + event.revision;
    body.append(el("div", "entry", icon("history"), el("div", "",
      el("strong", "", label), el("p", "", event.note || event.reference),
      muted(event.actor + " · " + event.at.replace("T", " ").slice(0, 19) + " UTC"))));
  }
}
function field(name, text, options, value = "", max = 100) {
  const input = el(options ? "select" : max > 200 ? "textarea" : "input");
  input.name = name;
  input.required = true;
  if (options) {
    for (const option of options) {
      const [id, title] = Array.isArray(option) ? option : [option, cap(option)];
      input.append(new Option(title, id));
    }
  } else input.maxLength = max;
  input.value = value;
  return el("label", "field", text, input);
}

function modal(title, fields, submit, apply) {
  const dialog = $("modal");
  dialog.scrollTop = 0;
  $("modal-title").textContent = title;
  $("fields").replaceChildren(...fields);
  $("error").textContent = "";
  $("submit").hidden = !submit;
  $("submit").textContent = submit || "";
  $("form").onsubmit = event => {
    event.preventDefault();
    if (!apply) return;
    try {
      const values = Object.fromEntries([...new FormData(event.currentTarget)].map(([k, v]) => [k, v.trim()]));
      apply(values);
      dialog.close();
    } catch (error) {
      $("error").textContent = error.message;
    }
  };
  if (!dialog.open) dialog.showModal();
  $("fields").querySelector("input,select,button")?.focus();
}

function menuItem(label, fn) {
  return control("menu-item", label, () => { $("modal").close(); fn(); }, label, icon("right"));
}

function load(next, demo, modified, id) {
  const result = RekReview.run(next);
  if (new Blob([JSON.stringify(next)]).size > limits.bytes) throw new Error("Workspace exceeds 4 MiB.");
  pack = next;
  report = result;
  isDemo = demo;
  dirty = modified;
  clearFilters();
  if (!id) showList();
  selectIssue(id || report.next || report.items[0]?.issue.id, Boolean(id));
}

function newIssue() {
  modal("New issue", [
    field("id", "Issue ID", null, "", 64), field("title", "Title", null, "", 140),
    field("summary", "Summary", null, "", 600),
    el("div", "pair", field("area", "Component"), field("owner", "Owner")),
    el("div", "pair", field("reported", "Reported severity", levels, "medium"),
      field("guide", "Review guide", pack.guides.map(g => [g.id, g.name]), pack.guides[0].id))
  ], "Create issue", issue => {
    load({ ...pack, issues: [...pack.issues, issue] }, isDemo, true, issue.id);
    notify("Issue added. Review the reported severity.");
  });
}

function newEvent(item, type, check) {
  const { issue, patch, nextCheck } = item;
  const fields = [el("p", "intro", issue.id + " · " + issue.title)];
  if (item.signoff) fields.push(el("p", "warning", "This change will reopen the issue."));
  if (type === "revision" && patch) fields.push(el("p", "warning", "All checks must be recorded again for the new revision."));
  if (type === "assess") fields.push(field("severity", "Maintainer severity", levels, severity(item)));
  if (type === "revision") fields.push(field("revision", "Unique revision ID", null, "", 64));
  if (type === "check" || type === "signoff") fields.push(mono("Revision · " + patch.revision));
  if (type === "check") {
    fields.push(field("name", "Required check", item.guide.checks.map(n => [n, n]), check || nextCheck || item.checks[0].name),
      field("result", "Observed outcome", [["", "Choose an outcome"], "pass", "fail"]),
      field("reference", "Evidence reference (build or job ID)", null, "", 200));
  } else {
    fields.push(field("note", type === "revision" ? "Change summary" : "Decision rationale", null, "", 600));
  }
  fields.push(field("actor", type === "signoff" ? "Confirm owner name · " + issue.owner : "Recorded by"));
  modal(actionNames[type], fields, actionNames[type], values => {
    const event = { type, issue: issue.id, at: new Date().toISOString(), ...values };
    if (type === "check" || type === "signoff") event.revision = patch.revision;
    load({ ...pack, events: [...pack.events, event] }, isDemo, true, issue.id);
    const stage = report.items.find(i => i.issue.id === issue.id).stage;
    notify(past[type] + " · " + stages[stage]);
  });
}

function download(name, data, type) {
  const url = URL.createObjectURL(new Blob([data], { type }));
  const link = el("a");
  link.href = url;
  link.download = name;
  link.click();
  setTimeout(() => URL.revokeObjectURL(url), 30000);
}

function handoff(item) {
  const { issue, guide, stage, reason, assessment, patch, signoff } = item;
  const lines = [
    pack.project + " / " + issue.id + " · " + issue.title,
    "Internal review · " + stages[stage] + " · " + issue.owner,
    issue.summary, "", "Reported severity: " + issue.reported,
    "Reviewed severity: " + (assessment ? assessment.severity + " · " + assessment.note : "pending"),
    "Revision: " + (patch ? patch.revision + " · " + patch.note : "pending"),
    "", guide.name, guide.advice, ...item.checks.map(c =>
      "  " + c.name + " · " + (c.evidence ? c.evidence.result + " · " + c.evidence.reference : "pending")),
    "", reason, signoff?.note || "", "Based on supplied records only. No checks were executed."
  ];
  download("rek-" + issue.id + ".txt", lines.join("\n"), "text/plain");
}

function previewChecks(events) {
  const batch = RekReview.reconcile(pack, events);
  if (!batch.added) {
    notify("All results are already recorded.");
    return;
  }
  const summary = batch.added + (batch.added === 1 ? " new result" : " new results") +
    " · " + batch.duplicates + (batch.duplicates === 1 ? " duplicate ignored" : " duplicates ignored");
  const changes = batch.changes.map(change => el("div", "change",
    el("strong", "", change.issue + " · " + stages[change.before] + " → " + stages[change.after]),
    el("p", "", change.reason)));
  modal("Review check results", [el("p", "intro", summary), ...changes], "Apply results", () => {
    load(batch.workspace, isDemo, true, batch.changes[0].issue);
    notify(summary);
  });
}

function issueMenu(item) {
  const actions = ["assess", "revision"];
  if (item.patch) actions.push("check");
  if (item.stage === "approval") actions.push("signoff");
  modal(item.issue.id, [
    ...actions.map(type => menuItem(actionNames[type], () => newEvent(item, type))),
    menuItem("Download handoff", () => handoff(item))
  ]);
}

function canReplace() {
  return !dirty || confirm("Discard unsaved changes and replace this workspace?");
}

$("workspace").onclick = () => modal("Workspace", [
  el("p", "intro", "Changes stay in this tab. Save a JSON file to resume later. Only import records from sources you trust."),
  menuItem("New workspace", () => modal("New workspace", [field("project", "Project name")], "Create workspace", values => {
    if (canReplace()) load(RekExample.blank(values.project), false, true);
  })),
  menuItem("Open sample project", () => { if (canReplace()) load(RekExample.demo(), true, false); }),
  menuItem("Download decision report", () => download("rek-decisions.json", JSON.stringify(report, null, 2), "application/json"))
]);

$("save").onclick = () => {
  download("rek-workspace.json", JSON.stringify(pack), "application/json");
  dirty = false;
  $("save").classList.remove("changed");
  $("status").textContent = "Local only";
  notify("Download requested. Keep the JSON file to resume.");
};
$("import").onclick = () => $("file").click();
$("file").onchange = async event => {
  const [file] = event.target.files;
  event.target.value = "";
  if (!file) return;
  try {
    if (file.size > limits.bytes) throw new Error("Workspace exceeds 4 MiB.");
    const next = RekReview.parse(new TextDecoder("utf-8", { fatal: true }).decode(await file.arrayBuffer()));
    if (Array.isArray(next)) return previewChecks(next);
    RekReview.run(next);
    if (!canReplace()) return;
    load(next, false, false);
    notify("Opened " + pack.project);
  } catch (error) {
    notify("Import failed. " + error.message);
  }
};
$("cancel").onclick = () => $("modal").close();
$("create").onclick = newIssue;
$("query").oninput = paint;
$("level").onchange = paint;
window.addEventListener("beforeunload", event => {
  if (dirty) {
    event.preventDefault();
    event.returnValue = true;
  }
});
document.addEventListener("keydown", event => {
  if ($("modal").open || event.metaKey || event.ctrlKey || event.altKey) return;
  if (event.key === "Escape" && mobile()) showList();
  if (event.key === "/" && document.activeElement !== $("query")) {
    event.preventDefault();
    if (mobile()) showList();
    $("query").focus();
  }
});
document.querySelectorAll("[data-icon]").forEach(node => node.replaceWith(icon(node.dataset.icon)));
for (const level of levels) $("level").append(new Option(cap(level), level));
paint();
