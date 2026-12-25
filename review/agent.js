/* Pure, shared policy engine for the browser and Node. No I/O or tool calls. */
"use strict";

const RekReview = (() => {
  const levels = ["critical", "high", "medium", "low"];
  const stages = {
    review: "Needs review", patch: "In progress", checks: "Verification",
    approval: "Sign-off", closed: "Closed"
  };
  const limits = { bytes: 4 * 1024 * 1024, issues: 1000, events: 10000, checks: 24 };
  const required = {
    assess: ["severity", "note"],
    revision: ["revision", "note"],
    check: ["revision", "name", "result", "reference"],
    signoff: ["revision", "note"]
  };

  function ensure(condition, message) {
    if (!condition) throw new Error(message);
  }

  function record(item, fields, where) {
    ensure(item && typeof item === "object" && !Array.isArray(item), where + " must be an object.");
    const keys = Object.keys(item);
    ensure(fields.length === keys.length && fields.every(k => keys.includes(k)),
      where + " must contain exactly " + fields.join(", ") + ".");
  }

  function label(value, name, length = 100) {
    ensure(typeof value === "string" && value.trim() === value && value.length > 0 &&
      value.length <= length && !/[\u0000-\u001f\u007f\u202a-\u202e\u2066-\u2069]/u.test(value),
      name + " must be a trimmed, single line of 1–" + length + " characters.");
  }

  function identifier(value, name) {
    label(value, name, 64);
    ensure(/^[a-zA-Z0-9][a-zA-Z0-9._-]*$/.test(value), name + " must be a short ID.");
  }

  function list(value, name, max) {
    ensure(Array.isArray(value) && value.length <= max, name + " must be an array of up to " + max + " entries.");
  }

  function registerGuides(guides) {
    list(guides, "guides", 100);
    ensure(guides.length, "Include at least one review guide.");
    const index = new Map();
    for (const guide of guides) {
      record(guide, ["id", "name", "advice", "checks"], "Guide");
      identifier(guide.id, "Guide ID");
      ensure(!index.has(guide.id), "Duplicate guide ID: " + guide.id);
      label(guide.name, "Guide name");
      label(guide.advice, "Guide advice", 600);
      list(guide.checks, "checks", limits.checks);
      ensure(guide.checks.length, "Each guide needs at least one required check.");
      guide.checks.forEach(name => label(name, "Check name"));
      ensure(new Set(guide.checks.map(s => s.toLowerCase())).size === guide.checks.length,
        "Duplicate check in " + guide.id + ".");
      index.set(guide.id, guide);
    }
    return index;
  }

  function start(issue, guides) {
    record(issue, ["id", "title", "summary", "area", "owner", "reported", "guide"], "Issue");
    identifier(issue.id, "Issue ID");
    label(issue.title, "Title", 140);
    label(issue.summary, "Summary", 600);
    label(issue.area, "Component");
    label(issue.owner, "Owner");
    ensure(levels.includes(issue.reported), "Unknown reported severity.");
    ensure(guides.has(issue.guide), "Unknown guide for " + issue.id + ".");
    return {
      issue, guide: guides.get(issue.guide), history: [], revisions: new Set(),
      assessment: null, patch: null, results: new Map(), references: new Map(), signoff: null
    };
  }

  function passed(state) {
    return state.guide.checks.every(name => state.results.get(name)?.result === "pass");
  }

  // Each transition is validated when replayed. A later record cannot legitimize
  // an earlier sign-off. New evidence invalidates a previous approval.
  function apply(state, event, number) {
    const { type, at, actor, revision } = event;
    ensure(Object.hasOwn(required, type) && typeof type === "string", "Unknown event type.");
    record(event, ["issue", "type", "at", "actor", ...required[type]], "Event");
    label(actor, "Actor");
    label(at, "Timestamp");
    ensure(/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d{3})?Z$/.test(at) &&
      Number.isFinite(Date.parse(at)) && new Date(at).toISOString() === (at.includes(".") ? at : at.slice(0, -1) + ".000Z"),
      "Use a valid UTC timestamp.");
    const last = state.history.at(-1);
    ensure(!last || Date.parse(at) >= Date.parse(last.at), "Events for an issue must be chronological.");
    if (type !== "check") label(event.note, "Note", 600);
    if (type !== "assess") identifier(revision, "Revision");
    if (type === "check" || type === "signoff") {
      ensure(revision === state.patch?.revision, "Evidence and sign-off must match the current revision.");
    }
    const entry = { ...event, number };
    state.signoff = null;
    switch (type) {
      case "assess":
        ensure(levels.includes(event.severity), "Unknown reviewed severity.");
        state.assessment = entry;
        break;
      case "revision":
        ensure(!state.revisions.has(revision), "Use a new revision identifier.");
        state.revisions.add(revision);
        state.patch = entry;
        state.results.clear();
        state.references.clear();
        break;
      case "check": {
        ensure(state.guide.checks.includes(event.name), "Unknown check for this guide.");
        ensure(["pass", "fail"].includes(event.result), "Result must be pass or fail.");
        label(event.reference, "Evidence reference", 200);
        // Opposite outcomes from one job are ambiguous, even if the last one
        // says pass. Require a new reference or revision to resolve the conflict.
        const key = JSON.stringify([event.name, event.reference]);
        const previous = state.references.get(key);
        if (previous && previous !== event.result) {
          state.references.set(key, "conflict");
          state.results.set(event.name, { ...entry, result: "conflict" });
        } else {
          state.references.set(key, event.result);
          state.results.set(event.name, entry);
        }
        break;
      }
      case "signoff":
        ensure(last?.type !== "signoff", "Already signed off.");
        ensure(actor === state.issue.owner, "The assigned owner must sign off.");
        ensure(state.assessment && passed(state), "Sign-off requires a review and all current checks to pass.");
        state.signoff = entry;
    }
    state.history.push(entry);
  }

  function plan(state, related) {
    const { issue, guide, assessment, patch, results, signoff, history } = state;
    const checks = guide.checks.map(name => ({ name, evidence: results.get(name) || null }));
    const failed = checks.filter(c => c.evidence?.result === "fail");
    const conflicts = checks.filter(c => c.evidence?.result === "conflict");
    const missing = checks.filter(c => !c.evidence);
    const done = checks.length - missing.length - failed.length - conflicts.length;
    const trace = [
      { step: "Consult guide", detail: guide.name + " requires " + checks.length + " checks." },
      { step: "Compare severity", detail: assessment
        ? "Reported " + issue.reported + " · reviewed " + assessment.severity + " by " + assessment.actor + "."
        : "Reported " + issue.reported + ". No maintainer assessment yet." },
      { step: "Reconcile evidence", detail: patch
        ? patch.revision + " · " + done + " passed, " + failed.length + " failed, " + conflicts.length + " conflicting, " + missing.length + " missing."
        : "No revision recorded. No check can count yet." }
    ];
    if (assessment && assessment.severity !== issue.reported) {
      trace[1].detail += " Reason: " + assessment.note;
    }
    if (related.length) trace.splice(1, 0, {
      step: "Recall similar work", detail: "Closed issues with the same component and guide: " + related.join(", ") + "."
    });

    // First unmet prerequisite wins. Never infer a pass from a related issue.
    let stage, action, reason, nextCheck = null;
    if (!assessment) {
      stage = "review";
      action = "assess";
      reason = "Confirm the impact and record the project's severity before sign-off.";
    } else if (!patch) {
      stage = "patch";
      action = "revision";
      reason = "Record the change and its revision so verification can begin.";
    } else if (conflicts.length) {
      stage = "checks";
      action = "check";
      nextCheck = conflicts[0].name;
      reason = nextCheck + " has conflicting outcomes for one reference. Supply an independent result.";
    } else if (failed.length) {
      stage = "checks";
      action = "revision";
      nextCheck = failed[0].name;
      reason = nextCheck + " failed. Record a corrected revision or attach a new result for this one.";
    } else if (missing.length) {
      stage = "checks";
      action = "check";
      nextCheck = missing[0].name;
      reason = "Collect the result for “" + nextCheck + "” on " + patch.revision + ".";
    } else if (!signoff) {
      stage = "approval";
      action = "signoff";
      reason = "All required checks have passing records. " + issue.owner + " must confirm closure.";
    } else {
      stage = "closed";
      action = null;
      reason = signoff.actor + " signed off on " + patch.revision + ". A new record will reopen this issue.";
    }
    trace.push({ step: action ? "Wait for evidence or review" : "Stop", detail: reason });
    return { issue, guide, stage, action, reason, nextCheck, assessment, patch, checks,
      signoff, history, trace, related, passed: done, failed: failed.length, conflicts: conflicts.length };
  }

  function run(pack) {
    record(pack, ["version", "project", "guides", "issues", "events"], "Workspace");
    ensure(pack.version === 1, "Unsupported workspace version.");
    label(pack.project, "Project");
    list(pack.issues, "issues", limits.issues);
    list(pack.events, "events", limits.events);
    const guides = registerGuides(pack.guides);
    const states = new Map();
    for (const issue of pack.issues) {
      const state = start(issue, guides);
      ensure(!states.has(issue.id), "Duplicate issue ID: " + issue.id);
      states.set(issue.id, state);
    }
    pack.events.forEach((event, i) => {
      try {
        const state = states.get(event?.issue);
        ensure(state, "Unknown issue.");
        apply(state, event, i + 1);
      } catch (error) {
        throw new Error("Event " + (i + 1) + ": " + error.message);
      }
    });

    const closed = new Map();
    const key = s => JSON.stringify([s.issue.area, s.issue.guide]);
    for (const state of states.values()) {
      if (!state.signoff) continue;
      if (!closed.has(key(state))) closed.set(key(state), []);
      closed.get(key(state)).push(state);
    }
    for (const group of closed.values()) group.sort((a, b) => b.signoff.number - a.signoff.number);
    const items = Array.from(states.values(), state => {
      const related = (closed.get(key(state)) || []).slice(0, 4)
        .filter(s => s !== state).slice(0, 3).map(s => s.issue.id);
      return plan(state, related);
    });
    const rank = item => item.signoff ? levels.length : levels.indexOf(item.assessment?.severity ?? item.issue.reported);
    items.sort((a, b) => rank(a) - rank(b) || b.failed - a.failed);
    const counts = Object.fromEntries(Object.keys(stages).map(k => [k, 0]));
    for (const item of items) counts[item.stage]++;
    return { project: pack.project, counts, items, next: items.find(item => item.action)?.issue.id ?? null };
  }


  // An external build can supply results but cannot review severity, change a
  // revision, or grant approval. Replaying the same bundle is a no-op.
  function reconcile(pack, incoming) {
    const before = run(pack);
    list(incoming, "Check results", limits.events);
    ensure(incoming.length, "No check results supplied.");
    const fields = ["issue", "type", "actor", "at", ...required.check];
    const key = event => JSON.stringify(fields.map(field => event[field]));
    const seen = new Set(pack.events.filter(e => e.type === "check").map(key));
    const added = [];
    const touched = new Set();
    for (const event of incoming) {
      record(event, fields, "Check event");
      ensure(event.type === "check", "Only check events can be imported in a batch.");
      const identity = key(event);
      if (seen.has(identity)) continue;
      touched.add(event.issue);
      seen.add(identity);
      added.push(event);
    }
    const workspace = { ...pack, events: pack.events.concat(added) };
    const report = run(workspace);
    const old = new Map(before.items.map(item => [item.issue.id, item.stage]));
    const changes = report.items.filter(item => touched.has(item.issue.id)).map(item => ({
      issue: item.issue.id, before: old.get(item.issue.id), after: item.stage, reason: item.reason
    }));
    return { workspace, report, changes, added: added.length, duplicates: incoming.length - added.length };
  }

  function parse(text) {
    ensure(new TextEncoder().encode(text).length <= limits.bytes, "Workspace exceeds 4 MiB.");
    return JSON.parse(text);
  }

  return { run, parse, reconcile, stages, levels, limits };
})();

if (typeof module !== "undefined") module.exports = RekReview;
