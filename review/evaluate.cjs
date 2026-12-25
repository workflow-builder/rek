"use strict";

// One batch crossing per run. The CLI and browser share the same replay rules.
const { readFileSync } = require("node:fs");
const { run, reconcile, limits } = require("./agent.js");
const { demo } = require("./example.js");

function evaluate(input) {
  let workspace = input.demo ? demo() : input.workspace;
  let report;
  if (input.feedback) {
    if (!Array.isArray(input.feedback) || !input.feedback.length ||
        input.feedback.some(e => !["assess", "revision", "signoff"].includes(e?.type))) {
      throw new Error("Feedback must contain assessment, revision or sign-off events.");
    }
    workspace = { ...workspace, events: workspace.events.concat(input.feedback) };
  }
  if (input.checks) {
    const batch = reconcile(workspace, input.checks);
    workspace = batch.workspace;
    report = batch.report;
  } else {
    report = run(workspace);
  }
  if (Buffer.byteLength(JSON.stringify(workspace)) > limits.bytes) throw new Error("Workspace exceeds 4 MiB.");
  // History is already in the workspace. Keep references to relevant events.
  const items = report.items.map(item => ({
    id: item.issue.id, stage: item.stage, action: item.action, reason: item.reason,
    severity: item.assessment?.severity ?? item.issue.reported,
    assessment: item.assessment?.number, revision: item.patch?.revision,
    approved: item.signoff?.number, related: item.related,
    checks: item.checks.map(c => ({ name: c.name, result: c.evidence?.result ?? "pending", event: c.evidence?.number }))
  }));
  return { workspace, items };
}

if (require.main === module) {
  try {
    process.stdout.write(JSON.stringify(evaluate(JSON.parse(readFileSync(0, "utf8")))));
  } catch (err) {
    console.error(err.message);
    process.exitCode = 1;
  }
}
module.exports = { evaluate };
