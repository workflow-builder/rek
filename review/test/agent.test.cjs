"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const os = require("node:os");
const { spawnSync } = require("node:child_process");
const { run, parse, reconcile, limits } = require("../agent.js");
const { demo, blank } = require("../example.js");
const sample = require("../example-checks.json");

function ticket() {
  const pack = blank("Test project");
  pack.issues.push({ ...demo().issues[0], id: "T1", owner: "Kai" });
  return pack;
}
const state = pack => run(pack).items[0];
const record = (type, fields) => ({ type, issue: "T1", actor: "Kai", at: "2025-01-02T03:04:05Z", ...fields });
const assessment = record("assess", { severity: "medium", note: "One output format." });
const patch = record("revision", { revision: "r1", note: "Restore last page." });
const approve = record("signoff", { revision: "r1", note: "Reviewed the evidence." });
function check(i, result = "pass") {
  return record("check", { revision: "r1", name: blank("T").guides[0].checks[i], result, reference: "job-" + i });
}
function ready() {
  return { ...ticket(), events: [assessment, patch, check(0), check(1), check(2)] };
}

test("deterministic replay leaves the evidence untouched", () => {
  const pack = demo();
  const snapshot = JSON.stringify(pack);
  const report = run(pack);
  assert.deepEqual(run(parse(snapshot)), report);
  assert.equal(JSON.stringify(pack), snapshot);
  assert.deepEqual(report.counts, { review: 2, patch: 2, checks: 3, approval: 2, closed: 3 });
  assert.equal(report.next, "ATL-248");
  assert.deepEqual(report.items[0].related, ["ATL-224"]);
  assert.equal(report.items[0].passed, 2);
  assert.equal(report.items[0].nextCheck, "Round-trip comparison");
});

test("goals advance one prerequisite at a time, with a separate severity assessment", () => {
  const pack = ticket();
  assert.equal(state(pack).action, "assess");
  pack.events.push(assessment);
  assert.equal(state(pack).issue.reported, "critical");
  assert.equal(state(pack).assessment.severity, "medium");
  assert.equal(state(pack).action, "revision");
  pack.events.push(patch);
  assert.equal(state(pack).action, "check");
  pack.events.push(check(2), check(0));
  assert.equal(state(pack).nextCheck, check(1).name);
  pack.events.push(check(1));
  assert.equal(state(pack).action, "signoff");
  pack.events.push(approve);
  assert.equal(state(pack).stage, "closed");
  assert.equal(run(pack).next, null);
});

test("failed checks outrank missing checks and a new result supersedes a failure", () => {
  const pack = ticket();
  pack.events.push(assessment, patch, check(2, "fail"));
  assert.equal(state(pack).action, "revision");
  assert.equal(state(pack).nextCheck, check(2).name);
  pack.events.push({ ...check(2), reference: "job-2-rerun" });
  assert.equal(state(pack).failed, 0);
  assert.equal(state(pack).passed, 1);
  assert.equal(state(pack).history.length, 4);
});

test("fresh revisions clear evidence, retaining earlier history", () => {
  const pack = ready();
  pack.events.push(approve, { ...patch, revision: "r2" });
  const item = state(pack);
  assert.equal(item.stage, "checks");
  assert.equal(item.signoff, null);
  assert.equal(item.passed, 0);
  assert.equal(item.history.length, 7);
  for (const event of [patch, check(0), approve]) {
    assert.throws(() => run({ ...pack, events: [...pack.events, event] }), /revision/);
  }
});

test("later assessment or evidence invalidates sign-off, even for a passing rerun", () => {
  for (const [event, stage] of [[assessment, "approval"], [check(1), "approval"], [check(1, "fail"), "checks"]]) {
    const pack = ready();
    pack.events.push(approve, event);
    assert.equal(state(pack).signoff, null);
    assert.equal(state(pack).stage, stage);
  }
});

test("sign-off cannot skip prerequisites, owner match or chronological order", () => {
  const { events } = ready();
  for (const sequence of [
    [approve], [assessment, patch, approve], [...events.slice(1), approve],
    [...events, check(1, "fail"), approve], [...events, approve, approve],
    [...events, { ...approve, actor: "Someone else" }], [...events, { ...approve, at: "2024-01-01T00:00:00Z" }]
  ]) assert.throws(() => run({ ...ticket(), events: sequence }), /Event/);
});

test("batch replay is all-or-nothing and exact duplicates are ignored", () => {
  const original = demo();
  const batch = reconcile(original, sample);
  assert.equal(batch.added, 2);
  assert.deepEqual(batch.changes.map(c => [c.issue, c.before, c.after]), [
    ["ATL-248", "checks", "approval"], ["ATL-224", "closed", "checks"]
  ]);
  assert.deepEqual(batch.report.items[0].related, []);
  const second = reconcile(batch.workspace, sample);
  assert.equal(second.duplicates, 2);
  assert.equal(second.added, 0);
  assert.deepEqual(second.report, batch.report);
  assert.throws(() => reconcile(original, [...sample, { ...sample[0], revision: "stale" }]), /current revision/);
  assert.throws(() => reconcile(original, [approve]), /Check event/);
  assert.deepEqual(original, demo());
});

test("invalid evidence is rejected before any decision report is returned", () => {
  const badValues = [
    { name: "Other" }, { result: "unknown" }, { reference: " " }, { actor: "" },
    { type: "constructor" }, { at: "2025-02-30T11:11:11Z" }, { issue: "missing" },
    { actor: "Two\nlines" }, { extra: true }, { type: null }
  ];
  for (const fields of badValues) {
    const pack = ready();
    pack.events.push({ ...check(0), ...fields });
    assert.throws(() => run(pack), /Event 6:/);
  }
});

test("malformed, ambiguous or oversized workspaces fail closed", () => {
  for (const mutate of [
    p => p.issues.push(p.issues[0]), p => p.guides.push(p.guides[0]),
    p => p.guides[0].checks.push("Regression suite"), p => p.guides[0].checks.splice(0),
    p => p.issues[0].guide = "absent", p => p.issues[0].reported = "urgent",
    p => p.version = 2, p => p.issues[0].title = null,
    p => p.issues = Array(limits.issues + 1).fill(p.issues[0])
  ]) {
    const pack = ticket();
    mutate(pack);
    assert.throws(() => run(pack));
  }
  assert.throws(() => parse("x".repeat(limits.bytes + 1)), /4 MiB/);
  assert.throws(() => parse("{"));
});

test("CLI uses separate gate and input errors, saves once and round-trips JSON", t => {
  const folder = fs.mkdtempSync(path.join(os.tmpdir(), "rek-test-"));
  t.after(() => fs.rmSync(folder, { recursive: true, force: true }));
  const file = path.join(folder, "pack.json");
  const cli = (...args) => spawnSync(process.execPath, [path.resolve(__dirname, "../cli.cjs"), ...args], { encoding: "utf8" });
  const first = cli("--demo", "--save", file, "--checks", path.resolve(__dirname, "../example-checks.json"), "--json", "--gate");
  assert.equal(first.status, 2);
  assert.deepEqual(JSON.parse(first.stdout), run(parse(fs.readFileSync(file, "utf8"))));
  assert.equal(cli("--demo", "--save", file).status, 1);
  assert.equal(cli(file, "--bad").status, 1);
  fs.writeFileSync(file, JSON.stringify(blank("Empty")));
  assert.equal(cli(file, "--gate").status, 2);
  const pack = ready();
  pack.events.push(approve);
  fs.writeFileSync(file, JSON.stringify(pack));
  const closed = cli(file, "--gate");
  assert.equal(closed.status, 0);
  assert.match(closed.stdout, /^Test project · 1 issue\n/);
});
test("independent workspaces never share editable guide data", () => {
  const original = blank("A");
  const next = blank("B");
  original.guides[0].checks.splice(0);
  assert.equal(next.guides[0].checks.length, 3);
});

test("all 54 combinations of review and check states allow exactly one sign-off", () => {
  let attempts = 0;
  let approved = 0;
  const results = [null, "pass", "fail"];
  for (const reviewed of [false, true]) {
    for (const a of results) for (const b of results) for (const c of results) {
      const pack = ticket();
      if (reviewed) pack.events.push(assessment);
      pack.events.push(patch);
      const vector = [a, b, c];
      vector.forEach((result, i) => { if (result) pack.events.push(check(i, result)); });
      const allowed = reviewed && vector.every(result => result === "pass");
      assert.equal(state(pack).action === "signoff", allowed);
      attempts++;
      pack.events.push(approve);
      if (allowed) {
        assert.equal(state(pack).stage, "closed");
        approved++;
      } else {
        assert.throws(() => run(pack), /Sign-off requires/);
      }
    }
  }
  assert.equal(attempts, 54);
  assert.equal(approved, 1);
});
test("contradictory records for one job require independent evidence", () => {
  const pack = ready();
  pack.events.push(approve, check(1, "fail"), check(1));
  assert.equal(state(pack).conflicts, 1);
  assert.equal(state(pack).passed, 2);
  assert.equal(state(pack).action, "check");
  assert.throws(() => run({ ...pack, events: [...pack.events, approve] }), /Sign-off requires/);
  pack.events.push({ ...check(1), reference: "independent" }, approve);
  assert.equal(state(pack).stage, "closed");
});
