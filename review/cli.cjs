#!/usr/bin/env node
"use strict";

const fs = require("node:fs");
const agent = require("./agent.js");
const example = require("./example.js");

const help = `Usage: node review/cli.cjs <workspace.json | --demo> [options]
  --checks FILE    Reconcile a local JSON array of check records
  --save FILE      Write the evaluated workspace to a new file (never overwrite)
  --json           Print the complete decision report as JSON
  --gate           Exit 2 if the queue is empty or any issue is still open
  --help           Show usage`;

function read(file) {
  const stat = fs.statSync(file);
  if (!stat.isFile() || stat.size > agent.limits.bytes) throw new Error("Expected a file of at most 4 MiB.");
  return agent.parse(fs.readFileSync(file, "utf8"));
}

function count(n, noun) {
  return n + " " + noun + (n === 1 ? "" : "s");
}

function main([source, ...args]) {
  if (source === "--help") return console.log(help);
  if (!source || (source.startsWith("-") && source !== "--demo")) throw new Error(help);
  const options = new Map();
  while (args.length) {
    const flag = args.shift();
    if (options.has(flag)) throw new Error("Duplicate option: " + flag);
    if (flag === "--checks" || flag === "--save") {
      if (!args[0] || args[0].startsWith("-")) throw new Error("Expected a path after " + flag);
      options.set(flag, args.shift());
    } else if (flag === "--json" || flag === "--gate") {
      options.set(flag, true);
    } else throw new Error(help);
  }

  const base = source === "--demo" ? example.demo() : read(source);
  let pack = base;
  let report;
  if (options.has("--checks")) {
    const batch = agent.reconcile(base, read(options.get("--checks")));
    pack = batch.workspace;
    report = batch.report;
    console.error(count(batch.added, "new result") + ", " + count(batch.duplicates, "duplicate") + ".");
    for (const change of batch.changes) {
      console.error(change.issue + " · " + agent.stages[change.before] + " → " + agent.stages[change.after]);
    }
  } else {
    report = agent.run(pack);
  }
  const data = JSON.stringify(pack) + "\n";
  if (Buffer.byteLength(data) > agent.limits.bytes) throw new Error("Workspace exceeds 4 MiB.");
  if (options.has("--save")) {
    fs.writeFileSync(options.get("--save"), data, { flag: "wx", mode: 0o600 });
  }
  if (options.has("--json")) {
    console.log(JSON.stringify(report, null, 2));
  } else {
    console.log(report.project + " · " + count(report.items.length, "issue"));
    for (const item of report.items) {
      console.log([item.issue.id, agent.stages[item.stage], item.issue.owner, item.reason].join(" | "));
    }
  }
  if (options.has("--gate") && (!report.items.length || report.next)) process.exitCode = 2;
}

try {
  main(process.argv.slice(2));
} catch (error) {
  console.error("REK: " + error.message);
  process.exitCode = 1;
}
