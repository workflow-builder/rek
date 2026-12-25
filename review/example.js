"use strict";

// Deliberately fictional data. The example and a new workspace share only the guides.
const RekExample = (() => {
  const guides = [
    { id: "data", name: "Data integrity", checks: ["Regression suite", "Record count parity", "Round-trip comparison"],
      advice: "Compare a representative export with the source. Confirm that every record survives a round trip, including empty fields." },
    { id: "release", name: "Release readiness", checks: ["Build", "Upgrade test", "Rollback test"],
      advice: "Check the packaged build and confirm both upgrade and rollback results for the supported release." },
    { id: "interface", name: "Interface quality", checks: ["Component tests", "Keyboard navigation", "Narrow layout"],
      advice: "Review the affected view at desktop and mobile widths. Record the keyboard path through the changed controls." },
    { id: "service", name: "Service reliability", checks: ["Unit suite", "Integration suite", "Recovery test", "Performance baseline"],
      advice: "Check the service against its reliability baseline and confirm that recovery preserves pending work." }
  ];

  function blank(project) {
    return { version: 1, project, guides: structuredClone(guides), issues: [], events: [] };
  }

  function demo() {
    const pack = blank("Northstar / Atlas");
    function add(id, title, summary, area, owner, guide, reported, assessment, patch, results = [], closed = false) {
      const issue = "ATL-" + id;
      pack.issues.push({ id: issue, title, summary, area, owner, guide, reported });
      function log(type, fields, actor = owner) {
        const at = new Date(Date.UTC(2025, 9, 15, 9, 7 * pack.events.length)).toISOString();
        pack.events.push({ issue, type, actor, at, ...fields });
      }
      if (assessment) log("assess", { severity: assessment[0], note: assessment[1] });
      if (!patch) return;
      const [revision, note] = patch;
      log("revision", { revision, note });
      const checks = guides.find(g => g.id === guide).checks;
      results.forEach((result, i) => log("check", {
        revision, name: checks[i], result, reference: "Build " + id + " · job " + (i + 1)
      }, "Atlas CI"));
      if (closed) log("signoff", { revision, note: "Reviewed the change and the complete build record." });
    }

    const ok = ["pass", "pass", "pass"];
    add(248, "Missing rows in scheduled exports",
      "Large CSV exports omit the last batch of records. The new pagination logic still needs a round-trip comparison.",
      "Exports", "Mira Chen", "data", "critical",
      ["high", "Source records remain intact. Scheduled exports are incomplete."],
      ["8f2c1a4", "Include the final partial page in the export."], ["pass", "pass"]);
    add(246, "Sync stalls after a worker restart",
      "Queued jobs remain pending until the next scheduled sync.", "Workers", "Eli Ramos", "service", "high");
    add(241, "Duplicate invoices in batch imports",
      "Retrying a partial import repeats the last saved invoice.", "Imports", "Noor Patel", "data", "high",
      ["high", "The billing team has to reconcile totals before posting."]);
    add(239, "Upgrade resets notification settings",
      "Existing notification preferences revert to defaults during upgrade.", "Releases", "Eli Ramos", "release", "medium",
      ["medium", "Preferences can be restored from a backup."], ["ac491be", "Keep saved preferences during migration."], ["pass", "fail"]);
    add(236, "Timezone offset shifts report dates",
      "Weekly charts include one extra day for some timezones.", "Reports", "Ivy Park", "data", "medium",
      ["medium", "Affects weekly aggregates only."], ["a2e67b1", "Use the report timezone for both boundaries."], ok);
    add(232, "Search filters reset on refresh",
      "The selected date range disappears after a refresh.", "Search", "Ivy Park", "interface", "medium");
    add(230, "Delayed status updates for imports",
      "The import view sometimes shows the previous job's progress.", "Imports", "Noor Patel", "service", "medium",
      ["medium", "Status is temporarily stale during a batch."]);
    add(229, "Keyboard focus skips the export menu",
      "The export menu cannot be reached from the table heading.", "Exports", "Mira Chen", "interface", "medium",
      ["medium", "The toolbar still offers a keyboard-accessible link."], ["91eaa52", "Restore the toolbar tab order."], ["pass"]);
    add(225, "Compact view clips project names",
      "On narrow screens, long names overlap the project icon.", "Projects", "Ivy Park", "interface", "low",
      ["low", "Visual issue on small screens."], ["231fbac", "Allow long names to wrap."], ok);
    add(224, "Empty columns move during CSV export",
      "Empty fields shifted the remaining columns to the left.", "Exports", "Mira Chen", "data", "medium",
      ["medium", "Only optional fields were affected."], ["3ad14fe", "Keep null values in the column sequence."], ok, true);
    add(218, "Restore custom install directory",
      "Upgrades ignored the saved installation path.", "Releases", "Eli Ramos", "release", "medium",
      ["medium", "Existing installations needed a manual path update."], ["192abf8", "Retain the configured folder."], ok, true);
    add(216, "Focus lost after clearing search",
      "Clearing the search term moved focus out of the form.", "Search", "Ivy Park", "interface", "low",
      ["low", "Keyboard users had an extra tab stop."], ["acd57a2", "Keep focus on the input."], ok, true);
    return pack;
  }
  return { blank, demo };
})();

if (typeof module !== "undefined") module.exports = RekExample;
