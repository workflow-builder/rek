"""Reproducible offline timing of a complete REK defend CLI invocation."""

import json
from pathlib import Path
from statistics import median
from subprocess import DEVNULL, run
import sys
from tempfile import TemporaryDirectory
from time import perf_counter

ROOT = Path(__file__).resolve().parents[1]


def workload(size):
    guide = {"id": "release", "name": "Release", "advice": "Review build results.",
             "checks": [f"suite-{i}" for i in range(8)]}
    workspace = dict(version=1, project="Synthetic", issues=[], events=[], guides=[guide])
    for i in range(size):
        key = f"issue-{i}"
        workspace["issues"].append(dict(id=key, title="Update package", area="Core",
                                        owner="Review", guide="release", reported="medium",
                                        summary="Confirm release tests."))
        shared = dict(issue=key, actor="Review", at="2025-01-01T00:00:00Z")
        workspace["events"].extend([
            dict(shared, type="assess", severity="low", note="Internal only"),
            dict(shared, type="revision", revision="v2", note="Release candidate"),
        ])
        for name in guide["checks"]:
            workspace["events"].append(dict(shared, type="check", name=name, result="pass",
                                            reference=f"job-{i}", revision="v2"))
    return workspace


if __name__ == "__main__":
    with TemporaryDirectory() as tmp:
        source = Path(tmp) / "workspace.json"
        for size in (10, 100, 1000):
            source.write_text(json.dumps(workload(size)), encoding="utf-8")
            timings = []
            for _ in range(7):
                start = perf_counter()
                run([sys.executable, str(ROOT / "rek.py"), "defend", "--workspace", str(source),
                     "--json"], check=True, stdout=DEVNULL)
                timings.append(1000 * (perf_counter() - start))
            print(f"{size} issues · {size*10} events · median {median(timings):.1f} ms "
                  f"· range {min(timings):.1f}–{max(timings):.1f} ms")
