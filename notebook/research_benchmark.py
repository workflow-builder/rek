"""Measure only synthetic local documentation imports and quality-check performance."""
import argparse
import json
import tempfile
import time
import tracemalloc
from pathlib import Path
from research_workspace import Workspace
from research_review import review_workspace

def benchmark(count=100):
    if not 1 <= count <= 1000:
        raise ValueError("Choose between 1 and 1000 fictional records")
    tracemalloc.start()
    try:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            with Workspace.create(root/"review","Synthetic benchmark","Fictional data") as w:
                start = time.perf_counter()
                for i in range(count):
                    example = root / "fictional.txt"
                    example.write_text(f"Synthetic record {i}\nDocumentation: review example", encoding="utf-8")
                    evidence = w.import_file(example,confirmed_sanitized=True)
                    w.add_finding(f"Documentation {i}",evidence,2,2,"Example documentation","Synthetic only","Review documentation")
                import_time = time.perf_counter()-start
                start = time.perf_counter()
                report=review_workspace(w)
                review_time=time.perf_counter()-start
                _,high=tracemalloc.get_traced_memory()
                return {"records":count,"import_and_note_seconds":round(import_time,4),
                        "quality_review_seconds":round(review_time,4),"peak_python_bytes":high,
                        "checked_records":report["count"],"dataset":"synthetic local documentation"}
    finally:
        tracemalloc.stop()

if __name__ == "__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--count",type=int,default=100)
    args=p.parse_args()
    print(json.dumps(benchmark(args.count),indent=2))
