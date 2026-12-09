"""Hash files and write a simple chain-of-custody CSV (see Appendix B of the thesis)."""
import csv
import hashlib
import os
from datetime import datetime, timezone


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def build_records(paths, case_id, collector, tool="ailogsim custody"):
    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    rows = []
    for i, p in enumerate(paths, 1):
        rows.append({
            "case_id": case_id, "evidence_id": f"EV-{i:03d}", "file": os.path.basename(p),
            "size_bytes": os.path.getsize(p), "sha256": sha256_file(p),
            "collector": collector, "collected_utc": now, "method": tool,
            "storage": os.path.abspath(p), "notes": "synthetic data; no real evidence"})
    return rows


def write_csv(rows, path):
    with open(path, "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=list(rows[0].keys()))
        w.writeheader()
        w.writerows(rows)


def verify(rows):
    """Return the evidence IDs whose current hash no longer matches the record."""
    return [r["evidence_id"] for r in rows if sha256_file(r["storage"]) != r["sha256"]]
