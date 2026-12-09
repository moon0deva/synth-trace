import argparse
import csv
import json
import os
import sys

from . import analyzer, custody, generator


def main(argv=None):
    ap = argparse.ArgumentParser(prog="ailogsim", description="Synthetic DFIR teaching logs (SIMULATED data only).")
    sub = ap.add_subparsers(dest="cmd", required=True)

    g = sub.add_parser("generate", help="write synthetic events as JSON Lines")
    g.add_argument("--out", default="out/logs.jsonl")
    g.add_argument("--seed", type=int, default=7)
    g.add_argument("--noise", type=int, default=40)
    g.add_argument("--start", default=generator.DEFAULT_START)

    a = sub.add_parser("analyze", help="correlate events and write a report")
    a.add_argument("logs")
    a.add_argument("--report", default="out/report.md")
    a.add_argument("--json", dest="json_out", default="out/findings.json")
    a.add_argument("--window", type=int, default=300)

    c = sub.add_parser("custody", help="hash files and write a chain-of-custody CSV")
    c.add_argument("files", nargs="+")
    c.add_argument("--case", default="SIM-0001")
    c.add_argument("--collector", default="Analyst A")
    c.add_argument("--out", default="out/chain_of_custody.csv")

    v = sub.add_parser("verify", help="re-hash files listed in a custody CSV")
    v.add_argument("csv")

    d = sub.add_parser("demo", help="generate, analyze and hash in one go")
    d.add_argument("--outdir", default="out")

    args = ap.parse_args(argv)

    if args.cmd == "generate":
        os.makedirs(os.path.dirname(args.out) or ".", exist_ok=True)
        ev = generator.generate(args.start, args.seed, args.noise)
        generator.write_jsonl(ev, args.out)
        print(f"wrote {len(ev)} synthetic events to {args.out}")
    elif args.cmd == "analyze":
        ev = analyzer.load(args.logs)
        fnd = analyzer.detect(ev, window=args.window)
        os.makedirs(os.path.dirname(args.report) or ".", exist_ok=True)
        with open(args.report, "w", encoding="utf-8") as fh:
            fh.write(analyzer.report_markdown(fnd))
        with open(args.json_out, "w", encoding="utf-8") as fh:
            json.dump(fnd, fh, indent=2)
        print(f"{len(fnd)} finding(s); report: {args.report}")
        print("evaluation vs ground truth:", analyzer.evaluate(ev, fnd))
    elif args.cmd == "custody":
        rows = custody.build_records(args.files, args.case, args.collector)
        os.makedirs(os.path.dirname(args.out) or ".", exist_ok=True)
        custody.write_csv(rows, args.out)
        print(f"hashed {len(rows)} file(s); record: {args.out}")
    elif args.cmd == "verify":
        with open(args.csv, encoding="utf-8") as fh:
            bad = custody.verify(list(csv.DictReader(fh)))
        print("all hashes match" if not bad else "MISMATCH: " + ", ".join(bad))
        return 0 if not bad else 1
    elif args.cmd == "demo":
        o = args.outdir
        main(["generate", "--out", f"{o}/logs.jsonl"])
        main(["analyze", f"{o}/logs.jsonl", "--report", f"{o}/report.md", "--json", f"{o}/findings.json"])
        main(["custody", f"{o}/logs.jsonl", f"{o}/findings.json", f"{o}/report.md", "--out", f"{o}/chain_of_custody.csv"])
    return 0


if __name__ == "__main__":
    sys.exit(main())
