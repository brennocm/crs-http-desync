"""Summarize repro.sh output: one framing record per (case, build)."""

import json
import sys


def framing(rec: dict) -> dict:
    return {
        "messages": [
            {
                "method": m["method"],
                "target": m["target"],
                "body_len": m["body_len"],
                "chunked": bool(m["chunked"]),
            }
            for m in rec["messages"]
        ],
        "error": rec["error"]["name"] if rec["error"] else None,
        "error_offset": rec["error"]["offset"] if rec["error"] else None,
        "truncated": bool(rec.get("truncated", 0)),
    }


def load(path: str) -> list[dict]:
    rows = []
    with open(path, encoding="utf-8") as f:
        for line in f:
            case, cve, build, commit, stream, out = line.rstrip("\n").split("\t", 5)
            rows.append(
                {
                    "case": case,
                    "cve": cve,
                    "build": build,
                    "commit": commit,
                    "stream": stream,
                    "framing": framing(json.loads(out)),
                }
            )
    return rows


def main() -> int:
    if len(sys.argv) not in (2, 3) or (len(sys.argv) == 3 and sys.argv[1] != "--table"):
        print("usage: summarize.py [--table] raw.tsv", file=sys.stderr)
        return 2
    table = sys.argv[1] == "--table"
    rows = load(sys.argv[-1])
    if not table:
        json.dump(rows, sys.stdout, indent=2)
        print()
        return 0
    for r in rows:
        fr = r["framing"]
        msgs = (
            ", ".join(
                f"{m['method']} {m['target']} body={m['body_len']}"
                for m in fr["messages"]
            )
            or "-"
        )
        print(
            f"{r['case']:13} {r['build']:15} {r['commit']:8} "
            f"msgs=[{msgs}] err={fr['error']}@{fr['error_offset']}"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
