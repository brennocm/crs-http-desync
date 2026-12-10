# my-crs

A Cyber Reasoning System (CRS) for HTTP servers and reverse proxies, built for
[OSS-CRS](https://github.com/ossf/oss-crs). It targets framing disagreements
between HTTP parsers (request smuggling, CWE-444), which crash-based fuzzing does
not detect, and keeps finding memory-safety bugs in the same runs.

Status: design phase. See [SPEC.md](SPEC.md) for the goals, architecture,
targets and evaluation plan.

Feasibility evidence gathered before implementation:

| What | Where |
|---|---|
| `crs-libfuzzer` baseline on llhttp through `prepare → build-target → run` | [eval/e2e/2026-12-10-llhttp-crs-libfuzzer/](eval/e2e/2026-12-10-llhttp-crs-libfuzzer/) |
| Ground truth: CVEs checked against NVD, GHSA and fix commits | [eval/ground_truth.yaml](eval/ground_truth.yaml) |
| Four llhttp smuggling CVEs reproduced on vulnerable vs fixed commits | [eval/ground-truth/llhttp/](eval/ground-truth/llhttp/) |
| Minimal llhttp framing adapter (oracle building block) | [targets/llhttp/](targets/llhttp/) |
