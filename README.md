# my-crs

A Cyber Reasoning System (CRS) for HTTP servers and reverse proxies, built for
[OSS-CRS](https://github.com/ossf/oss-crs). It targets framing disagreements
between HTTP parsers (request smuggling, CWE-444), which crash-based fuzzing does
not detect, and keeps finding memory-safety bugs in the same runs.

Status: design phase. See [SPEC.md](SPEC.md) for the goals, architecture,
targets and evaluation plan.
