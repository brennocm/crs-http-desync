# crs-http-desync

A Cyber Reasoning System for HTTP servers and reverse proxies, built for
[OSS-CRS](https://github.com/ossf/oss-crs).

It looks for **framing disagreements** between HTTP parsers: request
smuggling (CWE-444), header injection and HTTP/2-to-HTTP/1.1 downgrade bugs.
A proxy and the backend behind it disagree on where one request ends and
the next begins. Nothing crashes, so sanitizer-driven fuzzing never sees
these bugs. This CRS adds a differential oracle that compares how several
parsers frame the same bytes, and it keeps finding memory-safety bugs in
the same runs.

> **Status: design phase.** The spec and the feasibility evidence below
> exist; the CRS modules do not yet. Developed as a proposal for the
> [OSS-CRS mentorship](https://mentorship.linuxfoundation.org/programs/d2a8ede8-0b4e-485d-aaae-6c15a33cdb00)
> (OpenSSF, Winter 2027).

## Why a differential oracle

| Bug | What a fuzzer with ASan sees | What this CRS checks |
|---|---|---|
| Heap overflow in header parsing | a crash | the same crash, confirmed with `libCRS run-pov` |
| `Transfer-Encoding: chunkedchunked` read as chunked | nothing | the target frames the body as chunked; an RFC 9112-strict parser rejects it (§6.3) |
| `Foo: bar\r\n Content-Length: 38` folded into `Foo` | nothing | the target sees two requests; a parser that reads `Content-Length` sees one |

Each finding is replayed, minimized and checked against the RFC clause it
violates before it is submitted. The full design is in [SPEC.md](SPEC.md).

## Evidence so far

| What | Result | Where |
|---|---|---|
| Ground truth | 10 entries checked against NVD, GHSA and fix commits; 4 reproduced | [eval/ground_truth.yaml](eval/ground_truth.yaml) |
| llhttp CVE reproductions | CVE-2022-32213, CVE-2022-32214, CVE-2023-30589, CVE-2024-27982: each fix commit changes the framing of its trigger; a control stream frames the same on all 7 builds | [eval/ground-truth/llhttp/](eval/ground-truth/llhttp/) |
| Baseline | `crs-libfuzzer` on llhttp through `prepare → build-target → run`: coverage flattens at 790 edges after ~3 minutes, no finding in 15 minutes | [eval/e2e/2026-12-10-llhttp-crs-libfuzzer/](eval/e2e/2026-12-10-llhttp-crs-libfuzzer/) |
| Framing adapter | llhttp framer: prints messages, headers, trailers, errors and consumed bytes as JSON; builds against llhttp v6.0.6 to current main | [targets/llhttp/](targets/llhttp/) |

## Scope

| | Core (12 weeks) | Stretch |
|---|---|---|
| Bug classes | C1 memory safety, C2 framing disagreement, C3 RFC MUST violations | C4 HTTP/2 and HTTP/3 downgrade, C5 connection reuse |
| Targets | llhttp, lighttpd, one of haproxy or nginx | the other one, apache-httpd, h2o |
| Evaluation | E1 recall, E2 vs `crs-libfuzzer` and a baseline agent, E3 precision, E4 ablations | E5 ensemble, E6 new findings |

## Reproduce the ground truth

Needs Docker and an llhttp OSS-Fuzz builder image (for example the one
OSS-CRS creates in `build-target`, or `python3 infra/helper.py build_image
llhttp` in oss-fuzz):

```sh
git clone https://github.com/nodejs/llhttp
IMAGE=<llhttp builder image> eval/ground-truth/llhttp/repro.sh ./llhttp
```

About 3.5 minutes on 4 CPUs for the 7 builds. The baseline run has its own
commands in [its README](eval/e2e/2026-12-10-llhttp-crs-libfuzzer/README.md).

## Layout

```
SPEC.md                  design, threat model, evaluation plan, timeline
eval/ground_truth.yaml   CVEs with versions, fix commits, class and status
eval/ground-truth/       per-project reproductions (trigger streams, scripts, results)
eval/e2e/                end-to-end OSS-CRS runs with logs and resource usage
targets/<project>/       per-project adapters
```

The CRS itself (`oss-crs/`, `src/crs_http_desync/`, `tests/`) follows the
layout in [SPEC §8.2](SPEC.md#82-repository-layout).

## Safety and disclosure

Everything runs in local containers against locally built targets; the CRS
never sends traffic outside them. Vulnerabilities found in third-party
projects are reported privately through each project's security policy and
are not published here before a fix or the disclosure deadline.

## License

[MIT](LICENSE)
