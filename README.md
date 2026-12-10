# crs-http-desync

A Cyber Reasoning System for [OSS-CRS](https://github.com/ossf/oss-crs) that
looks for HTTP request smuggling (CWE-444) and related framing bugs in HTTP
servers and reverse proxies.

In these bugs a proxy and the backend behind it disagree on where one
request ends and the next begins, so an attacker can hide a second request
inside the first. Nothing crashes, and a fuzzer that relies on sanitizers
does not notice. This CRS will feed the same bytes to several HTTP parsers
and flag the cases where they frame them differently. It will also run the
target's OSS-Fuzz harnesses, so memory-safety bugs are still found in the
same runs.

## Status

The project is in the design phase. The [spec](SPEC.md) and the
feasibility work listed below are done; the CRS modules are not written
yet. It is my proposal for the
[OSS-CRS mentorship](https://mentorship.linuxfoundation.org/programs/d2a8ede8-0b4e-485d-aaae-6c15a33cdb00)
(OpenSSF, Winter 2027).

## Why compare parsers

| Bug | What a fuzzer with ASan reports | What the comparison shows |
|---|---|---|
| Heap overflow in header parsing | a crash | the same crash, confirmed with `libCRS run-pov` |
| `Transfer-Encoding: chunkedchunked` read as chunked | nothing | the target reads a chunked body; a strict parser rejects the request, as RFC 9112 §6.3 requires |
| `Foo: bar\r\n Content-Length: 38` folded into `Foo` | nothing | the target sees two requests; a parser that reads the `Content-Length` sees one |

Before a finding is submitted, it is replayed, minimized and checked
against the RFC clause it violates.

## Feasibility work

| What | Result | Where |
|---|---|---|
| Ground truth | 10 CVE entries checked against NVD, GHSA and the fix commits; 4 reproduced | [eval/ground_truth.yaml](eval/ground_truth.yaml) |
| llhttp CVE reproductions | CVE-2022-32213, CVE-2022-32214, CVE-2023-30589 and CVE-2024-27982: the fix commit changes how its trigger is framed; a control stream frames the same on all 7 builds | [eval/ground-truth/llhttp/](eval/ground-truth/llhttp/) |
| Baseline run | `crs-libfuzzer` on llhttp through `prepare → build-target → run`: coverage stops at 790 edges after about 3 minutes, nothing found in 15 minutes | [eval/e2e/2026-12-10-llhttp-crs-libfuzzer/](eval/e2e/2026-12-10-llhttp-crs-libfuzzer/) |
| llhttp adapter | prints the messages, headers, trailers, errors and consumed bytes of a stream as JSON; builds against llhttp v6.0.6 through current main | [targets/llhttp/](targets/llhttp/) |

## Scope

The 12-week plan covers memory-safety bugs, framing disagreements and
violations of the RFC's MUST rules, on llhttp, lighttpd and either haproxy
or nginx. The evaluation compares the CRS with `crs-libfuzzer` and a
baseline agent under the same budget. HTTP/2 and HTTP/3 downgrade bugs,
backend connection reuse and more targets come after that. Details are in
the [spec](SPEC.md).

## Reproducing the ground truth

You need Docker and an llhttp OSS-Fuzz builder image, for example the one
OSS-CRS builds in `build-target` or the one from
`python3 infra/helper.py build_image llhttp` in oss-fuzz:

```sh
git clone https://github.com/nodejs/llhttp
IMAGE=<llhttp builder image> eval/ground-truth/llhttp/repro.sh ./llhttp
```

The 7 builds take about 3.5 minutes on 4 CPUs. The commands for the
baseline run are in [its README](eval/e2e/2026-12-10-llhttp-crs-libfuzzer/README.md).

## Layout

```
SPEC.md                  design, threat model, evaluation plan, timeline
eval/ground_truth.yaml   CVEs with versions, fix commits, class and status
eval/ground-truth/       per-project reproductions (trigger streams, scripts, results)
eval/e2e/                end-to-end OSS-CRS runs with logs and resource usage
targets/<project>/       per-project adapters
```

The CRS code will go in `oss-crs/`, `src/crs_http_desync/` and `tests/`
([SPEC §8.2](SPEC.md#82-repository-layout)).

## Disclosure

The CRS runs only in local containers, against targets built locally.
Vulnerabilities it finds in other projects are reported privately through
each project's security policy and stay out of this repository until they
are fixed or the disclosure deadline passes.

## License

[MIT](LICENSE)
