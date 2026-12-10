# SPEC: a Cyber Reasoning System for HTTP servers and reverse proxies

Status: draft v0.1. This is the central spec for the CRS and for the
pull requests that will integrate it into [OSS-CRS](https://github.com/ossf/oss-crs).
Working name: `crs-http-desync` (final name decided before the registry PR).

## 1. Problem

HTTP servers and reverse proxies (nginx, HAProxy, Apache httpd, h2o,
lighttpd, Envoy) sit in front of most of the internet. Two kinds of bugs
in them matter most:

1. **Memory-safety bugs in request parsing** (heap overflows, use-after-free,
   integer overflows in length handling). Sanitizers catch them, and
   OSS-Fuzz already fuzzes these parsers continuously.
2. **Framing disagreements between two HTTP parsers** (request smuggling,
   CWE-444; header injection; HTTP/2 or HTTP/3 to HTTP/1.1 downgrade bugs).
   A proxy and the backend behind it disagree on where one request ends and
   the next begins. Nothing crashes, so **sanitizer-driven fuzzing does not
   see these bugs**. Static scanners rarely model them either, because the
   bug only exists in the relation between two programs.

Class 2 is the gap this CRS targets. It answers the open design question of
the [OSS-CRS mentorship](https://mentorship.linuxfoundation.org/programs/d2a8ede8-0b4e-485d-aaae-6c15a33cdb00)
(OpenSSF, Winter 2027, 18 January to 9 April 2027): narrow bug-finding to
"a specific domain of projects (e.g. NGINX and proxies)" to systemize "gaps
in current code scanning capabilities". Of the two directions the program
offers, this CRS takes bug-finding; remediation is a stretch goal (§11).

The class is still live: the ground-truth set (§7.2) has llhttp CVEs from
2022 to 2024, an httpd `mod_proxy` request-splitting CVE and HAProxy
header-parsing advisories, including a probable HTTP/3 one (CVE-2024-53008).
Recent reports of origin connection reuse in Apache Traffic Server and of
chunk-extension parsing differences between front-end and back-end servers
are candidates for the weeks 1–2 extension of that set.

## 2. Goals

- **G1.** Find framing disagreements (class 2) in a target proxy or server
  built from its OSS-Fuzz project, with a non-crash differential oracle.
- **G2.** Keep finding memory-safety bugs (class 1) in the same runs, as
  sanitizer-confirmed PoVs, so the CRS is never weaker than a plain fuzzer
  on the same target.
- **G3.** Ship only verified findings. Every submitted candidate is
  independently replayed, minimized and checked against the RFC before it
  leaves the CRS. A finding the CRS cannot reproduce is not submitted.
- **G4.** Be a well-behaved OSS-CRS citizen: runs end to end through
  `prepare → build-target → run` on real OSS-Fuzz projects, uses only
  libCRS for I/O, respects the CPU, memory and LLM budgets, and composes in
  an ensemble with other CRSs.
- **G5.** Show, with a reproducible evaluation on real CVEs and real
  projects, that it beats a baseline fuzzer and a baseline agent on this
  bug class, and say plainly where it does not.

## 3. Non-goals

- Patching (bug-fixing). A remediation module is a stretch goal (§11), not
  part of the core.
- Testing live services or any system other than locally built targets.
  The CRS never sends traffic outside its own containers.
- Envoy in the first iteration. Its Bazel build is too heavy for the
  development machine; it moves in once the CRS is stable (§6.3).
- Replacing OSS-Fuzz's own fuzzers. The CRS reuses them for class 1.
- Bugs in TLS libraries, DNS, or application frameworks behind the proxy.

## 4. Threat model and bug classes

### 4.1 What counts as a vulnerability

The attacker is a remote HTTP client that can send arbitrary bytes to the
front-end (the target proxy). The backend and the operator are trusted.
A finding is in scope when attacker-controlled bytes make the target:

| ID | Class | Oracle | CWE |
|---|---|---|---|
| C1 | Crash or sanitizer report while parsing a request | ASan/UBSan report from the OSS-Fuzz harness or the server binary | 787, 125, 416, 190 |
| C2 | Forward a request stream that the backend frames differently (CL.TE, TE.CL, TE.TE, CL.0, 0.CL, chunk-extension and chunk-size disagreements) | Differential: count and boundaries of requests seen by the target vs by each reference backend | 444 |
| C3 | Accept or forward what RFC 9110/9112 requires a recipient to reject or rewrite (see the clause list below) | Normalized forwarded bytes vs a strict RFC 9112 reference | 444, 113 |
| C4 | Downgrade an HTTP/2 or HTTP/3 request to HTTP/1.1 in a way that injects framing (pseudo-header or field value containing CR/LF, `content-length` mismatch with DATA frames) | Differential, same as C2, on the downgraded bytes | 444, 93 |
| C5 | Reuse a backend connection after an incomplete or rejected request | Connection-level oracle: bytes from client A reach the backend inside client B's request | 444, 488 |

C3 is limited to MUST-level rules, each cited in the finding:

| Rule | Clause |
|---|---|
| Bare CR in a field line: invalid, or replace each CR with SP | RFC 9112 §2.2 |
| Whitespace between the start line and the first field: reject, or consume the whitespace-preceded lines | RFC 9112 §2.2 |
| Whitespace between a field name and the colon: reject with 400 | RFC 9112 §5.1 |
| obs-fold in a request: reject with 400, or replace with SP before interpreting or forwarding | RFC 9112 §5.2 |
| Request `Transfer-Encoding` where `chunked` is not the final coding: respond 400 and close | RFC 9112 §6.3 |
| `Content-Length` with different values or an invalid value: unrecoverable error | RFC 9112 §6.3 |
| CR, LF or NUL in a field value: reject, or replace with SP | RFC 9110 §5.5 |

Behaviors the RFC leaves open are never C3 on their own. A recipient MAY
accept a bare LF as a line terminator (RFC 9112 §2.2) and MAY unfold
obs-fold, so those count only as C2, when the target and a backend frame
the same bytes differently.

Scope for the 12 weeks: C1, C2 and C3 are the core. C4 (HTTP/2 and HTTP/3
downgrade) needs a frame-level mutator and C5 a connection-level oracle;
both are stretch goals (§11), designed for here so the oracle and artifact
formats do not have to change when they are added.

### 4.2 What is not a vulnerability (false-positive filter)

Applied by the verifier before anything is submitted:

- The target rejects the request (4xx or connection close) before
  forwarding anything. A disagreement on bytes that never reach a backend is
  not exploitable. For a parser target (§6.1) the equivalent rule is that
  the target returns a parse error before completing any message.
- The disagreement exists only against a reference backend configured in a
  way the RFC forbids, or only in a behavior the RFC explicitly leaves to
  the implementation and that both sides handle safely.
- The divergence is in a header the target is documented to rewrite (for
  example `Connection`, `Keep-Alive`, `Via`).
- The behavior depends on a non-default configuration flag that the
  project documents as unsafe.

Each exclusion records which rule applied, so false-positive rates can be
measured (§7.3).

## 5. Architecture

### 5.1 OSS-CRS integration

```
             oss-crs prepare                 oss-crs build-target              oss-crs run
  ┌────────────────────────────┐   ┌──────────────────────────────┐   ┌─────────────────────────────────┐
  │ build.hcl (bake):          │   │ asan-build:                  │   │ recon      (LLM, read-only src) │
  │  - reference backends      │   │   OSS-Fuzz harnesses + server│   │ diffuzz    (fuzzer + oracle)    │
  │  - grammar mutator, oracle │   │   binary with ASan           │   │ verifier   (replay, minimize,   │
  │  (target-independent)      │   │ plain-build:                 │   │             RFC check, submit)  │
  └────────────────────────────┘   │   same server without ASan   │   └─────────────────────────────────┘
                                   │   (for timing-sensitive C5)  │          │ libCRS submit pov /
                                   └──────────────────────────────┘          │ bug-candidate / report / seed
                                                                             ▼
                                                                   SUBMIT_DIR → exchange → other CRSs
```

`crs.yaml` (sketch; field names follow `oss_crs/src/config/crs.py`):

```yaml
name: crs-http-desync
type: [bug-finding, auditing]
version: "0.1.0"
docker_registry: ""                      # local during development

prepare_phase:
  hcl: oss-crs/build.hcl

target_build_phase:
  - name: asan-build
    dockerfile: oss-crs/builder.Dockerfile
    additional_env: { BUILD_TYPE: asan }
    outputs: [asan/build, asan/server, src]
  - name: plain-build
    dockerfile: oss-crs/builder.Dockerfile
    additional_env: { BUILD_TYPE: plain }
    outputs: [plain/server]

crs_run_phase:
  recon:    { dockerfile: oss-crs/recon.Dockerfile }
  diffuzz:  { dockerfile: oss-crs/diffuzz.Dockerfile }
  verifier: { dockerfile: oss-crs/verifier.Dockerfile }

supported_target:
  mode: [full]                           # delta in §11
  language: [c, c++]
  sanitizer: [address, undefined]
  architecture: [x86_64]
  fuzzing_engine: [libfuzzer]

required_llms: [<model chosen in ADR-0003>]
```

Build-phase contract: the builder compiles the target twice. First the
project's own OSS-Fuzz harnesses (class 1, unchanged `compile`). Second the
real server binary from the same source tree, so the run phase can start it
as a proxy. Each target gets a small, versioned adapter
(`targets/<project>/`): for a proxy target it configures and builds the
server as a reverse proxy; for a parser target it builds a framer, a small
program that feeds a byte stream to the library and prints how it framed
the stream (`targets/llhttp/framer.c` is the first one). An unsupported
project calls `libCRS skip-build-output` for `asan/server` and the CRS
degrades to recon + class-1 fuzzing, never to a failed run.

### 5.2 Modules

**recon** (auditing, uses the LLM, never executes target code)
- Reads `OSS_CRS_TARGET_SOURCE`. Locates the HTTP/1 framing code
  (Content-Length, Transfer-Encoding, chunked decoding, field parsing,
  header normalization), the HTTP/2 and HTTP/3 to HTTP/1 conversion code,
  and the upstream connection pool.
- Produces two outputs:
  - **hypotheses**: structured, per-function notes such as "accepts
    `Transfer-Encoding: chunked` with trailing whitespace; forwards the
    original header". Written to the shared dir as grammar hints for
    `diffuzz`.
  - **SARIF bug-candidates** for code that looks wrong on its own. These
    are marked `properties.status = "unverified"` and are only submitted
    after the verifier confirms them.
- Hard limits: per-call token cap, total spend well under `llm_budget`,
  read-only tools, no network.

**diffuzz** (bug-finding, no LLM)
- Starts the target server (`asan/server`) as a reverse proxy, inside the
  container, in front of N reference backends (target-independent, built
  in prepare):
  - `strict`: an RFC 9112-strict parser that logs exactly how it framed
    every byte it received;
  - `lenient-a`, `lenient-b`: parsers with the leniencies real backends
    have (for example llhttp in lenient mode, a Python `h11`-based
    backend). Each logs its framing in the same format.
  - The reference llhttp is a pinned release built in prepare, separate
    from any llhttp built as a target. When llhttp itself is the target, it
    is removed from the reference set, so a target is never compared
    against a copy of itself.
- Generates request streams with a grammar-aware mutator (HTTP/1.1
  message grammar, plus HTTP/2 frames for C4), seeded from the OSS-Fuzz
  seed corpus, recon hypotheses and a hand-written catalog of known
  smuggling primitives.
- **Oracle**: for each stream, compare (a) what the client sent, (b) what
  the target forwarded, (c) how each backend framed it. Flag when request
  count, request boundaries, method/target of any framed request, or the
  set of forwarded header fields disagree.
- **Parser targets** (§6.1) have no forwarding step. diffuzz runs the
  target's framer and every reference parser on the same stream and
  compares their framings directly, the way
  `eval/ground-truth/llhttp/` already does. This covers C1–C3. A finding
  then means "this parser frames these bytes differently from the
  reference parsers", which is exploitable when the parser sits behind a
  proxy that frames them the other way; the report says so and does not
  claim a proxy-level bug.
- Also runs the project's own harnesses with libFuzzer on the side for
  class 1, seeded with the streams that reached deep parser states.
- Every flagged stream goes to the shared dir for the verifier. Crashes go
  through the same path.

**verifier** (no LLM in the decision path)
- For each candidate: replay 3 times against fresh target and backend
  instances; drop anything that does not reproduce 3/3.
- Minimize the stream (delta debugging) while the disagreement holds.
- Apply the false-positive filter of §4.2 and record the rule used.
- Check exploitability: a confirmed C2/C4/C5 needs a smuggled request whose
  method and target are attacker-chosen and that the backend treats as a
  separate request.
- Class 1: confirm with `libCRS run-pov` against the OSS-Fuzz harness when
  one reaches the bug, then `libCRS submit pov`.
- Classes 2–5: `libCRS submit bug-candidate` (SARIF 2.1.0, validated with
  libCRS's own `validate_sarif`) plus `libCRS submit report` with a bundle:
  minimized stream, `reproduce.sh`, both framings side by side, RFC clause.
- Submits interesting streams as `seed` so other CRSs in an ensemble can
  use them.

### 5.3 Artifact contract

| Artifact | When | Content |
|---|---|---|
| `pov` | class 1, confirmed by `run-pov` | raw input for the named harness |
| `bug-candidate` | classes 2–5, verified | SARIF 2.1.0; `ruleId` = C2..C5; location = parser function; `properties`: `oracle`, `backends_disagreeing`, `rfc_clause`, `fp_rules_checked`, `replays: 3/3` |
| `report` | with every bug-candidate | tarball: `stream.bin`, `reproduce.sh`, `framing.json`, `README.md` |
| `seed` | continuously | streams that reached new parser states |

`reproduce.sh` uses the script contract proposed in ossf/oss-crs#479 (the
first slice of the reproduction-command request in #254, still open):
POSIX shell, invoked as `/bin/sh reproduce.sh <testcase>`, with the
testcase also in `TESTCASE`, the selected build in `OUT` and the harness
in `HARNESS`. For a non-crash finding it starts the target and the
disagreeing backend, sends the stream, prints both framings and writes
`framing.json`. It exits non-zero when the disagreement reproduces, so the
same script works through `libCRS run-pov --reproduce-script` once #479 is
merged. If #479 changes before merging, this contract follows it (§9).

## 6. Targets

### 6.1 Requirements

A target is supported when it is in OSS-Fuzz and the CRS has an adapter for
it. There are two kinds:

- **Proxy target**: a server that can run as a reverse proxy in a container
  (lighttpd, nginx, haproxy, httpd, h2o). All classes apply.
- **Parser target**: an HTTP parsing library with no proxy of its own
  (llhttp). The adapter is a framer and the oracle compares parsers
  directly (§5.2). C1–C3 apply; C4 and C5 need a proxy and do not.

### 6.2 Tiers

| Tier | Project | Kind | OSS-Fuzz harnesses (from `build.sh`) | Why |
|---|---|---|---|---|
| A (development) | llhttp | parser | `fuzz_parser` | Small, fast, the parser behind Node.js; four reproduced CVEs (§7.2). A pinned release is also a reference backend (§5.2) |
| A | lighttpd | proxy (`mod_proxy`) | `fuzz_request`, `fuzz_burl` | Small C server, first end-to-end proxy topology |
| B (core: one of the two) | haproxy | proxy | `fuzz_*` (including an h1 parser seed corpus) | Proxy-first design, version-verified ground truth (GT-HAPROXY-01) |
| B (core: one of the two) | nginx | proxy | project fuzzers under `src/fuzz` | The mentor's example; largest deployment |
| B (stretch) | apache-httpd | proxy | `fuzz_*` | `mod_proxy` history of smuggling |
| B (stretch) | h2o | proxy | `h2o-fuzzer-http1/2/3`, `-url` | HTTP/2 and HTTP/3 downgrade paths (C4) |
| C (later) | envoy, nghttp2 | proxy, parser | `nghttp2_fuzzer*` | Heavy build (envoy); nghttp2 as a C4 reference |

The core Tier B target is chosen at the end of week 6 by which one has more
`reproduced` ground-truth entries and a working proxy adapter; the other
becomes the first stretch target.

### 6.3 Machine constraints

Development runs on 4 CPUs and about 15 GB of memory. Tier A must complete a
full `prepare → build-target → run` within that. Tier B runs use a
reduced compose (infra on core 0 with 2 GB, CRS on cores 1–3 with 8 GB).
Anything larger runs on a cloud VM, documented in `docs/runbooks/`.

## 7. Evaluation

The evaluation is the core of the deliverable, not an afterthought.

### 7.1 Principles

- **Real projects, real bugs.** Every headline number comes from OSS-Fuzz
  projects built through OSS-CRS, at real commits. Synthetic targets are
  allowed only as unit-test fixtures and are never reported as results.
- **Ground truth written before the runs.** The CVE list, the vulnerable
  and fixed commits, and the expected class are frozen in
  `eval/ground_truth.yaml` before any comparative run.
- **Same budget for every system:** same cores, memory, wall time and LLM
  dollars; at least 3 trials per configuration; results reported with
  spread, not a single best run.
- **Everything reproducible from one command** per experiment, with the
  compose file, seeds and logs archived.

### 7.2 Ground truth

`eval/ground_truth.yaml` lists each CVE with the affected versions from the
primary source (NVD, GitHub advisory database, vendor advisory), the fix
commit, the vulnerable commit (the fix commit's parent), the class (C1–C5),
the RFC clause and a trigger. An entry is `reproduced` only when the trigger
behaves differently on the vulnerable and the fixed commit, both built
through the OSS-Fuzz toolchain; `version-verified` when the versions and
fix are confirmed but no trigger was run yet; `unverified` otherwise. The
class follows §4.1: a CVE whose vulnerable behavior the RFC allows is C2,
not C3.

Status on 2026-12-10, before the program (details and sources in the file):

| ID | CVE | Project | Class | Status |
|---|---|---|---|---|
| GT-LLHTTP-01 | CVE-2022-32214 | llhttp <6.0.7 | C2 (bare LF) | reproduced |
| GT-LLHTTP-02 | CVE-2022-32213 | llhttp <6.0.7 | C3 (TE not ending in `chunked`) | reproduced |
| GT-LLHTTP-03 | CVE-2023-30589 | llhttp <8.1.1 | C3 (bare CR) | reproduced |
| GT-LLHTTP-04 | CVE-2024-27982 | llhttp <9.2.1 | C2 (obs-fold) | reproduced |
| GT-LLHTTP-05 | CVE-2022-32215 | llhttp | C2 (provisional) | unverified: NVD's llhttp range uses Node.js version numbers |
| GT-LLHTTP-06 | CVE-2022-35256 | llhttp <6.0.10 | C2 (provisional) | unverified: the only fix in 6.0.10 does not match the CVE text |
| GT-HTTPD-01 | CVE-2023-25690 | httpd 2.4.0–2.4.55 | C3 | version-verified |
| GT-HAPROXY-01 | CVE-2023-25725 | haproxy <2.7.3 (and backports) | C3 | version-verified |
| GT-HAPROXY-02 | CVE-2024-53008 | haproxy 2.6–3.0 | C4 (probable) | unverified: NVD cites release commits whose changelogs include HTTP/3 pseudo-header validation fixes; the exact fix commit is not identified |
| NEG-01 | CVE-2023-44487 | HTTP/2 Rapid Reset | negative | kept to check the CRS does not report a DoS as C2–C5 |

The class of an `unverified` entry is provisional and is fixed when its
trigger is reproduced. Weeks 1–2 extend this to at least 8 `reproduced`
entries across Tier A and Tier B. A CVE without a public vulnerable commit or a reproducible trigger
is dropped and listed as dropped, with the reason.

### 7.3 Experiments

| ID | Scope | Question | Systems | Targets | Metric |
|---|---|---|---|---|---|
| E1 | core | Does it find known bugs? | this CRS | vulnerable commits from §7.2 | recall, time to first finding |
| E2 | core | Is it better than what exists? | this CRS vs `crs-libfuzzer` vs a baseline agent (`crs-bug-finding-claude-code` or `crs-bug-finding-codex`, whichever runs within budget) | same as E1 | recall, unique bugs, CPU-hours, LLM cost |
| E3 | core | Are its reports trustworthy? | this CRS | E1 + HEAD of the core Tier B target | precision (confirmed / submitted), FP-filter rule hit rates |
| E4 | core | Which parts matter? | ablations: no recon, no differential oracle (crash-only), no verifier | Tier A + the core Tier B target | change in recall and precision |
| E5 | stretch | Does it help an ensemble? | this CRS + `crs-libfuzzer` vs `crs-libfuzzer` alone | Tier B | class-1 coverage and bugs, with shared seeds |
| E6 | stretch | Does it find anything new? | this CRS | HEAD of Tier B | confirmed new findings (disclosed privately, §10) |

E6 can run alongside the core work, but its results do not gate the
write-up: a finding still under coordinated disclosure appears there only
as a count and a class, with details added after the fix or the deadline.

E2 answers the program's requirement directly: "develop a CRS that
finds/fixes those vulnerabilities better than a baseline agent". E1–E3 run
on the ground-truth dataset of §7.2; the program also asks for evaluation
against existing datasets, which is open question 5 (§14).

### 7.4 Reporting

`eval/README.md` holds the method; `eval/results/` holds per-run JSON and
logs. The final write-up states what the CRS did not find, every dropped
CVE, every ablation that showed no effect, and the limits of the oracle.

## 8. Implementation

### 8.1 Stack

- Python, managed with `uv`. Code that runs inside run-phase containers
  must work on Python 3.11 (3.11.13, compiled in OSS-Fuzz's `base-builder`
  and copied into `base-runner`);
  host-side tooling may use newer versions.
- Mutator and oracle in Python first; hot paths moved to a compiled helper
  only if profiling shows the fuzzer is CPU-bound in Python.
- Reference backends: llhttp (C, built in prepare), `h11` (Python), and the
  strict parser written for this CRS, with its own conformance tests
  against RFC 9112 examples.
- LLM access only through `OSS_CRS_LLM_API_URL` / `OSS_CRS_LLM_API_KEY_FILE`
  with an OpenAI-compatible client.

### 8.2 Repository layout

```
oss-crs/                 crs.yaml, build.hcl, Dockerfiles, entry scripts
src/crs_http_desync/
  recon/                 source reading, hypotheses, SARIF candidates
  mutator/               HTTP/1.1 and HTTP/2 grammar mutators, primitive catalog
  oracle/                framing logs, comparison, disagreement model
  backends/              strict parser, backend launchers
  verifier/              replay, minimization, FP filter, submission
targets/<project>/       per-project proxy adapters (config + build snippet)
eval/                    ground truth, experiment configs, results
tests/                   unit tests (synthetic fixtures allowed here only)
docs/adr/                decisions
```

### 8.3 Quality bar

- Unit tests for the oracle, the strict parser and the FP filter, with
  fixtures for each class C1–C5 and each FP rule.
- An integration test per Tier A target that runs the three OSS-CRS phases
  in CI-sized resources.
- `ruff`, `pyright`, `pytest` clean on every commit; Conventional Commits;
  DCO sign-off (`git commit -s`), as OSS-CRS requires.
- Every LLM call logged (prompt hash, tokens, cost) to `OSS_CRS_LOG_DIR`.

## 9. Contributions back to OSS-CRS

Planned as small, separate pull requests, each discussed in an issue first:

1. **Registry entry** (`registry/<name>.yaml`, `docs/registry.md` row,
   `example/<name>/compose.yaml`) with the evidence of an end-to-end run:
   the three phase logs and the artifacts produced.
2. **Non-crash reproductions on top of #479.** #479 already proposes the
   `reproduce.sh` interface for PoVs; this CRS does not propose a competing
   one. Once #479 lands, contribute what non-crash findings add to it: the
   exit-code convention for "disagreement reproduced", the `framing.json`
   schema, docs and an example from a real finding. Until then, give
   feedback on #479 from this CRS's use case.
3. **Framework gaps found along the way** (for example a proxy topology
   helper or multi-binary build outputs), only when the CRS actually needs
   them.

Each PR states which parts were written with AI assistance and was
reviewed line by line by the author, following the OpenSSF policy tracked
in #216.

## 10. Safety and disclosure

- All execution happens in local containers. Run modules have no route to
  the internet; reference backends listen only inside the CRS network.
- Any new vulnerability found in a third-party project (E6) is reported
  privately through that project's security policy, following coordinated
  disclosure. Nothing about an undisclosed finding goes into this
  repository, an OSS-CRS issue or a public PR until it is fixed or the
  disclosure deadline passes.
- No real credentials in the repository; LLM keys only through the
  OSS-CRS secret mechanism.

## 11. Stretch goals

- **Remediation module** (`bug-fixing`): generate a patch for a confirmed
  C2/C3 finding, validate it with `apply-patch-build` + `reproduce.sh` +
  `apply-patch-test`, and measure where AI-generated patches for framing
  bugs fail (over-rejection that breaks valid traffic, fixes in one parser
  path but not in the HTTP/2 path).
- C4 (HTTP/2 and HTTP/3 downgrade, with h2o as the first target) and C5
  (backend connection reuse).
- The second Tier B target, then apache-httpd and h2o.
- E5 (ensemble) and E6 (new findings on HEAD).
- `delta` mode: focus on commits that touch parser code.
- Envoy support.

## 12. Timeline (12 weeks)

Done before the program, as feasibility evidence only: a `crs-libfuzzer`
baseline run on llhttp through all three OSS-CRS phases
(`eval/e2e/2026-12-10-llhttp-crs-libfuzzer/`), and the four reproduced
llhttp ground-truth entries with a minimal framing adapter
(`targets/llhttp/`, `eval/ground-truth/llhttp/`). The CRS itself (mutator,
oracle, verifier, recon, OSS-CRS packaging and the evaluation) is the work
of the 12 weeks below.

| Weeks | Work | Exit criterion |
|---|---|---|
| 1–2 | CVE study, ground truth frozen, proposal issue in OSS-CRS | `eval/ground_truth.yaml` with ≥ 8 verified entries |
| 3–4 | OSS-CRS environment, Tier A adapters, empty CRS passing all three phases | logged end-to-end run on llhttp and lighttpd |
| 5–6 | diffuzz + strict backend + oracle; verifier v1; pick the core Tier B target | at least one ground-truth C2/C3 found on a vulnerable commit |
| 7–8 | recon module; adapter for the core Tier B target | E1 and E3 on Tier A + the core Tier B target |
| 9–10 | E2 and E4 with baselines; iterate on failures | results with ≥ 3 trials per configuration |
| 11–12 | write-up, registry PR; stretch goals (§11) only if the core is done | write-up published, PR opened with evidence |

The core deliverable is C1–C3 on llhttp, lighttpd and one Tier B target,
with E1–E4. If a phase slips, stretch goals are dropped first, then the
recon module (the CRS works without it and E4 measures what it adds); the
oracle, the verifier and E1–E3 are not cut.

## 13. Risks

| Risk | Mitigation |
|---|---|
| A target cannot run as a reverse proxy from its OSS-Fuzz build | Adapter builds the server separately from the same source; otherwise degrade to class 1 + recon (§5.1) |
| Oracle noise (benign differences flagged) | FP rules in §4.2 with measured hit rates; verifier replays 3/3 |
| Python fuzzer too slow | Profile first; move the mutator to a compiled helper only if needed |
| Ground-truth CVEs not reproducible | Drop and document; the list is frozen with reasons before the runs |
| Machine too small for Tier B | Reduced compose; cloud VM runbook |
| LLM cost | `llm_budget` per run, recon is optional in ablations, and the core oracle uses no LLM |
| #479 changes its script contract or is not merged | `reproduce.sh` follows the merged contract; until then it also runs standalone, so reports do not depend on #479 |
| Scope too large for 12 weeks | Core and stretch split in §4.1, §6.2, §7.3 and §12; stretch goals are cut first |

## 14. Open questions

- Final name of the CRS.
- Which baseline agent runs within the development budget (E2).
- Whether the non-crash reproduction format (§9.2) should live in libCRS or
  only in docs.
- Whether OSS-CRS should model multi-binary topologies (proxy + backend)
  natively, or keep them inside one CRS container as here.
- Which existing datasets to evaluate on besides §7.2, as the program asks:
  a benchmark the OSS-CRS maintainers use, if one covers HTTP projects, or
  OSS-Fuzz issues on the Tier A and B projects.
