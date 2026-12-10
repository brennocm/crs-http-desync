# E2E baseline: crs-libfuzzer on llhttp (2026-12-10)

First end-to-end run of OSS-CRS on this machine. It validates the three phases,
the resource limits planned in SPEC §6.3, and gives the class-1 baseline for the
Tier A target llhttp.

## Setup

| Item | Value |
|---|---|
| OSS-CRS | `ossf/oss-crs` @ `39592dc` |
| OSS-Fuzz | `google/oss-fuzz` @ `0fe414f` (2026-12-09), project `llhttp` |
| Target | llhttp `063632a` (2026-12-07; `main` HEAD shallow-cloned by the OSS-Fuzz Dockerfile, read back from the builder image), sanitizer `address` |
| CRS | `crs-libfuzzer` from the registry (`Team-Atlanta/crs-libfuzzer` @ `dd60bdb`, 2026-07-30) |
| Harness | `fuzz_parser` |
| Host | 4 CPUs, ~16 GB for Docker (Docker Desktop, WSL2 backend), Docker 29.2.1 |
| Compose | [`compose.yaml`](compose.yaml): infra on core `0` with 2G, CRS on cores `1-3` with 8G |
| Campaign | `--timeout 900` (15 min), no seed corpus, no LLM |

## Results

| Phase | Result | Wall time | Log |
|---|---|---|---|
| prepare | exit 0 | 15m07s (first run, includes base image pulls) | [01-prepare.txt](01-prepare.txt) |
| build-target | exit 0 | 6m22s | [02-build-target.txt](02-build-target.txt) |
| run | ended by the campaign timeout (exit 124, "Timed out") | 13m45s total | [03-run.txt](03-run.txt) |

Artifacts (from `oss-crs artifacts`, [04-artifacts.json](04-artifacts.json) and [meta.json](meta.json)):

| PoVs | Seeds | Bug candidates | Reports | Patches | LLM cost |
|---|---|---|---|---|---|
| 0 | 896 | 0 | 0 | 0 | $0 |

Fuzzer ([fuzzer-stderr.txt](fuzzer-stderr.txt)): libFuzzer `-fork=3`, about 286M executions at
~100–200k exec/s, no crash, OOM or timeout. Edge coverage grew fast and then flattened:

| Time | Edges covered (of 3572 instrumented) |
|---|---|
| 27 s | 625 |
| 82 s | 720 |
| 175 s | 781 |
| 436 s | 786 |
| 722 s → end | 790 |

## Resource limits (SPEC §6.3)

From [03-run-docker-stats.txt](03-run-docker-stats.txt), sampled every minute (14 samples):

- Fuzzer container pinned to `cpuset=1-3`, memory limit 8 GiB. It used ~265% CPU (all 3 cores)
  and ~300 MiB of memory.
- Infrastructure sidecars (builder, runner, exchange) pinned to `cpuset=0`, 2 GiB each, together
  ~135 MiB and under 2% CPU.
- The limits were applied as configured, and the reduced compose fits the machine with a large
  memory margin.

## What this tells the design

- The development machine can run a Tier A target through all three phases. Phase times
  (prepare ~15 min the first time, build ~6 min) set the iteration cost for the CRS.
- Byte-level coverage-guided fuzzing of llhttp flattens after about 3 minutes at 790 edges and
  found nothing in 15 minutes. This is the class-1 baseline that E2 compares against, and it is
  consistent with SPEC §1: a fuzzer without an HTTP grammar or a differential oracle stops
  making progress early on this parser, and it cannot see framing bugs at all.
- One run, one target, 15 minutes: this is a smoke test and a baseline point, not a result.
  E2 uses at least 3 trials and longer campaigns.

## Notes

- `oss-crs artifacts` without `--run-id` opens an interactive prompt and fails with `EOFError`
  when there is no terminal. Passing `--run-id` and `--build-id` works.
- The run ends with exit 124 and "Error (Run CRSs!): Timed out" when `--timeout` expires. For a
  time-boxed campaign this is the expected end.
- Local paths in the logs were replaced with `<lab>/` and `~/`.
- To rerun on the same llhttp commit instead of whatever `main` is at prepare time, pass
  `--target-source-path <llhttp checkout at 063632a>` to `build-target` and `run`.

## Reproduce

```bash
uv run oss-crs prepare      --compose-file compose.yaml
uv run oss-crs build-target --compose-file compose.yaml --fuzz-proj-path <oss-fuzz>/projects/llhttp
uv run oss-crs run          --compose-file compose.yaml --fuzz-proj-path <oss-fuzz>/projects/llhttp \
                            --target-harness fuzz_parser --timeout 900
uv run oss-crs artifacts    --compose-file compose.yaml --fuzz-proj-path <oss-fuzz>/projects/llhttp \
                            --target-harness fuzz_parser --run-id <run_id> --build-id <build_id>
```
