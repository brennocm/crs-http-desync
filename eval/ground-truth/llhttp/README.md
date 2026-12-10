# llhttp ground truth reproduction

For each llhttp entry with status `reproduced` in `../../ground_truth.yaml`,
`repro.sh` builds llhttp at the fix commit's parent (`vuln-*`), at the fix
commit (`fixed-*`) and at the clone's HEAD, with the OSS-Fuzz toolchain and
ASan, then runs `targets/llhttp/framer` on the trigger in `streams/`.
`control.bin` (a Content-Length request followed by a chunked one) must be
framed identically by every build.

```sh
IMAGE=<llhttp OSS-Fuzz builder image> ./repro.sh <llhttp clone> [out_dir]
```

`IMAGE` needs clang and node, for example the image built by
`python3 infra/helper.py build_image llhttp` in oss-fuzz, or the builder
image OSS-CRS creates in `build-target`. The source is mounted read-only
and copied inside the container. `npm ci` needs network access during the
build.

## Results (2026-12-10, llhttp HEAD 063632a)

`out/results.json` holds every record; `out/raw.tsv` the framer output.

| Case | CVE | Vulnerable commit | Fix commit | HEAD |
|---|---|---|---|---|
| GT-LLHTTP-01 | CVE-2022-32214 | `75b4512`: 2 requests, the second is `GET /admin` | `4b9b57d`: `HPE_CR_EXPECTED` @42 | `HPE_CR_EXPECTED` @41 |
| GT-LLHTTP-02 | CVE-2022-32213 | `75b4512`: 1 request, chunked body of 5 bytes | `4b9b57d`: `HPE_INVALID_TRANSFER_ENCODING` @104 | same |
| GT-LLHTTP-03 | CVE-2023-30589 | `b5f822a`: 1 request, `Transfer-Encoding` read as header `ransfer-Encoding`, body ignored | `7e18596`: `HPE_STRICT` @61 (the upstream test's offset) | same |
| GT-LLHTTP-04 | CVE-2024-27982 | `763a417`: 2 requests, `Content-Length` folded into `Foo` | `8f45024`: `HPE_INVALID_HEADER_TOKEN` @43 | same |
| control | - | 2 requests, bodies 5 and 3 | - | same on all builds |

In every case the fix commit itself changes the framing, so the trigger
isolates that fix and not a later change. Full run: about 3 minutes on 4
CPUs for 7 builds.
