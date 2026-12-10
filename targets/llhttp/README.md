# llhttp adapter

`framer.c` parses a byte stream of HTTP/1.x requests with llhttp (strict,
default settings) and prints how it framed them as one JSON object: the
complete messages (method, target, headers, chunked trailers, body length),
the parse error with its offset, how many bytes llhttp consumed (less than
the input after an error or an upgrade/CONNECT request, whose remaining
bytes are tunnel data), and whether a limit truncated the record. It is the
smallest piece of the differential oracle in SPEC §5.2: the same stream fed
to two builds, or to two implementations, shows where they disagree.

`build_adapter.sh <out_dir>` builds it inside an OSS-Fuzz llhttp builder
after `compile`, against `$SRC/llhttp/build/libllhttp.a`, with the
sanitizer from `$SANITIZER` (address, undefined or memory). It builds
against llhttp v6.0.6 (2022) through the current main branch.

```sh
./framer stream.bin    # or: ./framer < stream.bin
```

## OSS-Fuzz harness input format

`fuzz_parser` reads a 4-byte prefix before the HTTP bytes: `data[0] % 3`
picks the parser type (1 = request), and the low bit of `data[0]`,
`data[1]` and `data[2]` turns on lenient headers, lenient chunked length
and lenient keep-alive. A stream is used as a strict request seed or PoV
for that harness by prepending `\x04\x00\x00\x00`.
