# file-drop-watcher

[![ci](https://github.com/andrew-myers-collab/file-drop-watcher/actions/workflows/ci.yml/badge.svg)](https://github.com/andrew-myers-collab/file-drop-watcher/actions/workflows/ci.yml)

Machines write output files (CSV, JSON, XML) into shared folders, and one bad file can break a downstream load. `file-drop-watcher` polls a folder, checks each file name and content against a rules file, moves good files to `accepted/`, moves bad files to `quarantine/` with a reason file, and writes one alert line per problem. It uses only the Go standard library.

## Quick start

Needs Go 1.22 or later.

```
go run ./cmd/file-drop-watcher scan --dir samples/drop --rules samples/rules.json --now 2026-11-15T00:00:00Z
```

That command moves the sample files. To keep `samples/drop` unchanged, run the demo instead. It scans a temporary copy:

```
sh tools/demo.sh        # or: make demo
sh tools/demo.sh --v2   # Round 1 features: BOM, Latin-1 and windows-1252 XML, sub-folders
```

Commands:

| Command | What it does |
| --- | --- |
| `scan --dir D --rules R.json [--now RFC3339] [--log PATH] [--recursive] [--webhook URL] [--webhook-timeout 5s]` | One pass. Default log is `D/alerts.log`. Prints the summary. Exit 0 if no file was quarantined, 1 if at least one was, 2 on a usage or rules error. |
| `watch --dir D --rules R.json [--interval 5s] [--recursive] [--webhook URL] [--webhook-timeout 5s]` | Repeats `scan` until interrupted. Exit 2 on a usage error only. |
| `check --rules R.json FILE` | Prints `OK` or one `ID message` line per failure. Moves nothing. Exit 0, 1 or 2 as for `scan`. |
| `version` | Prints `file-drop-watcher 0.1.0`. |

`check` uses the system clock for the name-time rules and does not test DUP001, because it reads nothing outside the target file.

## Rules

The tool runs every check on a file and reports every failure. FILE rules stop the content checks. A file shows at most one failure per rule ID. Output is sorted by file, then rule ID.

| ID | Fires when |
| --- | --- |
| FILE001 | File size is 0 bytes. |
| FILE002 | File size is more than `max_bytes`. |
| FILE003 | Extension is not csv, json or xml. NAME001 also fires. |
| NAME001 | Base name does not match `name_pattern`, or the time in the name is not a real date. |
| NAME002 | Time in the name is more than `max_future_minutes` after the current time. |
| NAME003 | Time in the name is more than `max_age_days` before the current time. |
| DUP001 | Content hash (SHA-256) equals a file already in `accepted/` or seen earlier in this pass. The first copy is kept. |
| CSV001 | Header row differs from the rule column names (same names, same order). Stops the CSV checks. A UTF-8 byte order mark makes this rule fire unless `allow_bom` is true. |
| CSV002 | A data row has a different column count than the header, or the CSV is malformed. |
| CSV003 | A cell fails its type. Only the first bad cell is reported, as `row N col NAME`. N counts data rows from 1. |
| CSV004 | Fewer than `min_rows` data rows. |
| JSON001 | Content is not valid JSON, or the top level is not an object. |
| JSON002 | A required field is missing. |
| JSON003 | A field has the wrong type, or a datetime string is not RFC 3339. |
| XML001 | Content is not well-formed, or the declared encoding is not UTF-8 and not in `xml.encodings` (`unsupported encoding <name>`), or a windows-1252 file holds an undefined byte (`undefined byte 0x81`). |
| XML002 | Root element name differs from `root`. |
| XML003 | A required child element is missing. |
| XML004 | Child element text fails its type. Nested text counts as the child text. |

Types: `string` (not empty), `int`, `float` (not NaN or Inf), `datetime` (RFC 3339). Zero for `max_bytes` or `max_age_days` turns that limit off. Negative limits are a rules error. See `samples/rules.json` for the rules file format.

Optional rules-file keys. Without them, the tool works as before. See `samples/rules_v2.json`.

| Key | Default | Effect |
| --- | --- | --- |
| `allow_bom` (top level) | `false` | Removes one leading UTF-8 byte order mark (`EF BB BF`) before the CSV, JSON and XML checks. The SHA-256 for DUP001 and the reason file still use the raw bytes. |
| `xml.encodings` | `[]` | Encodings an XML file may declare in addition to UTF-8. Allowed names: `ISO-8859-1` and `windows-1252`, compared without case. Any other name is a rules error. |

Alert log line (JSON lines, one per failed rule; an accepted file writes one line with rule `""`):

```
{"time":"2026-11-15T00:00:00Z","file":"LTH01_20261116T080000Z_0103.csv","action":"quarantined","rule":"NAME002","message":"time in name is more than 5 minutes in the future"}
```

Each quarantined file gets `quarantine/<file>.reason.json` with the file name, SHA-256 and the list of failures. If a name is already taken, the tool appends `.1`, `.2` and so on.

### Byte order mark

Some programs start a UTF-8 file with a byte order mark. With `"allow_bom": true`, the tool removes one mark before the content checks. Without the key, CSV001 (CSV) or JSON001 (JSON) fires as before. The hash is always taken from the raw bytes, so a file with a mark and the same file without it are not duplicates.

### XML in ISO-8859-1 and windows-1252

With `"xml": {"encodings": ["ISO-8859-1", "windows-1252"]}`, an XML file may declare one of these encodings. ISO-8859-1 maps each byte to the same code point. windows-1252 uses a table of 32 entries for the bytes 0x80 to 0x9F, from the Unicode mapping file `CP1252.TXT` (for example, 0x80 is U+20AC). The 5 bytes with no character (0x81, 0x8D, 0x8F, 0x90, 0x9D) give XML001 `undefined byte 0x..`. A declared encoding that is not in the list gives XML001 `unsupported encoding <name>`. With an empty list, the old XML001 message stays.

### Sub-folders (`--recursive`)

With `--recursive`, `scan` and `watch` walk all sub-folders in lexical order. They skip `accepted/` and `quarantine/` at the top of `--dir`, every folder whose name starts with `.`, and symbolic links (files and folders). The `file` field in the log and in the reason file is the path relative to `--dir` with `/` separators, for example `line1/MIL02_20261114T140000Z_0207.csv`. A moved file keeps its sub-folder: `accepted/line1/...` or `quarantine/line1/...`. DUP001 compares files across all folders, including the sub-folders of `accepted/`. The name rules test only the base name. Without the flag, sub-folders are ignored as before.

### Webhook alert (`--webhook`)

With `--webhook URL`, `scan` and `watch` send one HTTP POST after each pass that quarantines at least one file. A pass with no quarantined file sends nothing. Only `http` and `https` URLs are accepted; any other URL exits 2. `--webhook-timeout` (default `5s`) limits the request. The body is JSON with `Content-Type: application/json`:

```
{"time":"2026-11-15T00:00:00Z","dir":"drop","scanned":2,"accepted":1,"quarantined":1,"skipped":0,"failures":[{"file":"LTH01_20261114T090000Z_0002.csv","rule":"FILE001","message":"file is empty (0 bytes)"}]}
```

When the environment variable `FDW_WEBHOOK_SECRET` is set, the request also has the header `X-Signature-256: sha256=<hex HMAC-SHA256 of the body with the secret as key>`. The receiver can compute the same value to make sure that the body came from this tool. A transport error, a timeout or a non-2xx answer prints `webhook: <reason>` to stderr and writes a log line with action `webhook-failed` (rule and file empty). A webhook failure never changes the exit code. Example receiver URL for docs: `https://example.invalid/hooks/drop`.

## Sample output

Captured from the GitHub Actions workflow (Linux job, `sh tools/demo.sh`). The build machine blocks execution of freshly compiled Go programs, so the demo and `go test` run on CI. The demo check on CI compares this output with `samples/expected.json`.

```
scanned 29, accepted 12, quarantined 17, skipped 0
CSV001   1
CSV002   1
CSV003   1
CSV004   1
DUP001   1
FILE001  1
FILE002  1
JSON001  1
JSON002  1
JSON003  1
NAME001  1
NAME002  1
NAME003  1
XML001   1
XML002   1
XML003   1
XML004   1
exit code: 1
```

`sh tools/demo.sh --v2` scans `samples/drop_v2` with `samples/rules_v2.json` and `--recursive`. It has a CSV and a JSON file with a byte order mark, an ISO-8859-1 XML file, a windows-1252 XML file with a euro sign, a windows-1252 XML file with the undefined byte 0x81, an XML file in `KOI8-R` (not in the list), two copies of one CSV in `line1/` and `line2/`, and an empty file in `.archive/` that is not scanned. The expected result (`samples/expected_v2.json`) is `scanned 8, accepted 5, quarantined 3, skipped 0` with `DUP001 1` and `XML001 2`, exit code 1. CI checks it with `python tools/check_demo.py --v2`. There is no demo line for the webhook, because it needs a receiver; the tests use `httptest`.

## Tests

`go build ./...`, `go vet ./...` and `gofmt -l .` ran locally and passed. `go test` did not run on the build machine, because Windows blocked the test executables ("Access is denied"). `go test` runs only on CI (`.github/workflows/ci.yml`). The workflow passed on Linux and Windows: all four packages `ok`, race detector clean on Linux. Regenerate the sample data with `python tools/gen_samples.py` (seeded, standard library), and the Round 1 samples with `python tools/gen_samples.py --v2`. The Round 1 tests are in the `*_v2_test.go` files.

## Design notes

- Polling, not OS events. A poll loop behaves the same on every platform and on network shares.
- Stable-size check. A file is read only when its size and modification time are the same in two looks. `scan` waits 200 ms between the looks. `watch` compares with the previous poll, so a new file waits one interval. An unstable file is skipped and counted as skipped.
- Files are only moved, never deleted. The tool tries `os.Rename` first and copies then removes if the rename fails.
- Standard library only. `encoding/csv`, `encoding/json` and `encoding/xml` cover the checks, so there is no module to track or review.
- The rules file is the only source of schema. The tool does not guess from content.
- Files are processed in name order, so the first copy by name is the one DUP001 keeps.

## Limits

- No network share authentication, no OS file events, no XSD or JSON Schema engine, no email alerts, no Windows service.
- Without `--recursive`, only top-level files in the drop folder are read. The log file is always skipped.
- XML encodings other than UTF-8, ISO-8859-1 and windows-1252 fail with XML001. CSV and JSON files must be UTF-8.
- The webhook sends one try per pass, with no retry queue. A failed alert is in the log only.
- The rules file sets the limits. The tool checks files against the rules. It does not certify any process or record.

## References

- Go standard library: `encoding/csv`, `encoding/json`, `encoding/xml`, `crypto/sha256`, `regexp`.
- RFC 3339 (July 2002) for timestamps. RFC 4180 (October 2005) for CSV quoting.
- W3C XML 1.0, fifth edition (2008). The tool checks well-formedness only.

All data is synthetic.

## License

MIT. See [LICENSE](LICENSE).
