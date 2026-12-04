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
```

Commands:

| Command | What it does |
| --- | --- |
| `scan --dir D --rules R.json [--now RFC3339] [--log PATH]` | One pass. Default log is `D/alerts.log`. Prints the summary. Exit 0 if no file was quarantined, 1 if at least one was, 2 on a usage or rules error. |
| `watch --dir D --rules R.json [--interval 5s]` | Repeats `scan` until interrupted. Exit 2 on a usage error only. |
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
| CSV001 | Header row differs from the rule column names (same names, same order). Stops the CSV checks. |
| CSV002 | A data row has a different column count than the header, or the CSV is malformed. |
| CSV003 | A cell fails its type. Only the first bad cell is reported, as `row N col NAME`. N counts data rows from 1. |
| CSV004 | Fewer than `min_rows` data rows. |
| JSON001 | Content is not valid JSON, or the top level is not an object. |
| JSON002 | A required field is missing. |
| JSON003 | A field has the wrong type, or a datetime string is not RFC 3339. |
| XML001 | Content is not well-formed. |
| XML002 | Root element name differs from `root`. |
| XML003 | A required child element is missing. |
| XML004 | Child element text fails its type. Nested text counts as the child text. |

Types: `string` (not empty), `int`, `float` (not NaN or Inf), `datetime` (RFC 3339). Zero for `max_bytes` or `max_age_days` turns that limit off. Negative limits are a rules error. See `samples/rules.json` for the rules file format.

Alert log line (JSON lines, one per failed rule; an accepted file writes one line with rule `""`):

```
{"time":"2026-11-15T00:00:00Z","file":"LTH01_20261116T080000Z_0103.csv","action":"quarantined","rule":"NAME002","message":"time in name is more than 5 minutes in the future"}
```

Each quarantined file gets `quarantine/<file>.reason.json` with the file name, SHA-256 and the list of failures. If a name is already taken, the tool appends `.1`, `.2` and so on.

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

## Tests

`go build ./...`, `go vet ./...` and `gofmt -l .` ran locally and passed. `go test` did not run on the build machine, because Windows blocked the test executables ("Access is denied"). `go test` runs only on CI (`.github/workflows/ci.yml`). The workflow passed on Linux and Windows: all four packages `ok`, race detector clean on Linux. Regenerate the sample data with `python tools/gen_samples.py` (seeded, standard library).

## Design notes

- Polling, not OS events. A poll loop behaves the same on every platform and on network shares.
- Stable-size check. A file is read only when its size and modification time are the same in two looks. `scan` waits 200 ms between the looks. `watch` compares with the previous poll, so a new file waits one interval. An unstable file is skipped and counted as skipped.
- Files are only moved, never deleted. The tool tries `os.Rename` first and copies then removes if the rename fails.
- Standard library only. `encoding/csv`, `encoding/json` and `encoding/xml` cover the checks, so there is no module to track or review.
- The rules file is the only source of schema. The tool does not guess from content.
- Files are processed in name order, so the first copy by name is the one DUP001 keeps.

## Limits

- No network share authentication, no OS file events, no XSD or JSON Schema engine, no email or webhook alerts, no Windows service.
- Only top-level files in the drop folder are read. The log file is skipped.
- A UTF-8 byte order mark at the start of a CSV file makes CSV001 fire. XML in a non-UTF-8 encoding fails with XML001.
- The rules file sets the limits. The tool checks files against the rules. It does not certify any process or record.

## References

- Go standard library: `encoding/csv`, `encoding/json`, `encoding/xml`, `crypto/sha256`, `regexp`.
- RFC 3339 (July 2002) for timestamps. RFC 4180 (October 2005) for CSV quoting.
- W3C XML 1.0, fifth edition (2008). The tool checks well-formedness only.

All data is synthetic.

## License

MIT. See [LICENSE](LICENSE).
