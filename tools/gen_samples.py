"""Write synthetic sample data: samples/rules.json, samples/drop/, samples/expected.json.

Run: python tools/gen_samples.py
     python tools/gen_samples.py --v2   (only samples/drop_v2/, rules_v2.json, expected_v2.json)
All data is synthetic. The random seed is 2026, so the output is the same each time.
"""
import hashlib
import json
import random
import shutil
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SAMPLES = ROOT / "samples"
DROP = SAMPLES / "drop"
rng = random.Random(2026)

RULES = {
    "name_pattern": r"^[A-Z]{2,4}[0-9]{2}_[0-9]{8}T[0-9]{6}Z_[0-9]{4}\.(csv|json|xml)$",
    "max_bytes": 1048576,
    "max_age_days": 7,
    "max_future_minutes": 5,
    "csv": {
        "columns": [
            {"name": "ts", "type": "datetime"},
            {"name": "temp_c", "type": "float"},
            {"name": "count", "type": "int"},
            {"name": "state", "type": "string"},
        ],
        "min_rows": 1,
    },
    "json": {
        "fields": [
            {"name": "machine", "type": "string"},
            {"name": "ts", "type": "datetime"},
            {"name": "value", "type": "float"},
        ]
    },
    "xml": {
        "root": "Report",
        "fields": [{"name": "Machine", "type": "string"}, {"name": "Value", "type": "float"}],
    },
}

CSV_HEADER = "ts,temp_c,count,state\n"
STATES = ["run", "idle", "setup"]
files = {}  # file name -> bytes


def name(machine, when, seq, ext="csv"):
    return f"{machine}_{when.strftime('%Y%m%dT%H%M%SZ')}_{seq:04d}.{ext}"


def iso(when):
    return when.strftime("%Y-%m-%dT%H:%M:%SZ")


def csv_rows(when, n):
    rows = []
    for i in range(n):
        t = when + timedelta(minutes=i)
        rows.append(f"{iso(t)},{rng.uniform(18, 95):.1f},{rng.randint(0, 40)},{rng.choice(STATES)}\n")
    return "".join(rows)


def csv_body(when, n=4, header=CSV_HEADER):
    return (header + csv_rows(when, n)).encode()


def json_body(machine, when, value=None, drop=None):
    obj = {"machine": machine, "ts": iso(when), "value": round(rng.uniform(1, 500), 2)}
    if value is not None:
        obj["value"] = value
    if drop:
        del obj[drop]
    return (json.dumps(obj, indent=2) + "\n").encode()


def xml_body(machine, when, value=None, root="Report", drop=None):
    val = f"{rng.uniform(1, 500):.2f}" if value is None else value
    parts = [f"  <Machine>{machine}</Machine>\n", f"  <Value>{val}</Value>\n", f"  <Stamp>{iso(when)}</Stamp>\n"]
    if drop:
        parts = [p for p in parts if f"<{drop}>" not in p]
    return (f'<?xml version="1.0" encoding="UTF-8"?>\n<{root}>\n' + "".join(parts) + f"</{root}>\n").encode()


def day(d, h, m=0):
    return datetime(2026, 11, d, h, m, 0, tzinfo=timezone.utc)


def write_v2():
    """Write samples/drop_v2/, samples/rules_v2.json and samples/expected_v2.json.

    The files show the Round 1 features: byte order mark, Latin-1 and
    windows-1252 XML, and sub-folders (scan with --recursive). No random values.
    """
    drop = SAMPLES / "drop_v2"
    rules = json.loads(json.dumps(RULES))  # deep copy
    rules["allow_bom"] = True
    rules["xml"]["encodings"] = ["ISO-8859-1", "windows-1252"]
    bom = b"\xef\xbb\xbf"

    def fixed_csv(when):
        return (CSV_HEADER + f"{iso(when)},21.5,3,run\n{iso(when + timedelta(minutes=1))},22.0,4,idle\n").encode()

    def xml8(enc, machine, note):
        head = f'<?xml version="1.0" encoding="{enc}"?>\n<Report>\n  <Machine>{machine}</Machine>\n  <Value>12.50</Value>\n'
        return head.encode("ascii") + b"  <Note>" + note + b"</Note>\n</Report>\n"

    v2 = {
        name("LTH01", day(14, 8), 201): bom + fixed_csv(day(14, 8)),  # BOM: accepted with allow_bom
        name("MIL02", day(14, 9), 202, "json"): bom
        + (json.dumps({"machine": "MIL02", "ts": iso(day(14, 9)), "value": 7.25}) + "\n").encode(),  # BOM
        name("PRS03", day(14, 10), 203, "xml"): xml8("ISO-8859-1", "PRS03", b"caf\xe9 break"),  # Latin-1
        name("LTH01", day(14, 11), 204, "xml"): xml8("windows-1252", "LTH01", b"cost 5 \x80"),  # euro sign
        name("MIL02", day(14, 12), 205, "xml"): xml8("windows-1252", "MIL02", b"bad \x81 byte"),  # XML001
        name("PRS03", day(14, 13), 206, "xml"): xml8("KOI8-R", "PRS03", b"plain"),  # XML001: not in the list
        "line1/" + name("MIL02", day(14, 14), 207): fixed_csv(day(14, 14)),  # sub-folder: accepted
        "line2/" + name("LTH01", day(14, 15), 208): fixed_csv(day(14, 14)),  # DUP001 across folders
        ".archive/" + name("PRS03", day(14, 16), 209): b"",  # dot folder: not scanned
    }
    if drop.exists():
        shutil.rmtree(drop)
    for fname, body in v2.items():
        path = drop / fname
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(body)
    (SAMPLES / "rules_v2.json").write_text(json.dumps(rules, indent=1) + "\n", newline="\n")
    expected = {"rules": {"DUP001": 1, "XML001": 2}, "accepted": 5, "quarantined": 3}
    (SAMPLES / "expected_v2.json").write_text(json.dumps(expected, indent=1) + "\n", newline="\n")
    print(f"wrote {len(v2)} files to samples/drop_v2")


if "--v2" in sys.argv[1:]:
    write_v2()
    sys.exit(0)


# 12 good files: 6 csv, 3 json, 3 xml
good = [
    ("LTH01", "csv", day(10, 8)), ("LTH01", "csv", day(11, 8)), ("MIL02", "csv", day(12, 8)),
    ("MIL02", "csv", day(13, 8)), ("PRS03", "csv", day(13, 14)), ("PRS03", "csv", day(14, 8)),
    ("LTH01", "json", day(12, 9)), ("MIL02", "json", day(13, 9)), ("PRS03", "json", day(14, 9)),
    ("LTH01", "xml", day(12, 10)), ("MIL02", "xml", day(13, 10)), ("PRS03", "xml", day(14, 10)),
]
for seq, (machine, ext, when) in enumerate(good, start=1):
    if ext == "csv":
        body = csv_body(when)
    elif ext == "json":
        body = json_body(machine, when)
    else:
        body = xml_body(machine, when)
    files[name(machine, when, seq, ext)] = body

first_good = name("LTH01", day(10, 8), 1)


def plant(machine, when, seq, body, ext="csv"):
    files[name(machine, when, seq, ext)] = body


# 17 planted files, one rule each
plant("PRS03", day(14, 11), 101, b"")  # FILE001
big_rows = []
size = len(CSV_HEADER)
n = 0
while size < 1_100_000 - 100:  # build from valid rows, then pad the last row
    line = f"{iso(day(14, 12) + timedelta(seconds=n))},{rng.uniform(18, 95):.1f},{rng.randint(0, 40)},run\n"
    big_rows.append(line)
    size += len(line)
    n += 1
last_prefix = f"{iso(day(14, 12) + timedelta(seconds=n))},50.0,1,"
pad = 1_100_000 - size - len(last_prefix) - 1
big_rows.append(last_prefix + "x" * pad + "\n")
plant("PRS03", day(14, 12), 102, (CSV_HEADER + "".join(big_rows)).encode())  # FILE002
files["bad name.csv"] = csv_body(day(14, 13))  # NAME001
plant("LTH01", day(16, 8), 103, csv_body(day(16, 8)))  # NAME002
plant("MIL02", datetime(2026, 10, 1, 8, tzinfo=timezone.utc), 104, csv_body(datetime(2026, 10, 1, 8, tzinfo=timezone.utc)))  # NAME003
files[name("LTH01", day(10, 8), 2)] = files[first_good]  # DUP001: sorts after the original
plant("LTH01", day(14, 15), 105, csv_body(day(14, 15), header="ts,temp,count,state\n"))  # CSV001
bad_row = csv_rows(day(14, 16), 3) + f"{iso(day(14, 16, 30))},40.0,2\n"
plant("MIL02", day(14, 16), 106, (CSV_HEADER + bad_row).encode())  # CSV002
bad_cell = csv_rows(day(14, 17), 2) + f"{iso(day(14, 17, 30))},abc,2,run\n"
plant("MIL02", day(14, 17), 107, (CSV_HEADER + bad_cell).encode())  # CSV003
plant("PRS03", day(14, 18), 108, CSV_HEADER.encode())  # CSV004
plant("LTH01", day(14, 19), 109, json_body("LTH01", day(14, 19))[:-3], "json")  # JSON001: cut "\n}\n"
plant("MIL02", day(14, 20), 110, json_body("MIL02", day(14, 20), drop="value"), "json")  # JSON002
plant("PRS03", day(14, 21), 111, json_body("PRS03", day(14, 21), value="high"), "json")  # JSON003
plant("LTH01", day(14, 22), 112, xml_body("LTH01", day(14, 22)).replace(b"</Value>", b"", 1), "xml")  # XML001
plant("MIL02", day(14, 23), 113, xml_body("MIL02", day(14, 23), root="Data"), "xml")  # XML002
plant("PRS03", day(13, 23), 114, xml_body("PRS03", day(13, 23), drop="Value"), "xml")  # XML003
plant("LTH01", day(13, 22), 115, xml_body("LTH01", day(13, 22), value="n/a"), "xml")  # XML004

assert len(files) == 29, len(files)
hashes = [hashlib.sha256(b).hexdigest() for k, b in files.items() if b]
assert len(hashes) - len(set(hashes)) == 1, "exactly one duplicate expected"

if DROP.exists():
    shutil.rmtree(DROP)
DROP.mkdir(parents=True)
for fname, body in files.items():
    (DROP / fname).write_bytes(body)

(SAMPLES / "rules.json").write_text(json.dumps(RULES, indent=1) + "\n")
rule_ids = [
    "FILE001", "FILE002", "NAME001", "NAME002", "NAME003", "DUP001",
    "CSV001", "CSV002", "CSV003", "CSV004", "JSON001", "JSON002", "JSON003",
    "XML001", "XML002", "XML003", "XML004",
]
expected = {"rules": {r: 1 for r in rule_ids}, "accepted": 12, "quarantined": 17}
(SAMPLES / "expected.json").write_text(json.dumps(expected, indent=1) + "\n")
print(f"wrote {len(files)} files to {DROP}")
