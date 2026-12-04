"""Compare demo output with samples/expected.json.

Run: python tools/check_demo.py demo-output.txt
     python tools/check_demo.py --v2 demo-output-v2.txt   (compares with samples/expected_v2.json)
"""
import json
import re
import sys
from pathlib import Path

root = Path(__file__).resolve().parent.parent
args = sys.argv[1:]
expected_name = "expected_v2.json" if "--v2" in args else "expected.json"
args = [a for a in args if a != "--v2"]
expected = json.loads((root / "samples" / expected_name).read_text())
text = Path(args[0]).read_text()

m = re.search(r"scanned (\d+), accepted (\d+), quarantined (\d+), skipped (\d+)", text)
if not m:
    sys.exit("summary line not found")
scanned, accepted, quarantined, skipped = map(int, m.groups())
rules = {k: int(v) for k, v in re.findall(r"^([A-Z]+\d{3})\s+(\d+)$", text, re.M)}
code = re.search(r"exit code: (\d+)", text)

errors = []
if accepted != expected["accepted"]:
    errors.append(f"accepted {accepted}, expected {expected['accepted']}")
if quarantined != expected["quarantined"]:
    errors.append(f"quarantined {quarantined}, expected {expected['quarantined']}")
if scanned != accepted + quarantined or skipped != 0:
    errors.append(f"scanned {scanned}, skipped {skipped}")
if rules != expected["rules"]:
    errors.append(f"rule counts differ: {rules}")
if not code or int(code.group(1)) != 1:
    errors.append("exit code is not 1")
if errors:
    sys.exit("demo check failed: " + "; ".join(errors))
print("demo check passed")
