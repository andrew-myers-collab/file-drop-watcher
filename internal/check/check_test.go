package check

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"file-drop-watcher/internal/rules"
)

const testRulesJSON = `{"name_pattern":"^[A-Z]{2,4}[0-9]{2}_[0-9]{8}T[0-9]{6}Z_[0-9]{4}\\.(csv|json|xml)$",
"max_bytes":10,"max_age_days":7,"max_future_minutes":5,
"csv":{"columns":[{"name":"ts","type":"datetime"},{"name":"temp_c","type":"float"},{"name":"count","type":"int"},{"name":"state","type":"string"}],"min_rows":1},
"json":{"fields":[{"name":"machine","type":"string"},{"name":"ts","type":"datetime"},{"name":"value","type":"float"}]},
"xml":{"root":"Report","fields":[{"name":"Machine","type":"string"},{"name":"Value","type":"float"}]}}`

var now = time.Date(2026, 11, 15, 0, 0, 0, 0, time.UTC)

func testRules(t *testing.T) *rules.Rules {
	t.Helper()
	r, err := rules.Parse([]byte(testRulesJSON))
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// ids joins the rule IDs of failures with commas.
func ids(fs []Failure) string {
	var out []string
	for _, f := range fs {
		out = append(out, f.Rule)
	}
	return strings.Join(out, ",")
}

func messages(fs []Failure) string {
	var out []string
	for _, f := range fs {
		out = append(out, f.Message)
	}
	return strings.Join(out, " | ")
}

func TestValidType(t *testing.T) {
	tests := []struct {
		name, value, typ string
		ok               bool
	}{
		{"string ok", "run", "string", true},
		{"string empty", "", "string", false},
		{"string spaces", "   ", "string", false},
		{"int ok", "-42", "int", true},
		{"int float text", "1.5", "int", false},
		{"int text", "abc", "int", false},
		{"float ok", "20.5", "float", true},
		{"float exponent", "1e3", "float", true},
		{"float text", "abc", "float", false},
		{"float NaN", "NaN", "float", false},
		{"float Inf", "Inf", "float", false},
		{"float empty", "", "float", false},
		{"datetime ok", "2026-11-14T08:00:00Z", "datetime", true},
		{"datetime offset", "2026-11-14T08:00:00+02:00", "datetime", true},
		{"datetime no zone", "2026-11-14T08:00:00", "datetime", false},
		{"datetime space", "2026-11-14 08:00:00", "datetime", false},
		{"unknown type", "x", "decimal", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if err := ValidType(tt.value, tt.typ); (err == nil) != tt.ok {
				t.Errorf("ValidType(%q, %q) error = %v, want ok = %v", tt.value, tt.typ, err, tt.ok)
			}
		})
	}
}

func TestCheckName(t *testing.T) {
	tests := []struct {
		name   string
		file   string
		extOK  bool
		want   string
		inText string
	}{
		{"NAME001 pass", "LTH01_20261114T080000Z_0001.csv", true, "", ""},
		{"NAME001 fail", "bad name.csv", true, "NAME001", "pattern"},
		{"NAME001 bad extension", "LTH01_20261114T080000Z_0001.txt", false, "NAME001", "pattern"},
		{"NAME001 bad time", "LTH01_20261340T080000Z_0001.csv", true, "NAME001", "valid UTC time"},
		{"NAME002 future day", "LTH01_20261116T080000Z_0001.csv", true, "NAME002", "future"},
		{"NAME003 old", "LTH01_20261001T080000Z_0001.csv", true, "NAME003", "days old"},
		{"exactly 5 minutes ahead passes", "LTH01_20261115T000500Z_0001.csv", true, "", ""},
		{"5 minutes 1 second ahead fails", "LTH01_20261115T000501Z_0001.csv", true, "NAME002", "future"},
		{"exactly 7 days old passes", "LTH01_20261108T000000Z_0001.csv", true, "", ""},
		{"7 days 1 second old fails", "LTH01_20261107T235959Z_0001.csv", true, "NAME003", "days old"},
	}
	r := testRules(t)
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := checkName(r, tt.file, now, tt.extOK)
			if ids(got) != tt.want {
				t.Fatalf("rules = %q, want %q (%s)", ids(got), tt.want, messages(got))
			}
			if !strings.Contains(messages(got), tt.inText) {
				t.Errorf("message %q lacks %q", messages(got), tt.inText)
			}
		})
	}
}

func writeFile(t *testing.T, name string, data []byte) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, data, 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestFileRules(t *testing.T) {
	const good = "LTH01_20261114T080000Z_0001.csv"
	tests := []struct {
		name string
		file string
		data string
		want string
	}{
		{"FILE001 empty", good, "", "FILE001"},
		{"FILE002 at max bytes is allowed", good, "0123456789", "CSV001"},
		{"FILE002 at max plus one", good, "0123456789A", "FILE002"},
		{"FILE003 extension", "LTH01_20261114T080000Z_0001.txt", "x", "FILE003,NAME001"},
		{"FILE and NAME together", "bad name.csv", "", "FILE001,NAME001"},
		{"content rules skipped after FILE rule", good, "{{not csv at all", "FILE002"},
	}
	r := testRules(t)
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			res, err := File(r, writeFile(t, tt.file, []byte(tt.data)), now, nil)
			if err != nil {
				t.Fatal(err)
			}
			if ids(res.Failures) != tt.want {
				t.Errorf("rules = %q, want %q (%s)", ids(res.Failures), tt.want, messages(res.Failures))
			}
			if len(res.SHA256) != 64 {
				t.Errorf("sha256 = %q, want 64 hex characters", res.SHA256)
			}
		})
	}
}

func TestFileDuplicate(t *testing.T) {
	r := testRules(t)
	r.MaxBytes = 0 // no size limit
	data := []byte("ts,temp_c,count,state\n2026-11-14T08:00:00Z,20.5,3,run\n")
	p := writeFile(t, "LTH01_20261114T080000Z_0001.csv", data)
	first, err := File(r, p, now, map[string]bool{})
	if err != nil || len(first.Failures) != 0 {
		t.Fatalf("first copy: %v %v", err, first.Failures)
	}
	seen := map[string]bool{first.SHA256: true}
	again, err := File(r, p, now, seen)
	if err != nil {
		t.Fatal(err)
	}
	if ids(again.Failures) != "DUP001" {
		t.Errorf("rules = %q, want DUP001", ids(again.Failures))
	}
	skipped, _ := File(r, p, now, nil)
	if len(skipped.Failures) != 0 {
		t.Errorf("nil seen map must skip DUP001, got %q", ids(skipped.Failures))
	}
}

func TestFileMissing(t *testing.T) {
	if _, err := File(testRules(t), filepath.Join(t.TempDir(), "none.csv"), now, nil); err == nil {
		t.Fatal("want an error for a missing file")
	}
}

func TestCheckCSV(t *testing.T) {
	const h = "ts,temp_c,count,state\n"
	const row = "2026-11-14T08:00:00Z,20.5,3,run\n"
	tests := []struct {
		name string
		in   string
		want string
		text string
	}{
		{"valid", h + row, "", ""},
		{"valid quoted comma", h + "2026-11-14T08:00:00Z,20.5,3,\"run, hot\"\n", "", ""},
		{"CSV001 wrong name", "ts,temp,count,state\n" + row, "CSV001", ""},
		{"CSV001 wrong order", "ts,temp_c,state,count\n" + row, "CSV001", ""},
		{"CSV001 no content", "", "CSV001", ""},
		{"CSV001 stops other checks", "ts,temp\n2026-11-14T08:00:00Z\n", "CSV001", ""},
		{"CSV002 short row", h + row + "2026-11-14T08:01:00Z,20.5,3\n", "CSV002", "row 2 has 3 columns"},
		{"CSV002 malformed quote", h + "2026-11-14T08:00:00Z,20.5,3,\"run\n", "CSV002", "malformed"},
		{"CSV003 float", h + "2026-11-14T08:00:00Z,abc,3,run\n", "CSV003", "row 1 col temp_c"},
		{"CSV003 int", h + "2026-11-14T08:00:00Z,20.5,1.5,run\n", "CSV003", "col count"},
		{"CSV003 datetime", h + "2026-11-14 08:00:00,20.5,3,run\n", "CSV003", "col ts"},
		{"CSV003 empty string cell", h + "2026-11-14T08:00:00Z,20.5,3,\n", "CSV003", "col state"},
		{"CSV003 reports first bad cell", h + row + "bad,1,1,run\n2026-11-14T08:00:00Z,x,1,run\n", "CSV003", "row 2 col ts"},
		{"CSV004 header only", h, "CSV004", "0 data rows"},
		{"CSV002 and CSV003", h + "2026-11-14T08:01:00Z,20.5,3\n2026-11-14T08:00:00Z,abc,3,run\n", "CSV002,CSV003", ""},
	}
	r := testRules(t)
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := checkCSV([]byte(tt.in), r.CSV)
			if ids(got) != tt.want {
				t.Fatalf("rules = %q, want %q (%s)", ids(got), tt.want, messages(got))
			}
			if !strings.Contains(messages(got), tt.text) {
				t.Errorf("message %q lacks %q", messages(got), tt.text)
			}
		})
	}
}

func TestCheckJSON(t *testing.T) {
	const ok = `{"machine":"LTH01","ts":"2026-11-14T08:00:00Z","value":12.5}`
	tests := []struct {
		name  string
		in    string
		rules rules.JSON
		want  string
	}{
		{"valid", ok, testRules(t).JSON, ""},
		{"valid with extra field", `{"machine":"A","ts":"2026-11-14T08:00:00Z","value":1,"x":true}`, testRules(t).JSON, ""},
		{"JSON001 missing brace", `{"machine":"A","ts":"2026-11-14T08:00:00Z","value":1`, testRules(t).JSON, "JSON001"},
		{"JSON001 array top level", `[1,2]`, testRules(t).JSON, "JSON001"},
		{"JSON001 trailing data", ok + ` {}`, testRules(t).JSON, "JSON001"},
		{"JSON001 empty", ``, testRules(t).JSON, "JSON001"},
		{"JSON002 missing value", `{"machine":"A","ts":"2026-11-14T08:00:00Z"}`, testRules(t).JSON, "JSON002"},
		{"JSON003 string for float", `{"machine":"A","ts":"2026-11-14T08:00:00Z","value":"high"}`, testRules(t).JSON, "JSON003"},
		{"JSON003 number for string", `{"machine":5,"ts":"2026-11-14T08:00:00Z","value":1}`, testRules(t).JSON, "JSON003"},
		{"JSON003 bad datetime", `{"machine":"A","ts":"yesterday","value":1}`, testRules(t).JSON, "JSON003"},
		{"JSON003 null", `{"machine":"A","ts":"2026-11-14T08:00:00Z","value":null}`, testRules(t).JSON, "JSON003"},
		{"JSON002 and JSON003", `{"machine":7}`, testRules(t).JSON, "JSON002,JSON003"},
		{"int given 1.5", `{"n":1.5}`, rules.JSON{Fields: []rules.Field{{Name: "n", Type: "int"}}}, "JSON003"},
		{"int given 3", `{"n":3}`, rules.JSON{Fields: []rules.Field{{Name: "n", Type: "int"}}}, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := checkJSON([]byte(tt.in), tt.rules)
			if ids(got) != tt.want {
				t.Fatalf("rules = %q, want %q (%s)", ids(got), tt.want, messages(got))
			}
		})
	}
}

func TestCheckXML(t *testing.T) {
	xr := testRules(t).XML
	valueRule := rules.XML{Root: "Report", Fields: []rules.Field{{Name: "Value", Type: "float"}}}
	tests := []struct {
		name  string
		in    string
		rules rules.XML
		want  string
	}{
		{"valid", `<Report><Machine>LTH01</Machine><Value>12.5</Value></Report>`, xr, ""},
		{"valid with declaration and spaces", "<?xml version=\"1.0\"?>\n<Report>\n <Machine> A </Machine>\n <Value> 3 </Value>\n</Report>\n", xr, ""},
		{"XML001 unclosed tag", `<Report><Machine>A</Machine><Value>1.5</Report>`, xr, "XML001"},
		{"XML001 empty", ``, xr, "XML001"},
		{"XML001 two roots", `<Report></Report><Report></Report>`, xr, "XML001"},
		{"XML001 text outside root", `junk<Report></Report>`, xr, "XML001"},
		{"XML002 wrong root", `<Data><Machine>A</Machine><Value>1</Value></Data>`, xr, "XML002"},
		{"XML003 missing element", `<Report><Machine>A</Machine></Report>`, xr, "XML003"},
		{"XML004 bad float", `<Report><Machine>A</Machine><Value>n/a</Value></Report>`, xr, "XML004"},
		{"XML004 empty string element", `<Report><Machine/><Value>1</Value></Report>`, xr, "XML004"},
		{"nested text joins", `<Report><Value><a>1</a><b>2</b></Value></Report>`, valueRule, ""},
		{"nested text fails type", `<Report><Value><a>x</a></Value></Report>`, valueRule, "XML004"},
		{"grandchild name is not a child", `<Report><x><Value>1</Value></x></Report>`, valueRule, "XML003"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := checkXML([]byte(tt.in), tt.rules)
			if ids(got) != tt.want {
				t.Fatalf("rules = %q, want %q (%s)", ids(got), tt.want, messages(got))
			}
		})
	}
}
