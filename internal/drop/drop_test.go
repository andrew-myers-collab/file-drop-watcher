package drop

import (
	"bufio"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"file-drop-watcher/internal/rules"
)

const rulesJSON = `{"name_pattern":"^[A-Z]{2,4}[0-9]{2}_[0-9]{8}T[0-9]{6}Z_[0-9]{4}\\.(csv|json|xml)$",
"max_bytes":1048576,"max_age_days":7,"max_future_minutes":5,
"csv":{"columns":[{"name":"ts","type":"datetime"},{"name":"temp_c","type":"float"},{"name":"count","type":"int"},{"name":"state","type":"string"}],"min_rows":1},
"json":{"fields":[{"name":"machine","type":"string"},{"name":"ts","type":"datetime"},{"name":"value","type":"float"}]},
"xml":{"root":"Report","fields":[{"name":"Machine","type":"string"},{"name":"Value","type":"float"}]}}`

const goodCSV = "ts,temp_c,count,state\n2026-11-14T08:00:00Z,20.5,3,run\n"

var now = time.Date(2026, 11, 15, 0, 0, 0, 0, time.UTC)

func noSleep(time.Duration) {}

func testRules(t *testing.T) *rules.Rules {
	t.Helper()
	r, err := rules.Parse([]byte(rulesJSON))
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func put(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func exists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

func scan(t *testing.T, dir string) Summary {
	t.Helper()
	sum, err := Scan(Options{Dir: dir, Rules: testRules(t), Now: now, Sleep: noSleep})
	if err != nil {
		t.Fatal(err)
	}
	return sum
}

func TestDuplicateKeepsFirstCopy(t *testing.T) {
	dir := t.TempDir()
	put(t, filepath.Join(dir, "LTH01_20261114T080000Z_0001.csv"), goodCSV)
	put(t, filepath.Join(dir, "LTH01_20261114T080000Z_0002.csv"), goodCSV)
	sum := scan(t, dir)
	if sum.Accepted != 1 || sum.Quarantined != 1 || sum.Rules["DUP001"] != 1 {
		t.Fatalf("summary = %+v", sum)
	}
	if !exists(filepath.Join(dir, "accepted", "LTH01_20261114T080000Z_0001.csv")) {
		t.Error("first copy must be in accepted/")
	}
	if !exists(filepath.Join(dir, "quarantine", "LTH01_20261114T080000Z_0002.csv")) {
		t.Error("second copy must be in quarantine/")
	}
}

func TestDuplicateOfAcceptedFile(t *testing.T) {
	dir := t.TempDir()
	put(t, filepath.Join(dir, "accepted", "LTH01_20261113T080000Z_0001.csv"), goodCSV)
	put(t, filepath.Join(dir, "LTH01_20261114T080000Z_0002.csv"), goodCSV)
	sum := scan(t, dir)
	if sum.Quarantined != 1 || sum.Rules["DUP001"] != 1 {
		t.Fatalf("summary = %+v", sum)
	}
}

func TestQuarantineWritesSidecar(t *testing.T) {
	dir := t.TempDir()
	name := "LTH01_20261114T080000Z_0001.csv"
	put(t, filepath.Join(dir, name), "ts,temp,count,state\n")
	scan(t, dir)
	if exists(filepath.Join(dir, name)) {
		t.Error("the file must leave the drop folder")
	}
	qpath := filepath.Join(dir, "quarantine", name)
	if !exists(qpath) {
		t.Fatal("the file must be in quarantine/")
	}
	data, err := os.ReadFile(qpath + ".reason.json")
	if err != nil {
		t.Fatal(err)
	}
	var sc struct {
		File     string `json:"file"`
		SHA256   string `json:"sha256"`
		Failures []struct {
			Rule    string `json:"rule"`
			Message string `json:"message"`
		} `json:"failures"`
	}
	if err := json.Unmarshal(data, &sc); err != nil {
		t.Fatal(err)
	}
	if sc.File != name || len(sc.SHA256) != 64 || len(sc.Failures) != 1 || sc.Failures[0].Rule != "CSV001" {
		t.Errorf("sidecar = %+v", sc)
	}
}

func TestQuarantineNameClash(t *testing.T) {
	dir := t.TempDir()
	name := "LTH01_20261114T080000Z_0001.csv"
	put(t, filepath.Join(dir, "quarantine", name), "old one")
	put(t, filepath.Join(dir, name), "")
	scan(t, dir)
	if !exists(filepath.Join(dir, "quarantine", name+".1")) {
		t.Fatal("want quarantine/<name>.1")
	}
	if !exists(filepath.Join(dir, "quarantine", name+".1.reason.json")) {
		t.Error("want a sidecar for the renamed file")
	}
	put(t, filepath.Join(dir, name), "")
	scan(t, dir)
	if !exists(filepath.Join(dir, "quarantine", name+".2")) {
		t.Fatal("want quarantine/<name>.2")
	}
	if got, _ := os.ReadFile(filepath.Join(dir, "quarantine", name)); string(got) != "old one" {
		t.Error("the earlier file must stay unchanged")
	}
}

func TestLogLineCount(t *testing.T) {
	dir := t.TempDir()
	put(t, filepath.Join(dir, "LTH01_20261114T080000Z_0001.csv"), goodCSV)
	// A bad name and a bad header give two failures for one file.
	put(t, filepath.Join(dir, "bad name.csv"), "ts,temp,count,state\n")
	scan(t, dir)
	f, err := os.Open(filepath.Join(dir, "alerts.log"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	counts := map[string]int{}
	sc := bufio.NewScanner(f)
	lines := 0
	for sc.Scan() {
		lines++
		var l map[string]string
		if err := json.Unmarshal(sc.Bytes(), &l); err != nil {
			t.Fatalf("log line %q is not JSON: %v", sc.Text(), err)
		}
		if l["time"] != "2026-11-15T00:00:00Z" {
			t.Errorf("time = %q", l["time"])
		}
		counts[l["action"]+":"+l["rule"]]++
	}
	if lines != 3 {
		t.Fatalf("log has %d lines, want 3", lines)
	}
	for _, key := range []string{"accepted:", "quarantined:CSV001", "quarantined:NAME001"} {
		if counts[key] != 1 {
			t.Errorf("log lacks one line for %q: %v", key, counts)
		}
	}
}

func TestSummaryCounts(t *testing.T) {
	dir := t.TempDir()
	put(t, filepath.Join(dir, "LTH01_20261114T080000Z_0001.csv"), goodCSV)
	put(t, filepath.Join(dir, "LTH01_20261114T090000Z_0002.csv"), "")
	put(t, filepath.Join(dir, "bad name.csv"), goodCSV)
	sum := scan(t, dir)
	if sum.Scanned != 3 || sum.Accepted != 1 || sum.Quarantined != 2 || sum.Skipped != 0 {
		t.Fatalf("summary = %+v", sum)
	}
	// The empty file gives FILE001. "bad name.csv" gives NAME001 and copies the first file (DUP001).
	want := "scanned 3, accepted 1, quarantined 2, skipped 0\n" +
		"DUP001   1\n" + "FILE001  1\n" + "NAME001  1\n"
	if got := sum.String(); got != want {
		t.Errorf("String() =\n%s\nwant\n%s", got, want)
	}
}

func TestExitCode(t *testing.T) {
	tests := []struct {
		name string
		sum  Summary
		want int
	}{
		{"nothing scanned", Summary{}, 0},
		{"all accepted", Summary{Scanned: 2, Accepted: 2}, 0},
		{"skipped only", Summary{Skipped: 3}, 0},
		{"one quarantined", Summary{Scanned: 2, Accepted: 1, Quarantined: 1}, 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := ExitCode(tt.sum); got != tt.want {
				t.Errorf("ExitCode = %d, want %d", got, tt.want)
			}
		})
	}
}

func TestUnstableFileSkipped(t *testing.T) {
	dir := t.TempDir()
	stable := filepath.Join(dir, "LTH01_20261114T080000Z_0001.csv")
	growing := filepath.Join(dir, "LTH01_20261114T090000Z_0002.csv")
	put(t, stable, goodCSV)
	put(t, growing, goodCSV)
	// The sleep hook grows one file between the two stats.
	grow := func(time.Duration) {
		f, err := os.OpenFile(growing, os.O_APPEND|os.O_WRONLY, 0)
		if err != nil {
			t.Error(err)
			return
		}
		f.WriteString("2026-11-14T08:05:00Z,21.5,4,run\n")
		f.Close()
	}
	sum, err := Scan(Options{Dir: dir, Rules: testRules(t), Now: now, Sleep: grow})
	if err != nil {
		t.Fatal(err)
	}
	if sum.Scanned != 1 || sum.Accepted != 1 || sum.Skipped != 1 {
		t.Fatalf("summary = %+v", sum)
	}
	if !exists(growing) {
		t.Error("the unstable file must stay in place")
	}
	if exists(stable) {
		t.Error("the stable file must be moved")
	}
}

func TestWatchModeNeedsTwoPolls(t *testing.T) {
	dir := t.TempDir()
	name := "LTH01_20261114T080000Z_0001.csv"
	put(t, filepath.Join(dir, name), goodCSV)
	prev := map[string]FileState{}
	opts := Options{Dir: dir, Rules: testRules(t), Now: now, Prev: prev}
	first, err := Scan(opts)
	if err != nil {
		t.Fatal(err)
	}
	if first.Scanned != 0 || first.Skipped != 1 || !exists(filepath.Join(dir, name)) {
		t.Fatalf("first poll = %+v", first)
	}
	second, err := Scan(opts)
	if err != nil {
		t.Fatal(err)
	}
	if second.Accepted != 1 || second.Skipped != 0 || len(prev) != 0 {
		t.Fatalf("second poll = %+v, prev = %v", second, prev)
	}
}

func TestLogFileIsNotScanned(t *testing.T) {
	dir := t.TempDir()
	put(t, filepath.Join(dir, "bad name.csv"), goodCSV)
	scan(t, dir)
	second := scan(t, dir)
	if second.Scanned != 0 || second.Skipped != 0 {
		t.Fatalf("second scan = %+v, the log file must not count", second)
	}
}

func TestScanBadDirectory(t *testing.T) {
	// A plain file used as the folder forces an error.
	file := filepath.Join(t.TempDir(), "plain.txt")
	put(t, file, "x")
	if _, err := Scan(Options{Dir: file, Rules: testRules(t), Now: now, Sleep: noSleep}); err == nil {
		t.Fatal("want an error when Dir is a file")
	}
}

// copyTree copies the files of one folder into another.
func copyTree(t *testing.T, from, to string) {
	t.Helper()
	entries, err := os.ReadDir(from)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		data, err := os.ReadFile(filepath.Join(from, e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(to, e.Name()), data, 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

func TestSamplesEndToEnd(t *testing.T) {
	samples := filepath.Join("..", "..", "samples")
	r, err := rules.Load(filepath.Join(samples, "rules.json"))
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(samples, "expected.json"))
	if err != nil {
		t.Fatal(err)
	}
	var want struct {
		Rules       map[string]int `json:"rules"`
		Accepted    int            `json:"accepted"`
		Quarantined int            `json:"quarantined"`
	}
	if err := json.Unmarshal(raw, &want); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(t.TempDir(), "drop")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	copyTree(t, filepath.Join(samples, "drop"), dir)

	sampleNow := time.Date(2026, 11, 15, 0, 0, 0, 0, time.UTC)
	sum, err := Scan(Options{Dir: dir, Rules: r, Now: sampleNow, Sleep: noSleep})
	if err != nil {
		t.Fatal(err)
	}
	if sum.Accepted != want.Accepted || sum.Quarantined != want.Quarantined {
		t.Errorf("accepted %d quarantined %d, want %d and %d", sum.Accepted, sum.Quarantined, want.Accepted, want.Quarantined)
	}
	if sum.Scanned != want.Accepted+want.Quarantined || sum.Skipped != 0 {
		t.Errorf("scanned %d skipped %d", sum.Scanned, sum.Skipped)
	}
	if len(sum.Rules) != len(want.Rules) {
		t.Errorf("rule counts = %v, want %v", sum.Rules, want.Rules)
	}
	for id, n := range want.Rules {
		if sum.Rules[id] != n {
			t.Errorf("rule %s = %d, want %d", id, sum.Rules[id], n)
		}
	}
	if ExitCode(sum) != 1 {
		t.Errorf("exit code = %d, want 1", ExitCode(sum))
	}
	if !strings.HasPrefix(sum.String(), "scanned 29, accepted 12, quarantined 17, skipped 0\n") {
		t.Errorf("summary line = %q", strings.SplitN(sum.String(), "\n", 2)[0])
	}
}
