package drop

import (
	"bufio"
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"file-drop-watcher/internal/rules"
)

func scanRecursive(t *testing.T, dir string) Summary {
	t.Helper()
	sum, err := Scan(Options{Dir: dir, Rules: testRules(t), Now: now, Sleep: noSleep, Recursive: true})
	if err != nil {
		t.Fatal(err)
	}
	return sum
}

// readLog returns the alert log lines as maps.
func readLog(t *testing.T, path string) []map[string]string {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var out []map[string]string
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		var l map[string]string
		if err := json.Unmarshal(sc.Bytes(), &l); err != nil {
			t.Fatalf("log line %q is not JSON: %v", sc.Text(), err)
		}
		out = append(out, l)
	}
	return out
}

func TestRecursiveMovesIntoSubfolder(t *testing.T) {
	dir := t.TempDir()
	good := "LTH01_20261114T080000Z_0001.csv"
	bad := "LTH01_20261114T090000Z_0002.csv"
	put(t, filepath.Join(dir, "a", "b", good), goodCSV)
	put(t, filepath.Join(dir, "a", "c", bad), "")
	sum := scanRecursive(t, dir)
	if sum.Scanned != 2 || sum.Accepted != 1 || sum.Quarantined != 1 {
		t.Fatalf("summary = %+v", sum)
	}
	if !exists(filepath.Join(dir, "accepted", "a", "b", good)) {
		t.Error("want accepted/a/b/<file>")
	}
	qpath := filepath.Join(dir, "quarantine", "a", "c", bad)
	if !exists(qpath) {
		t.Fatal("want quarantine/a/c/<file>")
	}
	data, err := os.ReadFile(qpath + ".reason.json")
	if err != nil {
		t.Fatal(err)
	}
	var sc struct {
		File string `json:"file"`
	}
	if err := json.Unmarshal(data, &sc); err != nil {
		t.Fatal(err)
	}
	if sc.File != "a/c/"+bad {
		t.Errorf("sidecar file = %q, want %q", sc.File, "a/c/"+bad)
	}
	files := map[string]bool{}
	for _, l := range readLog(t, filepath.Join(dir, "alerts.log")) {
		files[l["file"]] = true
	}
	if !files["a/b/"+good] || !files["a/c/"+bad] {
		t.Errorf("log file fields = %v, want paths relative to --dir with /", files)
	}
}

func TestRecursiveSkipsOutputAndDotFolders(t *testing.T) {
	dir := t.TempDir()
	put(t, filepath.Join(dir, "a", "LTH01_20261114T080000Z_0001.csv"), goodCSV)
	put(t, filepath.Join(dir, "quarantine", "LTH01_20261114T090000Z_0002.csv"), "")
	put(t, filepath.Join(dir, ".hidden", "LTH01_20261114T100000Z_0003.csv"), "")
	first := scanRecursive(t, dir)
	if first.Scanned != 1 || first.Accepted != 1 {
		t.Fatalf("first scan = %+v", first)
	}
	second := scanRecursive(t, dir)
	if second.Scanned != 0 || second.Skipped != 0 {
		t.Fatalf("second scan = %+v, accepted/ must not be scanned again", second)
	}
	if !exists(filepath.Join(dir, ".hidden", "LTH01_20261114T100000Z_0003.csv")) {
		t.Error("a file in a dot folder must stay in place")
	}
}

func TestRecursiveSkipsSymlinks(t *testing.T) {
	dir := t.TempDir()
	outside := t.TempDir()
	target := filepath.Join(outside, "LTH01_20261114T080000Z_0001.csv")
	put(t, target, goodCSV)
	if err := os.Symlink(target, filepath.Join(dir, "LTH01_20261114T090000Z_0002.csv")); err != nil {
		t.Skipf("symbolic links are not available: %v", err)
	}
	if err := os.Symlink(outside, filepath.Join(dir, "linked")); err != nil {
		t.Skipf("symbolic links are not available: %v", err)
	}
	sum := scanRecursive(t, dir)
	if sum.Scanned != 0 || sum.Skipped != 0 {
		t.Fatalf("summary = %+v, symbolic links must be skipped", sum)
	}
	if !exists(target) {
		t.Error("the link target must stay in place")
	}
}

func TestRecursiveDuplicateAcrossFolders(t *testing.T) {
	dir := t.TempDir()
	// The first by path order is a/, even though its base name sorts last.
	put(t, filepath.Join(dir, "a", "MIL02_20261114T080000Z_0001.csv"), goodCSV)
	put(t, filepath.Join(dir, "b", "LTH01_20261114T080000Z_0002.csv"), goodCSV)
	sum := scanRecursive(t, dir)
	if sum.Accepted != 1 || sum.Quarantined != 1 || sum.Rules["DUP001"] != 1 {
		t.Fatalf("summary = %+v", sum)
	}
	if !exists(filepath.Join(dir, "accepted", "a", "MIL02_20261114T080000Z_0001.csv")) {
		t.Error("the first copy by path must be in accepted/a/")
	}
	if !exists(filepath.Join(dir, "quarantine", "b", "LTH01_20261114T080000Z_0002.csv")) {
		t.Error("the second copy must be in quarantine/b/")
	}
	// A later pass also finds copies of files in accepted/ sub-folders.
	put(t, filepath.Join(dir, "c", "PRS03_20261114T080000Z_0003.csv"), goodCSV)
	if again := scanRecursive(t, dir); again.Rules["DUP001"] != 1 {
		t.Errorf("second pass = %+v, want DUP001", again)
	}
}

func TestNotRecursiveIgnoresSubfolder(t *testing.T) {
	dir := t.TempDir()
	sub := filepath.Join(dir, "a", "LTH01_20261114T080000Z_0001.csv")
	put(t, sub, goodCSV)
	sum := scan(t, dir)
	if sum.Scanned != 0 || sum.Skipped != 0 {
		t.Fatalf("summary = %+v, a sub-folder must be ignored without the flag", sum)
	}
	if !exists(sub) || exists(filepath.Join(dir, "accepted", "a")) {
		t.Error("the file must stay in its sub-folder")
	}
}

type hookCall struct {
	body        []byte
	contentType string
	signature   string
}

// hookServer records each POST and answers with status.
func hookServer(t *testing.T, status int) (*httptest.Server, chan hookCall) {
	t.Helper()
	calls := make(chan hookCall, 4)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		calls <- hookCall{body, r.Header.Get("Content-Type"), r.Header.Get("X-Signature-256")}
		w.WriteHeader(status)
	}))
	t.Cleanup(srv.Close)
	return srv, calls
}

func scanWithHook(t *testing.T, dir string, hook *Webhook, errw io.Writer) Summary {
	t.Helper()
	sum, err := Scan(Options{Dir: dir, Rules: testRules(t), Now: now, Sleep: noSleep, Webhook: hook, Errw: errw})
	if err != nil {
		t.Fatal(err)
	}
	return sum
}

func TestWebhookBody(t *testing.T) {
	srv, calls := hookServer(t, http.StatusNoContent)
	dir := t.TempDir()
	put(t, filepath.Join(dir, "LTH01_20261114T080000Z_0001.csv"), goodCSV)
	put(t, filepath.Join(dir, "LTH01_20261114T090000Z_0002.csv"), "")
	var errw bytes.Buffer
	scanWithHook(t, dir, &Webhook{URL: srv.URL, Timeout: time.Second}, &errw)
	if len(calls) != 1 {
		t.Fatalf("got %d POSTs, want 1", len(calls))
	}
	c := <-calls
	if c.contentType != "application/json" || c.signature != "" {
		t.Errorf("Content-Type = %q, X-Signature-256 = %q", c.contentType, c.signature)
	}
	var b struct {
		Time        string `json:"time"`
		Dir         string `json:"dir"`
		Scanned     int    `json:"scanned"`
		Accepted    int    `json:"accepted"`
		Quarantined int    `json:"quarantined"`
		Skipped     int    `json:"skipped"`
		Failures    []struct {
			File    string `json:"file"`
			Rule    string `json:"rule"`
			Message string `json:"message"`
		} `json:"failures"`
	}
	if err := json.Unmarshal(c.body, &b); err != nil {
		t.Fatalf("body %s: %v", c.body, err)
	}
	if b.Time != "2026-11-15T00:00:00Z" || b.Dir != dir || b.Scanned != 2 || b.Accepted != 1 || b.Quarantined != 1 || b.Skipped != 0 {
		t.Errorf("body = %+v", b)
	}
	if len(b.Failures) != 1 || b.Failures[0].File != "LTH01_20261114T090000Z_0002.csv" ||
		b.Failures[0].Rule != "FILE001" || b.Failures[0].Message != "file is empty (0 bytes)" {
		t.Errorf("failures = %+v", b.Failures)
	}
	if errw.Len() != 0 {
		t.Errorf("stderr = %q, want nothing", errw.String())
	}
}

func TestWebhookNotSentWhenNothingQuarantined(t *testing.T) {
	srv, calls := hookServer(t, http.StatusOK)
	dir := t.TempDir()
	put(t, filepath.Join(dir, "LTH01_20261114T080000Z_0001.csv"), goodCSV)
	sum := scanWithHook(t, dir, &Webhook{URL: srv.URL, Timeout: time.Second}, io.Discard)
	if sum.Accepted != 1 || len(calls) != 0 {
		t.Fatalf("summary = %+v, POSTs = %d, want 0", sum, len(calls))
	}
}

func TestWebhookSignature(t *testing.T) {
	srv, calls := hookServer(t, http.StatusOK)
	dir := t.TempDir()
	put(t, filepath.Join(dir, "bad name.csv"), goodCSV)
	const secret = "demo-secret-not-real"
	scanWithHook(t, dir, &Webhook{URL: srv.URL, Timeout: time.Second, Secret: secret}, io.Discard)
	if len(calls) != 1 {
		t.Fatalf("got %d POSTs, want 1", len(calls))
	}
	c := <-calls
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write(c.body)
	if want := "sha256=" + hex.EncodeToString(mac.Sum(nil)); c.signature != want {
		t.Errorf("X-Signature-256 = %q, want %q", c.signature, want)
	}
}

func TestWebhookTimeout(t *testing.T) {
	// The handler blocks for up to 300 ms, or until the client gives up.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.Copy(io.Discard, r.Body) // after the body, the server sees a closed connection
		select {
		case <-r.Context().Done():
		case <-time.After(300 * time.Millisecond):
		}
	}))
	t.Cleanup(srv.Close)
	dir := t.TempDir()
	put(t, filepath.Join(dir, "LTH01_20261114T080000Z_0001.csv"), "")
	var errw bytes.Buffer
	sum := scanWithHook(t, dir, &Webhook{URL: srv.URL, Timeout: 100 * time.Millisecond}, &errw)
	if ExitCode(sum) != 1 {
		t.Errorf("exit code = %d, want 1", ExitCode(sum))
	}
	if !strings.HasPrefix(errw.String(), "webhook: ") || strings.Contains(errw.String(), srv.URL) {
		t.Errorf("stderr = %q, want a webhook line without the URL", errw.String())
	}
	lines := readLog(t, filepath.Join(dir, "alerts.log"))
	last := lines[len(lines)-1]
	if len(lines) != 2 || last["action"] != "webhook-failed" || last["message"] == "" {
		t.Errorf("log = %v, want a webhook-failed line last", lines)
	}
}

// copyAll copies a folder tree, dot folders included.
func copyAll(t *testing.T, from, to string) {
	t.Helper()
	err := filepath.WalkDir(from, func(path string, e fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(from, path)
		if err != nil {
			return err
		}
		dst := filepath.Join(to, rel)
		if e.IsDir() {
			return os.MkdirAll(dst, 0o755)
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		return os.WriteFile(dst, data, 0o644)
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestSamplesV2EndToEnd(t *testing.T) {
	samples := filepath.Join("..", "..", "samples")
	r, err := rules.Load(filepath.Join(samples, "rules_v2.json"))
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(samples, "expected_v2.json"))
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
	dir := filepath.Join(t.TempDir(), "drop_v2")
	copyAll(t, filepath.Join(samples, "drop_v2"), dir)

	sum, err := Scan(Options{Dir: dir, Rules: r, Now: now, Sleep: noSleep, Recursive: true})
	if err != nil {
		t.Fatal(err)
	}
	if sum.Accepted != want.Accepted || sum.Quarantined != want.Quarantined || sum.Skipped != 0 {
		t.Errorf("summary = %+v, want accepted %d quarantined %d", sum, want.Accepted, want.Quarantined)
	}
	if len(sum.Rules) != len(want.Rules) {
		t.Errorf("rule counts = %v, want %v", sum.Rules, want.Rules)
	}
	for id, n := range want.Rules {
		if sum.Rules[id] != n {
			t.Errorf("rule %s = %d, want %d", id, sum.Rules[id], n)
		}
	}
}
