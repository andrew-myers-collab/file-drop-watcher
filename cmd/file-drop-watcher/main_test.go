package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const rulesJSON = `{"name_pattern":"^[A-Z]{2,4}[0-9]{2}_[0-9]{8}T[0-9]{6}Z_[0-9]{4}\\.(csv|json|xml)$",
"max_bytes":1048576,"max_age_days":7,"max_future_minutes":5,
"csv":{"columns":[{"name":"ts","type":"datetime"},{"name":"count","type":"int"}],"min_rows":1}}`

func write(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestRun(t *testing.T) {
	dir := t.TempDir()
	rulesPath := filepath.Join(dir, "rules.json")
	write(t, rulesPath, rulesJSON)
	// A name with the current time passes the name rules for the check command.
	goodName := "LTH01_" + time.Now().UTC().Format("20060102T150405Z") + "_0001.csv"
	goodPath := filepath.Join(dir, goodName)
	write(t, goodPath, "ts,count\n2026-11-14T08:00:00Z,3\n")
	badPath := filepath.Join(dir, "LTH01_"+time.Now().UTC().Format("20060102T150405Z")+"_0002.csv")
	write(t, badPath, "")
	badRules := filepath.Join(dir, "bad.json")
	write(t, badRules, "{")

	tests := []struct {
		name string
		args []string
		code int
		out  string
	}{
		{"version", []string{"version"}, 0, "file-drop-watcher 0.1.0"},
		{"no arguments", nil, 2, ""},
		{"unknown command", []string{"run"}, 2, ""},
		{"scan without dir", []string{"scan", "--rules", rulesPath}, 2, ""},
		{"scan with bad rules", []string{"scan", "--dir", dir, "--rules", badRules}, 2, ""},
		{"scan with bad time", []string{"scan", "--dir", dir, "--rules", rulesPath, "--now", "today"}, 2, ""},
		{"watch with zero interval", []string{"watch", "--dir", dir, "--rules", rulesPath, "--interval", "0s"}, 2, ""},
		{"check ok", []string{"check", "--rules", rulesPath, goodPath}, 0, "OK"},
		{"check failure", []string{"check", "--rules", rulesPath, badPath}, 1, "FILE001 "},
		{"check without file", []string{"check", "--rules", rulesPath}, 2, ""},
		{"check missing file", []string{"check", "--rules", rulesPath, filepath.Join(dir, "none.csv")}, 2, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var out, errw bytes.Buffer
			code := run(tt.args, &out, &errw)
			if code != tt.code {
				t.Fatalf("exit code = %d, want %d (stderr: %s)", code, tt.code, errw.String())
			}
			if !strings.Contains(out.String(), tt.out) {
				t.Errorf("output %q lacks %q", out.String(), tt.out)
			}
		})
	}
}

func TestRunScanExitCodes(t *testing.T) {
	rulesDir := t.TempDir()
	rulesPath := filepath.Join(rulesDir, "rules.json")
	write(t, rulesPath, rulesJSON)

	tests := []struct {
		name    string
		content string
		code    int
	}{
		{"all files good", "ts,count\n2026-11-14T08:00:00Z,3\n", 0},
		{"one file quarantined", "", 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			write(t, filepath.Join(dir, "LTH01_20261114T080000Z_0001.csv"), tt.content)
			var out, errw bytes.Buffer
			args := []string{"scan", "--dir", dir, "--rules", rulesPath, "--now", "2026-11-15T00:00:00Z"}
			if code := run(args, &out, &errw); code != tt.code {
				t.Fatalf("exit code = %d, want %d (stderr: %s)", code, tt.code, errw.String())
			}
			if !strings.HasPrefix(out.String(), "scanned 1, ") {
				t.Errorf("output = %q", out.String())
			}
		})
	}
}
