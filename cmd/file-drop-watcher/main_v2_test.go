package main

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRunWebhookServerError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()
	rulesPath := filepath.Join(t.TempDir(), "rules.json")
	write(t, rulesPath, rulesJSON)
	dir := t.TempDir()
	write(t, filepath.Join(dir, "LTH01_20261114T080000Z_0001.csv"), "")
	var out, errw bytes.Buffer
	args := []string{"scan", "--dir", dir, "--rules", rulesPath, "--now", "2026-11-15T00:00:00Z", "--webhook", srv.URL}
	if code := run(args, &out, &errw); code != 1 {
		t.Fatalf("exit code = %d, want 1 (stderr: %s)", code, errw.String())
	}
	if !strings.Contains(errw.String(), "webhook: server answered 500") {
		t.Errorf("stderr = %q", errw.String())
	}
	log, err := os.ReadFile(filepath.Join(dir, "alerts.log"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(log), `"action":"webhook-failed"`) {
		t.Errorf("log lacks a webhook-failed line:\n%s", log)
	}
}

func TestRunWebhookFlagErrors(t *testing.T) {
	rulesPath := filepath.Join(t.TempDir(), "rules.json")
	write(t, rulesPath, rulesJSON)
	dir := t.TempDir()
	tests := []struct {
		name string
		args []string
	}{
		{"scan ftp URL", []string{"scan", "--dir", dir, "--rules", rulesPath, "--webhook", "ftp://example.invalid/hook"}},
		{"scan URL without host", []string{"scan", "--dir", dir, "--rules", rulesPath, "--webhook", "http://"}},
		{"scan zero timeout", []string{"scan", "--dir", dir, "--rules", rulesPath, "--webhook", "http://example.invalid/hook", "--webhook-timeout", "0s"}},
		{"watch ftp URL", []string{"watch", "--dir", dir, "--rules", rulesPath, "--webhook", "ftp://example.invalid/hook"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var out, errw bytes.Buffer
			if code := run(tt.args, &out, &errw); code != 2 {
				t.Fatalf("exit code = %d, want 2", code)
			}
			if !strings.Contains(errw.String(), "--webhook") {
				t.Errorf("stderr = %q", errw.String())
			}
		})
	}
	if _, err := os.Stat(filepath.Join(dir, "alerts.log")); err == nil {
		t.Error("a flag error must not start a scan")
	}
}

func TestRunRecursiveFlag(t *testing.T) {
	rulesPath := filepath.Join(t.TempDir(), "rules.json")
	write(t, rulesPath, rulesJSON)
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "line1"), 0o755); err != nil {
		t.Fatal(err)
	}
	write(t, filepath.Join(dir, "line1", "LTH01_20261114T080000Z_0001.csv"), "ts,count\n2026-11-14T08:00:00Z,3\n")
	var out, errw bytes.Buffer
	args := []string{"scan", "--dir", dir, "--rules", rulesPath, "--now", "2026-11-15T00:00:00Z", "--recursive"}
	if code := run(args, &out, &errw); code != 0 {
		t.Fatalf("exit code = %d, want 0 (stderr: %s)", code, errw.String())
	}
	if !strings.HasPrefix(out.String(), "scanned 1, accepted 1, ") {
		t.Errorf("output = %q", out.String())
	}
	if _, err := os.Stat(filepath.Join(dir, "accepted", "line1", "LTH01_20261114T080000Z_0001.csv")); err != nil {
		t.Error(err)
	}
}
