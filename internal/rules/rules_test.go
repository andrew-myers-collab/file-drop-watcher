package rules

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const validRules = `{"name_pattern":"^[A-Z]+\\.csv$","max_bytes":100,"max_age_days":7,"max_future_minutes":5,
"csv":{"columns":[{"name":"ts","type":"datetime"}],"min_rows":1},
"json":{"fields":[{"name":"v","type":"float"}]},
"xml":{"root":"Report","fields":[{"name":"V","type":"int"}]}}`

func TestLoadValid(t *testing.T) {
	path := filepath.Join(t.TempDir(), "rules.json")
	if err := os.WriteFile(path, []byte(validRules), 0o644); err != nil {
		t.Fatal(err)
	}
	r, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if r.MaxBytes != 100 || r.MaxAgeDays != 7 || r.MaxFutureMinutes != 5 {
		t.Errorf("limits not read: %+v", r)
	}
	if r.NameRE == nil || !r.NameRE.MatchString("AB.csv") {
		t.Error("name pattern not compiled")
	}
	if len(r.CSV.Columns) != 1 || r.CSV.MinRows != 1 || r.XML.Root != "Report" {
		t.Errorf("sections not read: %+v", r)
	}
}

func TestLoadMissingFile(t *testing.T) {
	if _, err := Load(filepath.Join(t.TempDir(), "none.json")); err == nil {
		t.Fatal("want an error for a missing file")
	}
}

func TestParseErrors(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want string
	}{
		{"bad JSON", `{"name_pattern":`, "invalid JSON"},
		{"bad regex", `{"name_pattern":"([a-z"}`, "bad name_pattern"},
		{"no pattern", `{}`, "name_pattern is required"},
		{"unknown type", `{"name_pattern":"x","csv":{"columns":[{"name":"a","type":"decimal"}]}}`, "unknown type"},
		{"empty field name", `{"name_pattern":"x","json":{"fields":[{"name":"","type":"int"}]}}`, "no name"},
		{"negative limit", `{"name_pattern":"x","max_bytes":-1}`, "must not be negative"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := Parse([]byte(tt.in))
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("error = %v, want text %q", err, tt.want)
			}
		})
	}
}
