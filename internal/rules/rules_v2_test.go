package rules

import (
	"strings"
	"testing"
)

func TestParseRound1Keys(t *testing.T) {
	r, err := Parse([]byte(`{"name_pattern":"x","allow_bom":true,
"xml":{"root":"Report","encodings":["iso-8859-1","Windows-1252"]}}`))
	if err != nil {
		t.Fatal(err)
	}
	if !r.AllowBOM || len(r.XML.Encodings) != 2 {
		t.Errorf("new keys not read: %+v", r)
	}
	old, err := Parse([]byte(`{"name_pattern":"x"}`))
	if err != nil {
		t.Fatal(err)
	}
	if old.AllowBOM || len(old.XML.Encodings) != 0 {
		t.Errorf("defaults must keep the old behavior: %+v", old)
	}
}

func TestParseRejectsUnknownEncoding(t *testing.T) {
	_, err := Parse([]byte(`{"name_pattern":"x","xml":{"encodings":["UTF-16"]}}`))
	if err == nil || !strings.Contains(err.Error(), "unsupported name") {
		t.Fatalf("error = %v, want unsupported name", err)
	}
}
