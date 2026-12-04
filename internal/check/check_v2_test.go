package check

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/xml"
	"io"
	"testing"

	"file-drop-watcher/internal/rules"
)

const bomText = "\xEF\xBB\xBF"

const v2CSV = "ts,temp_c,count,state\n2026-11-14T08:00:00Z,20.5,3,run\n"

const v2JSON = `{"machine":"LTH01","ts":"2026-11-14T08:00:00Z","value":12.5}`

// bomRules returns the test rules with no size limit and allow_bom set as given.
func bomRules(t *testing.T, allow bool) *rules.Rules {
	t.Helper()
	r := testRules(t)
	r.MaxBytes = 0
	r.AllowBOM = allow
	return r
}

func TestBOMCSVAllowed(t *testing.T) {
	p := writeFile(t, "LTH01_20261114T080000Z_0001.csv", []byte(bomText+v2CSV))
	res, err := File(bomRules(t, true), p, now, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Failures) != 0 {
		t.Errorf("rules = %q, want none (%s)", ids(res.Failures), messages(res.Failures))
	}
}

func TestBOMCSVNotAllowed(t *testing.T) {
	p := writeFile(t, "LTH01_20261114T080000Z_0001.csv", []byte(bomText+v2CSV))
	res, err := File(bomRules(t, false), p, now, nil)
	if err != nil {
		t.Fatal(err)
	}
	if ids(res.Failures) != "CSV001" {
		t.Errorf("rules = %q, want CSV001 (old behavior)", ids(res.Failures))
	}
}

func TestBOMJSON(t *testing.T) {
	p := writeFile(t, "LTH01_20261114T080000Z_0001.json", []byte(bomText+v2JSON))
	res, err := File(bomRules(t, true), p, now, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Failures) != 0 {
		t.Errorf("with allow_bom: rules = %q, want none (%s)", ids(res.Failures), messages(res.Failures))
	}
	res, err = File(bomRules(t, false), p, now, nil)
	if err != nil {
		t.Fatal(err)
	}
	if ids(res.Failures) != "JSON001" {
		t.Errorf("without allow_bom: rules = %q, want JSON001", ids(res.Failures))
	}
}

func TestBOMHashUsesRawBytes(t *testing.T) {
	raw := []byte(bomText + v2CSV)
	p := writeFile(t, "LTH01_20261114T080000Z_0001.csv", raw)
	res, err := File(bomRules(t, true), p, now, nil)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(raw)
	if want := hex.EncodeToString(sum[:]); res.SHA256 != want {
		t.Errorf("sha256 = %s, want the hash of the raw bytes %s", res.SHA256, want)
	}
	// The same content without the BOM is a different file for DUP001.
	plain := writeFile(t, "LTH01_20261114T080000Z_0002.csv", []byte(v2CSV))
	again, err := File(bomRules(t, true), plain, now, map[string]bool{res.SHA256: true})
	if err != nil {
		t.Fatal(err)
	}
	if len(again.Failures) != 0 {
		t.Errorf("rules = %q, want none", ids(again.Failures))
	}
}

// xml8 builds a report with a declared encoding and raw note bytes.
func xml8(enc string, note []byte) []byte {
	var b bytes.Buffer
	b.WriteString(`<?xml version="1.0" encoding="` + enc + `"?>` + "\n<Report><Machine>LTH01</Machine><Value>1.5</Value><Note>")
	b.Write(note)
	b.WriteString("</Note></Report>\n")
	return b.Bytes()
}

// decodeNote reads the Note text through the same charset reader as checkXML.
func decodeNote(t *testing.T, allowed []string, data []byte) string {
	t.Helper()
	dec := xml.NewDecoder(bytes.NewReader(data))
	dec.CharsetReader = func(label string, in io.Reader) (io.Reader, error) {
		return charsetReader(allowed, label, in)
	}
	var v struct {
		Note string `xml:"Note"`
	}
	if err := dec.Decode(&v); err != nil {
		t.Fatal(err)
	}
	return v.Note
}

func encRules(encodings ...string) rules.XML {
	return rules.XML{Root: "Report", Fields: []rules.Field{{Name: "Machine", Type: "string"}, {Name: "Value", Type: "float"}},
		Encodings: encodings}
}

func TestXMLLatin1(t *testing.T) {
	data := xml8("ISO-8859-1", []byte{'c', 'a', 'f', 0xE9})
	if got := checkXML(data, encRules("iso-8859-1")); len(got) != 0 {
		t.Fatalf("rules = %q, want none (%s)", ids(got), messages(got))
	}
	if got := decodeNote(t, []string{"ISO-8859-1"}, data); got != "café" {
		t.Errorf("note = %q, want %q", got, "café")
	}
}

func TestXMLWindows1252Euro(t *testing.T) {
	data := xml8("windows-1252", []byte{'5', ' ', 0x80})
	if got := checkXML(data, encRules("WINDOWS-1252")); len(got) != 0 {
		t.Fatalf("rules = %q, want none (%s)", ids(got), messages(got))
	}
	if got := decodeNote(t, []string{"windows-1252"}, data); got != "5 €" {
		t.Errorf("note = %q, want %q", got, "5 €")
	}
	// Bytes outside 0x80 to 0x9F map as in ISO-8859-1.
	if s, err := decode8bit("windows-1252", []byte{0x41, 0xA0, 0xE9, 0xFF}); err != nil || s != "A éÿ" {
		t.Errorf("decode8bit = %q, %v", s, err)
	}
}

func TestXMLWindows1252UndefinedByte(t *testing.T) {
	got := checkXML(xml8("windows-1252", []byte{'x', 0x81}), encRules("windows-1252"))
	if ids(got) != "XML001" || messages(got) != "undefined byte 0x81" {
		t.Fatalf("got %q %q, want XML001 \"undefined byte 0x81\"", ids(got), messages(got))
	}
	undefined := 0
	for b := 0x80; b <= 0x9F; b++ {
		if _, err := decode8bit("windows-1252", []byte{byte(b)}); err != nil {
			undefined++
		}
	}
	if undefined != 5 {
		t.Errorf("%d undefined bytes, want 5 (0x81, 0x8D, 0x8F, 0x90, 0x9D)", undefined)
	}
}

func TestXMLEncodingNotInList(t *testing.T) {
	got := checkXML(xml8("windows-1252", []byte("plain")), encRules("ISO-8859-1"))
	if ids(got) != "XML001" || messages(got) != "unsupported encoding windows-1252" {
		t.Fatalf("got %q %q, want XML001 \"unsupported encoding windows-1252\"", ids(got), messages(got))
	}
}

func TestXMLEmptyEncodingListKeepsOldError(t *testing.T) {
	got := checkXML(xml8("ISO-8859-1", []byte{0xE9}), encRules())
	want := `not well-formed: xml: encoding "ISO-8859-1" declared but Decoder.CharsetReader is nil`
	if ids(got) != "XML001" || messages(got) != want {
		t.Fatalf("got %q %q, want XML001 %q", ids(got), messages(got), want)
	}
}
