// Package check runs every rule on one file and returns the failures.
package check

import (
	"bytes"
	"crypto/sha256"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"file-drop-watcher/internal/rules"
)

// Failure is one failed rule.
type Failure struct {
	Rule    string `json:"rule"`
	Message string `json:"message"`
}

// Result is the outcome for one file.
type Result struct {
	SHA256   string
	Failures []Failure // sorted by rule ID
}

const nameTimeLayout = "20060102T150405Z"

var nameTimeRE = regexp.MustCompile(`_([0-9]{8}T[0-9]{6}Z)_`)

// utf8BOM is the UTF-8 byte order mark.
var utf8BOM = []byte{0xEF, 0xBB, 0xBF}

// File runs all checks on the file at path.
// seen holds content hashes already known (for DUP001); nil skips DUP001.
// FILE rules stop the content checks. All other rules run on every file.
func File(r *rules.Rules, path string, now time.Time, seen map[string]bool) (Result, error) {
	fi, err := os.Stat(path)
	if err != nil {
		return Result{}, err
	}
	name := filepath.Base(path)
	ext := strings.ToLower(strings.TrimPrefix(filepath.Ext(name), "."))
	extOK := ext == "csv" || ext == "json" || ext == "xml"

	var fileFails []Failure
	if fi.Size() == 0 {
		fileFails = append(fileFails, Failure{"FILE001", "file is empty (0 bytes)"})
	}
	if r.MaxBytes > 0 && fi.Size() > r.MaxBytes {
		fileFails = append(fileFails, Failure{"FILE002",
			fmt.Sprintf("file is %d bytes, limit is %d", fi.Size(), r.MaxBytes)})
	}
	if !extOK {
		fileFails = append(fileFails, Failure{"FILE003", "extension is not csv, json or xml"})
	}

	var res Result
	res.Failures = append(res.Failures, fileFails...)
	res.Failures = append(res.Failures, checkName(r, name, now, extOK)...)

	if len(fileFails) > 0 {
		if res.SHA256, err = HashFile(path); err != nil {
			return Result{}, err
		}
	} else {
		data, err := os.ReadFile(path)
		if err != nil {
			return Result{}, err
		}
		sum := sha256.Sum256(data)
		res.SHA256 = hex.EncodeToString(sum[:])
		if seen != nil && seen[res.SHA256] {
			res.Failures = append(res.Failures, Failure{"DUP001", "same content as an earlier file"})
		}
		// The hash above uses the raw bytes. The content checks may skip a BOM.
		content := data
		if r.AllowBOM {
			content = bytes.TrimPrefix(data, utf8BOM)
		}
		switch ext {
		case "csv":
			res.Failures = append(res.Failures, checkCSV(content, r.CSV)...)
		case "json":
			res.Failures = append(res.Failures, checkJSON(content, r.JSON)...)
		case "xml":
			res.Failures = append(res.Failures, checkXML(content, r.XML)...)
		}
	}
	sort.SliceStable(res.Failures, func(i, j int) bool { return res.Failures[i].Rule < res.Failures[j].Rule })
	return res, nil
}

// HashFile returns the SHA-256 of a file as lower-case hex.
func HashFile(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// checkName applies NAME001 to NAME003. extOK is false when FILE003 fired.
func checkName(r *rules.Rules, name string, now time.Time, extOK bool) []Failure {
	if !r.NameRE.MatchString(name) {
		return []Failure{{"NAME001", "name does not match the name pattern"}}
	}
	if !extOK {
		return []Failure{{"NAME001", "extension is not csv, json or xml"}}
	}
	m := nameTimeRE.FindStringSubmatch(name)
	if m == nil {
		return nil
	}
	t, err := time.Parse(nameTimeLayout, m[1])
	if err != nil {
		return []Failure{{"NAME001", "time in name is not a valid UTC time"}}
	}
	var out []Failure
	if t.After(now.Add(time.Duration(r.MaxFutureMinutes) * time.Minute)) {
		out = append(out, Failure{"NAME002",
			fmt.Sprintf("time in name is more than %d minutes in the future", r.MaxFutureMinutes)})
	}
	if r.MaxAgeDays > 0 && t.Before(now.Add(-time.Duration(r.MaxAgeDays)*24*time.Hour)) {
		out = append(out, Failure{"NAME003",
			fmt.Sprintf("time in name is more than %d days old", r.MaxAgeDays)})
	}
	return out
}

// ValidType checks one text value against a rules type.
func ValidType(s, typ string) error {
	switch typ {
	case "string":
		if strings.TrimSpace(s) == "" {
			return errors.New("value is empty")
		}
	case "int":
		if _, err := strconv.ParseInt(s, 10, 64); err != nil {
			return fmt.Errorf("%q is not a valid int", s)
		}
	case "float":
		f, err := strconv.ParseFloat(s, 64)
		if err != nil || math.IsNaN(f) || math.IsInf(f, 0) {
			return fmt.Errorf("%q is not a valid float", s)
		}
	case "datetime":
		if _, err := time.Parse(time.RFC3339, s); err != nil {
			return fmt.Errorf("%q is not a valid RFC 3339 datetime", s)
		}
	default:
		return fmt.Errorf("unknown type %q", typ)
	}
	return nil
}

// checkCSV applies CSV001 to CSV004. Row numbers count data rows from 1.
func checkCSV(data []byte, c rules.CSV) []Failure {
	rd := csv.NewReader(bytes.NewReader(data))
	rd.FieldsPerRecord = -1
	recs, err := rd.ReadAll()
	if err != nil {
		return []Failure{{"CSV002", "malformed CSV: " + err.Error()}}
	}
	if len(recs) == 0 || !sameHeader(recs[0], c.Columns) {
		return []Failure{{"CSV001", "header row does not match the rules columns"}}
	}
	rows := recs[1:]
	want := len(c.Columns)
	var out []Failure
	for i, row := range rows {
		if len(row) != want {
			out = append(out, Failure{"CSV002",
				fmt.Sprintf("row %d has %d columns, expected %d", i+1, len(row), want)})
			break
		}
	}
typeLoop:
	for i, row := range rows {
		if len(row) != want {
			continue
		}
		for j, col := range c.Columns {
			if err := ValidType(row[j], col.Type); err != nil {
				out = append(out, Failure{"CSV003",
					fmt.Sprintf("row %d col %s: %v", i+1, col.Name, err)})
				break typeLoop
			}
		}
	}
	if len(rows) < c.MinRows {
		out = append(out, Failure{"CSV004",
			fmt.Sprintf("%d data rows, minimum is %d", len(rows), c.MinRows)})
	}
	return out
}

func sameHeader(header []string, cols []rules.Field) bool {
	if len(header) != len(cols) {
		return false
	}
	for i, c := range cols {
		if header[i] != c.Name {
			return false
		}
	}
	return true
}

// checkJSON applies JSON001 to JSON003.
func checkJSON(data []byte, j rules.JSON) []Failure {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	var top any
	if err := dec.Decode(&top); err != nil {
		return []Failure{{"JSON001", "not valid JSON: " + err.Error()}}
	}
	if _, err := dec.Token(); err != io.EOF {
		return []Failure{{"JSON001", "extra data after the JSON value"}}
	}
	obj, ok := top.(map[string]any)
	if !ok {
		return []Failure{{"JSON001", "top level is not an object"}}
	}
	var missing, wrong []string
	for _, f := range j.Fields {
		v, ok := obj[f.Name]
		if !ok {
			missing = append(missing, f.Name)
			continue
		}
		if !jsonTypeOK(v, f.Type) {
			wrong = append(wrong, f.Name+" must be "+f.Type)
		}
	}
	var out []Failure
	if len(missing) > 0 {
		out = append(out, Failure{"JSON002", "missing field: " + strings.Join(missing, ", ")})
	}
	if len(wrong) > 0 {
		out = append(out, Failure{"JSON003", "wrong type: " + strings.Join(wrong, "; ")})
	}
	return out
}

func jsonTypeOK(v any, typ string) bool {
	switch typ {
	case "string", "datetime":
		s, ok := v.(string)
		return ok && ValidType(s, typ) == nil
	case "int", "float":
		n, ok := v.(json.Number)
		return ok && ValidType(string(n), typ) == nil
	}
	return false
}

// checkXML applies XML001 to XML004.
func checkXML(data []byte, x rules.XML) []Failure {
	dec := xml.NewDecoder(bytes.NewReader(data))
	// encErr keeps the charset error, so XML001 shows it without the decoder prefix.
	var encErr error
	if len(x.Encodings) > 0 {
		dec.CharsetReader = func(label string, in io.Reader) (io.Reader, error) {
			out, err := charsetReader(x.Encodings, label, in)
			encErr = err
			return out, err
		}
	}
	depth, roots := 0, 0
	rootName, cur := "", ""
	var sb strings.Builder
	texts := map[string]string{}
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			if encErr != nil {
				return []Failure{{"XML001", encErr.Error()}}
			}
			return []Failure{{"XML001", "not well-formed: " + err.Error()}}
		}
		switch t := tok.(type) {
		case xml.StartElement:
			if depth == 0 {
				roots++
				rootName = t.Name.Local
			}
			if depth == 1 {
				cur = t.Name.Local
				sb.Reset()
			}
			depth++
		case xml.EndElement:
			depth--
			if depth == 1 {
				if _, ok := texts[cur]; !ok {
					texts[cur] = strings.TrimSpace(sb.String())
				}
			}
		case xml.CharData:
			if depth == 0 && len(bytes.TrimSpace(t)) > 0 {
				return []Failure{{"XML001", "not well-formed: text outside the root element"}}
			}
			if depth >= 2 {
				sb.Write(t)
			}
		}
	}
	if roots != 1 {
		return []Failure{{"XML001", fmt.Sprintf("not well-formed: %d root elements, expected 1", roots)}}
	}
	var out []Failure
	if rootName != x.Root {
		out = append(out, Failure{"XML002", fmt.Sprintf("root element is %q, expected %q", rootName, x.Root)})
	}
	var missing, bad []string
	for _, f := range x.Fields {
		text, ok := texts[f.Name]
		if !ok {
			missing = append(missing, f.Name)
			continue
		}
		if err := ValidType(text, f.Type); err != nil {
			bad = append(bad, fmt.Sprintf("%s: %v", f.Name, err))
		}
	}
	if len(missing) > 0 {
		out = append(out, Failure{"XML003", "missing element: " + strings.Join(missing, ", ")})
	}
	if len(bad) > 0 {
		out = append(out, Failure{"XML004", strings.Join(bad, "; ")})
	}
	return out
}
