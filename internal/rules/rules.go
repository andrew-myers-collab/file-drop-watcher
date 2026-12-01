// Package rules loads and validates the rules file.
package rules

import (
	"encoding/json"
	"fmt"
	"os"
	"regexp"
)

// Field is one named, typed value (a CSV column, a JSON field or an XML child).
type Field struct {
	Name string `json:"name"`
	Type string `json:"type"`
}

// CSV holds the CSV schema rules.
type CSV struct {
	Columns []Field `json:"columns"`
	MinRows int     `json:"min_rows"`
}

// JSON holds the JSON schema rules.
type JSON struct {
	Fields []Field `json:"fields"`
}

// XML holds the XML schema rules.
type XML struct {
	Root   string  `json:"root"`
	Fields []Field `json:"fields"`
}

// Rules is the parsed rules file.
type Rules struct {
	NamePattern      string `json:"name_pattern"`
	MaxBytes         int64  `json:"max_bytes"`
	MaxAgeDays       int    `json:"max_age_days"`
	MaxFutureMinutes int    `json:"max_future_minutes"`
	CSV              CSV    `json:"csv"`
	JSON             JSON   `json:"json"`
	XML              XML    `json:"xml"`

	// NameRE is the compiled name_pattern.
	NameRE *regexp.Regexp `json:"-"`
}

var knownTypes = map[string]bool{"string": true, "int": true, "float": true, "datetime": true}

// Load reads and validates the rules file at path.
func Load(path string) (*Rules, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("rules: %w", err)
	}
	return Parse(data)
}

// Parse validates rules from JSON bytes.
func Parse(data []byte) (*Rules, error) {
	var r Rules
	if err := json.Unmarshal(data, &r); err != nil {
		return nil, fmt.Errorf("rules: invalid JSON: %w", err)
	}
	if r.NamePattern == "" {
		return nil, fmt.Errorf("rules: name_pattern is required")
	}
	re, err := regexp.Compile(r.NamePattern)
	if err != nil {
		return nil, fmt.Errorf("rules: bad name_pattern: %w", err)
	}
	r.NameRE = re
	if r.MaxBytes < 0 || r.MaxAgeDays < 0 || r.MaxFutureMinutes < 0 || r.CSV.MinRows < 0 {
		return nil, fmt.Errorf("rules: limits must not be negative")
	}
	sections := []struct {
		name   string
		fields []Field
	}{{"csv.columns", r.CSV.Columns}, {"json.fields", r.JSON.Fields}, {"xml.fields", r.XML.Fields}}
	for _, s := range sections {
		for _, f := range s.fields {
			if f.Name == "" {
				return nil, fmt.Errorf("rules: %s has a field with no name", s.name)
			}
			if !knownTypes[f.Type] {
				return nil, fmt.Errorf("rules: %s field %q has unknown type %q", s.name, f.Name, f.Type)
			}
		}
	}
	return &r, nil
}
