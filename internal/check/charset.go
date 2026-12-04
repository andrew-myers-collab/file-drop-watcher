package check

import (
	"fmt"
	"io"
	"strings"
)

// cp1252High maps the bytes 0x80 to 0x9F of windows-1252 to Unicode.
// Source: the Unicode mapping file CP1252.TXT. Zero marks an undefined byte.
var cp1252High = [32]rune{
	0x20AC, 0, 0x201A, 0x0192, 0x201E, 0x2026, 0x2020, 0x2021, // 0x80 to 0x87
	0x02C6, 0x2030, 0x0160, 0x2039, 0x0152, 0, 0x017D, 0, // 0x88 to 0x8F
	0, 0x2018, 0x2019, 0x201C, 0x201D, 0x2022, 0x2013, 0x2014, // 0x90 to 0x97
	0x02DC, 0x2122, 0x0161, 0x203A, 0x0153, 0, 0x017E, 0x0178, // 0x98 to 0x9F
}

// charsetReader converts XML content in an allowed 8-bit encoding to UTF-8.
// It is used as xml.Decoder.CharsetReader.
func charsetReader(allowed []string, label string, in io.Reader) (io.Reader, error) {
	ok := false
	for _, a := range allowed {
		if strings.EqualFold(a, label) {
			ok = true
			break
		}
	}
	if !ok {
		return nil, fmt.Errorf("unsupported encoding %s", label)
	}
	data, err := io.ReadAll(in)
	if err != nil {
		return nil, err
	}
	s, err := decode8bit(label, data)
	if err != nil {
		return nil, err
	}
	return strings.NewReader(s), nil
}

// decode8bit decodes ISO-8859-1 or windows-1252 bytes to a UTF-8 string.
// ISO-8859-1 maps each byte to the same code point.
func decode8bit(label string, data []byte) (string, error) {
	cp1252 := strings.EqualFold(label, "windows-1252")
	if !cp1252 && !strings.EqualFold(label, "ISO-8859-1") {
		return "", fmt.Errorf("unsupported encoding %s", label)
	}
	var sb strings.Builder
	sb.Grow(len(data))
	for _, b := range data {
		r := rune(b)
		if cp1252 && b >= 0x80 && b <= 0x9F {
			if r = cp1252High[b-0x80]; r == 0 {
				return "", fmt.Errorf("undefined byte 0x%02X", b)
			}
		}
		sb.WriteRune(r)
	}
	return sb.String(), nil
}
