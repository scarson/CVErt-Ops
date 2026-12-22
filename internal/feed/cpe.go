// ABOUTME: Reads the CPE names feeds send, as CPE 2.2 URIs or CPE 2.3 formatted strings, into the form the corpus stores.
// ABOUTME: A URI becomes a formatted string by the CPE naming specification (NISTIR 7695, sections 6.1.3 and 6.2.2).
package feed

import (
	"encoding/hex"
	"regexp"
	"strings"
)

const (
	cpeURIPrefix       = "cpe:/"
	cpeFormattedPrefix = "cpe:2.3:"

	// cpeURIComponents are part, vendor, product, version, update, edition and language.
	cpeURIComponents = 7
	// cpePackedValues are the values packed into a URI's edition: edition, software
	// edition, target software, target hardware and other.
	cpePackedValues = 5
)

// cpeURIValue matches a CPE URI value that is neither empty nor a lone hyphen:
// letters, digits, ".", "_", "-", "~" and the percent-encoded punctuation the
// specification lists, with wildcards only at its ends, either one "*" (%02) or any
// number of "?" (%01).
var cpeURIValue = regexp.MustCompile(
	`^(?:(?:%01)+|%02)?` +
		`(?:[A-Za-z0-9._~-]|%2[1-9A-Ca-cFf]|%3[A-Fa-f]|%40|%5[B-Eb-e]|%60|%7[B-Eb-e])+` +
		`(?:(?:%01)+|%02)?$`)

// NewAffectedCPE returns the stored form of a CPE name a feed sent. A CPE 2.2 URI
// ("cpe:/a:redhat:enterprise_linux:9") becomes the CPE 2.3 formatted string that names
// the same products, in lower case, as the specification's unbinding gives it. A
// formatted string is kept as sent, with its lower case as CPENormalized. It returns
// false for any other text, and for a URI the specification does not allow.
func NewAffectedCPE(sent string) (AffectedCPE, bool) {
	name := strings.Clone(StripNullBytes(sent))
	normalized := strings.ToLower(name)
	if strings.HasPrefix(normalized, cpeFormattedPrefix) {
		return AffectedCPE{CPE: name, CPENormalized: normalized}, true
	}
	if !strings.HasPrefix(normalized, cpeURIPrefix) {
		return AffectedCPE{}, false
	}
	formatted, ok := formatCPEURI(name[len(cpeURIPrefix):])
	return AffectedCPE{CPE: formatted, CPENormalized: formatted}, ok
}

// formatCPEURI returns the formatted string of a CPE URI given without its "cpe:/".
func formatCPEURI(uri string) (string, bool) {
	sent := strings.Split(uri, ":")
	if len(sent) > cpeURIComponents {
		return "", false
	}
	var uriValues [cpeURIComponents]string
	copy(uriValues[:], sent)
	part, edition, language := strings.ToLower(uriValues[0]), uriValues[5], uriValues[6]

	switch part {
	case "", "a", "h", "o":
	default:
		return "", false
	}

	// An edition that starts with a tilde packs five values, the four after the first
	// being attributes that CPE 2.2 lacks.
	packed := make([]string, cpePackedValues)
	packed[0] = edition
	if rest, ok := strings.CutPrefix(edition, "~"); ok {
		if packed = strings.SplitN(rest, "~", cpePackedValues); len(packed) != cpePackedValues {
			return "", false
		}
	}

	values := append([]string{part}, uriValues[1:5]...)
	values = append(values, packed[0], language)
	values = append(values, packed[1:]...)
	for i, v := range values {
		formatted, ok := formatCPEURIValue(v)
		if !ok {
			return "", false
		}
		values[i] = formatted
	}
	return cpeFormattedPrefix + strings.Join(values, ":"), true
}

// formatCPEURIValue returns a CPE URI value as a formatted string writes it: empty as
// "*" (any value), "-" as "-" (not applicable), encoded wildcards bare, and any
// other punctuation after a backslash, except ".", "_" and "-", which need none.
func formatCPEURIValue(v string) (string, bool) {
	switch v {
	case "":
		return "*", true
	case "-":
		return "-", true
	}
	if !cpeURIValue.MatchString(v) {
		return "", false
	}
	v = strings.ToLower(v)
	var b strings.Builder
	for i := 0; i < len(v); i++ {
		switch v[i] {
		case '~':
			b.WriteString(`\~`)
		case '%':
			char, err := hex.DecodeString(v[i+1 : i+3])
			if err != nil {
				return "", false
			}
			i += 2
			switch char[0] {
			case 0x01:
				b.WriteByte('?')
			case 0x02:
				b.WriteByte('*')
			default:
				b.WriteByte('\\')
				b.WriteByte(char[0])
			}
		default:
			b.WriteByte(v[i])
		}
	}
	return b.String(), true
}
