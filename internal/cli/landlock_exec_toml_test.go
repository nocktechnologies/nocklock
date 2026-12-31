package cli

import (
	"testing"
	"unicode"

	"github.com/BurntSushi/toml"
)

// TestTomlStringRoundTrips parses the suggested entry with the repo's own TOML
// parser: the user pastes it into .nock/config.toml, so it must read back as the
// original name, and must print as one line of plain, printable text.
func TestTomlStringRoundTrips(t *testing.T) {
	for _, tc := range []struct{ name, in string }{
		{"plain", "/home/u/.local/share/agent/"},
		{"bell", "/opt/a\ax"},
		{"vertical tab", "/opt/a\vx"},
		{"delete", "/opt/a\x7fx"},
		{"newline", "/opt/a\nx"},
		{"tab, return, form feed, backspace", "/opt/a\t\r\f\bx"},
		{"escape", "/opt/a\x1b[31mx"},
		{"nul", "/opt/a\x00x"},
		{"quote", `/opt/a"x`},
		{"backslash", `/opt/a\x`},
		{"backslash before n", `/opt/a\nx`},
		{"e acute", "/opt/caf\u00e9"},
		{"line separator", "/opt/a\u2028x"},
		{"c1 control", "/opt/a\u0085x"},
		{"outside the basic plane", "/opt/\U0001F600"},
		{"non-character beyond the plane", "/opt/a\U000E0001x"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := tomlString(tc.in)
			if !ok {
				t.Fatalf("tomlString(%q) refused valid UTF-8", tc.in)
			}
			for _, r := range got {
				if !unicode.IsPrint(r) {
					t.Errorf("output %q holds the non-printable rune %U", got, r)
				}
			}
			var doc struct {
				Entry string `toml:"entry"`
			}
			if _, err := toml.Decode("entry = "+got+"\n", &doc); err != nil {
				t.Fatalf("TOML parser rejects %s: %v", got, err)
			}
			if doc.Entry != tc.in {
				t.Errorf("round trip: got %q, want %q (written as %s)", doc.Entry, tc.in, got)
			}
		})
	}

	if got, ok := tomlString("/opt/bad\xffname"); ok || got != "" {
		t.Errorf("invalid UTF-8: got (%q, %v), want no entry", got, ok)
	}
}
