package main

import (
	"strings"
	"unicode"
)

// SanitizeIndustrialText neutralizes bidirectional control overrides (Trojan Source),
// zero-width smuggling characters, and ASCII/C1 control characters from untrusted
// OPC UA DisplayNames, Descriptions, NodeIDs, and string tag values without corrupting
// legitimate multilingual characters.
func SanitizeIndustrialText(raw string) string {
	if raw == "" {
		return ""
	}
	var b strings.Builder
	b.Grow(len(raw))
	for _, r := range raw {
		if isDangerousControlRune(r) {
			continue
		}
		if r == '\r' || r == '\n' || r == '\t' {
			b.WriteByte(' ')
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

func isDangerousControlRune(r rune) bool {
	if (r >= 0x00 && r <= 0x1F && r != '\t' && r != '\n' && r != '\r') ||
		r == 0x7F ||
		(r >= 0x80 && r <= 0x9F) {
		return true
	}
	switch r {
	case '\u200B', '\u200C', '\u200D', '\u200E', '\u200F',
		'\u202A', '\u202B', '\u202C', '\u202D', '\u202E',
		'\u2066', '\u2067', '\u2068', '\u2069',
		'\u061C', '\uFEFF':
		return true
	}
	return unicode.Is(unicode.Cf, r)
}
