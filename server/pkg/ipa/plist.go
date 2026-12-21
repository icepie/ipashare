package ipa

import (
	"regexp"
	"strings"
)

var udidRegex = regexp.MustCompile(`<key>\s*UDID\s*</key>\s*<string>\s*([0-9A-Fa-f-]+)\s*</string>`)

func ParseUDID(data []byte) string {
	m := udidRegex.FindStringSubmatch(string(data))
	if len(m) < 2 {
		return ""
	}
	return strings.TrimSpace(m[1])
}
