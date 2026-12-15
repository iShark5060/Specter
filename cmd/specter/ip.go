package main

import (
	"strconv"
	"strings"
)

// cleanOctet keeps up to three digits and refuses a value over 255.
func cleanOctet(s string) string {
	var b strings.Builder
	for _, r := range s {
		if r < '0' || r > '9' {
			continue
		}
		b.WriteRune(r)
		if b.Len() == 3 {
			break
		}
	}
	out := b.String()
	if out == "" {
		return ""
	}
	n, err := strconv.Atoi(out)
	if err != nil || n > 255 {
		if len(out) == 0 {
			return ""
		}
		return cleanOctet(out[:len(out)-1])
	}
	return out
}

func splitIP(s string) [4]string {
	var o [4]string
	parts := strings.Split(s, ".")
	for i := 0; i < len(parts) && i < 4; i++ {
		o[i] = cleanOctet(parts[i])
	}
	return o
}

func joinIP(o [4]string) string {
	parts := make([]string, 4)
	for i, s := range o {
		if s == "" {
			return ""
		}
		n, err := strconv.Atoi(s)
		if err != nil || n > 255 {
			return ""
		}
		parts[i] = strconv.Itoa(n)
	}
	return strings.Join(parts, ".")
}
