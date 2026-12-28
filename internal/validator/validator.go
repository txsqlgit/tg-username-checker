package validator

import (
	"fmt"
	"strings"
	"unicode"
)

const (
	// FourCharNote warns that 4-character usernames are Fragment-only.
	FourCharNote = "Только аукцион/покупка на Fragment — бесплатная регистрация 4-символьных в Telegram невозможна"

	maxUsernameLen     = 32
	minFreeUsernameLen = 5
	minFragUsernameLen = 4
)

var urlPrefixes = []string{
	"https://fragment.com/username/",
	"http://fragment.com/username/",
	"fragment.com/username/",
	"https://telegram.me/",
	"http://telegram.me/",
	"telegram.me/",
	"https://t.me/",
	"http://t.me/",
	"t.me/",
}

// ValidationResult describes whether a candidate username satisfies Telegram rules.
type ValidationResult struct {
	Username   string `json:"username"`
	Valid      bool   `json:"valid"`
	IsFourChar bool   `json:"is_four_char"`
	Reason     string `json:"reason"`
	Note       string `json:"note"`
}

// CleanInput splits raw text on whitespace, commas, and semicolons, strips
// known Telegram/Fragment URL prefixes (and trailing '/' or '?query'/'#hash'),
// trims a leading '@', lowercases, drops empty tokens, and deduplicates
// preserving order.
func CleanInput(raw string) []string {
	tokens := strings.FieldsFunc(raw, func(r rune) bool {
		return unicode.IsSpace(r) || r == ',' || r == ';'
	})
	if len(tokens) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(tokens))
	out := make([]string, 0, len(tokens))
	for _, tok := range tokens {
		u := normalizeToken(tok)
		if u == "" {
			continue
		}
		if _, exists := seen[u]; exists {
			continue
		}
		seen[u] = struct{}{}
		out = append(out, u)
	}
	return out
}

func normalizeToken(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	for _, p := range urlPrefixes {
		if strings.HasPrefix(s, p) {
			s = s[len(p):]
			if i := strings.IndexAny(s, "?#"); i >= 0 {
				s = s[:i]
			}
			s = strings.TrimRight(s, "/")
			break
		}
	}
	return strings.TrimPrefix(s, "@")
}

// Validate checks a single username against Telegram username rules using a
// zero-allocation ASCII loop. When include4Char is true, valid 4-character
// usernames are accepted with IsFourChar set and a Fragment-only auction note.
func Validate(username string, include4Char bool) ValidationResult {
	u := strings.ToLower(strings.TrimPrefix(strings.TrimSpace(username), "@"))
	res := ValidationResult{Username: u}

	if u == "" {
		res.Reason = "empty username"
		return res
	}

	hasDoubleUnderscore := false
	for i := 0; i < len(u); i++ {
		c := u[i]
		isLetter := c >= 'a' && c <= 'z'
		isDigit := c >= '0' && c <= '9'
		if !isLetter && !isDigit && c != '_' {
			res.Reason = "contains invalid characters (only ASCII letters, digits, and '_' allowed)"
			return res
		}
		if c == '_' && i > 0 && u[i-1] == '_' {
			hasDoubleUnderscore = true
		}
	}

	if len(u) > maxUsernameLen {
		res.Reason = fmt.Sprintf("too long (%d chars, max %d)", len(u), maxUsernameLen)
		return res
	}
	if u[0] >= '0' && u[0] <= '9' {
		res.Reason = "must not start with a digit"
		return res
	}
	if u[0] == '_' {
		res.Reason = "must not start with '_'"
		return res
	}
	if u[len(u)-1] == '_' {
		res.Reason = "must not end with '_'"
		return res
	}
	if hasDoubleUnderscore {
		res.Reason = "must not contain consecutive underscores '__'"
		return res
	}

	if len(u) == minFragUsernameLen {
		if !include4Char {
			res.Reason = "too short (4 chars; enable include_4char for Fragment-only usernames)"
			return res
		}
		res.Valid = true
		res.IsFourChar = true
		res.Note = FourCharNote
		return res
	}

	if len(u) < minFragUsernameLen {
		if include4Char {
			res.Reason = fmt.Sprintf("too short (%d chars, min %d)", len(u), minFragUsernameLen)
		} else {
			res.Reason = fmt.Sprintf("too short (%d chars, min %d)", len(u), minFreeUsernameLen)
		}
		return res
	}

	res.Valid = true
	return res
}
