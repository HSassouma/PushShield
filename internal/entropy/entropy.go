// Package entropy implements Shannon entropy and charset classification used
// to surface unknown-format credentials without flooding the report.
package entropy

import (
	"math"
	"strings"
)

// Charset identifies the alphabet a candidate token belongs to.
type Charset int

const (
	Other Charset = iota
	Hex
	Base64
	Base62
	Alnum
)

func (c Charset) String() string {
	switch c {
	case Hex:
		return "hex"
	case Base64:
		return "base64"
	case Base62:
		return "base62"
	case Alnum:
		return "alnum"
	default:
		return "other"
	}
}

// MinTokenLen is the shortest candidate the entropy detector considers.
const MinTokenLen = 20

// Shannon returns the Shannon entropy in bits per character.
func Shannon(s string) float64 {
	if s == "" {
		return 0
	}
	var counts [256]int
	for i := 0; i < len(s); i++ {
		counts[s[i]]++
	}
	var h float64
	for _, count := range counts {
		if count == 0 {
			continue
		}
		p := float64(count) / float64(len(s))
		h -= p * math.Log2(p)
	}
	return h
}

// Classify returns the narrowest supported alphabet that contains the token.
// Short identifiers containing URL-safe punctuation are treated as ordinary
// text; longer candidates use the base64 entropy floor.
func Classify(s string) Charset {
	hexOnly, base64Only, base62Only, alnumOnly := true, true, true, true
	hasURLSafePunctuation, hasStandardBase64Punctuation := false, false
	for i := 0; i < len(s); i++ {
		c := s[i]
		isAlnum := (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
		if !isAlnum {
			alnumOnly = false
			base62Only = false
		}
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			hexOnly = false
		}
		if !(isAlnum || c == '+' || c == '/' || c == '=' || c == '-' || c == '_') {
			base64Only = false
		}
		if c == '-' || c == '_' {
			hasURLSafePunctuation = true
		}
		if c == '+' || c == '/' || c == '=' {
			hasStandardBase64Punctuation = true
		}
	}
	switch {
	case hexOnly:
		return Hex
	case base62Only:
		return Base62
	case base64Only:
		if hasURLSafePunctuation && !hasStandardBase64Punctuation && len(s) < MinTokenLen {
			return Other
		}
		return Base64
	case alnumOnly:
		return Alnum
	default:
		return Other
	}
}

// Floor returns the charset-specific entropy floor from the architecture.
func Floor(c Charset) float64 {
	switch c {
	case Hex:
		return 3.0
	case Base64:
		return 4.0
	case Base62, Alnum:
		return 4.2
	default:
		return math.Inf(1)
	}
}

// Candidate reports whether s looks like a raw secret token.
func Candidate(s string) bool {
	if len(s) < MinTokenLen || len(s) > 4096 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
			c == '+' || c == '/' || c == '=' || c == '-' || c == '_') {
			return false
		}
	}
	// '=' is base64 padding only at the end. An interior '=' means the token
	// is an env-style assignment such as DATABASE_URL=postgres, not a value.
	if i := strings.IndexByte(s, '='); i >= 0 && strings.Trim(s[i:], "=") != "" {
		return false
	}
	return true
}

// IsHighEntropy reports whether the token clears its charset floor.
func IsHighEntropy(s string) bool {
	c := Classify(s)
	if c == Other {
		return false
	}
	return Shannon(s) >= Floor(c)
}

// IsLikelyBenign rejects shapes that are almost never credentials: pure decimal
// runs, UUIDs, ISO timestamps, long single-character runs and package-integrity
// digests.
func IsLikelyBenign(s string) bool {
	if len(s) == 0 {
		return true
	}
	lower := strings.ToLower(s)
	for _, prefix := range []string{"sha1-", "sha256-", "sha384-", "sha512-"} {
		if strings.HasPrefix(lower, prefix) {
			return true
		}
	}
	allDigits := true
	distinct := map[byte]bool{}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			allDigits = false
		}
		distinct[s[i]] = true
	}
	if allDigits {
		return true
	}
	if len(distinct) <= 4 && len(s) >= 20 {
		return true
	}
	if len(s) == 36 && s[8] == '-' && s[13] == '-' && s[18] == '-' && s[23] == '-' {
		return true
	}
	return false
}
