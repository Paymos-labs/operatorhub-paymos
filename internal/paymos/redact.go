package paymos

import (
	"sort"
	"strings"
)

const (
	redactedPlaceholder  = "[REDACTED]"
	minExtraSecretLength = 6
)

var (
	// Ordered longest-first for deterministic single-pass prefix matching.
	caseInsensitiveSecretPrefixes = []struct {
		prefix       string
		allowMaskEnd bool // preserve pk_live_**** / pk_test_**** / rk_live_**** / rk_test_****
	}{
		{"pk_live_", true},
		{"pk_test_", true},
		{"rk_live_", true},
		{"rk_test_", true},
		{"sk_live_", false},
		{"sk_test_", false},
		{"rs_live_", false},
		{"rs_test_", false},
		{"wgt_live_", false},
		{"wgt_test_", false},
		{"whsec_", false},
	}

	caseSensitiveLowerPrefixes = []string{
		"pk_",
		"rk_",
		"sk_",
		"rs_",
		"wgt_",
	}
)

// RedactSecrets redacts Paymos HMAC-SHA256 Authorization credentials, webhook
// v1 digests (including spaced "v1 = <64-hex>"), Paymos credential prefixes
// (pk_, rk_, sk_, rs_, whsec_, wgt_), and any caller-supplied secret literals
// in guaranteed linear O(n) time (zero backtracking / ReDoS-safe).
//
// Preserves plain prose containing "HMAC-SHA256", existing "[REDACTED]" markers,
// safe key masks ("pk_test_****"), and JSON delimiters including escaped `\"`.
func RedactSecrets(text string, extraSecrets ...string) string {
	if text == "" {
		return ""
	}

	normalizedSecrets := normalizeExtraSecrets(extraSecrets)

	var out strings.Builder
	out.Grow(len(text))

	n := len(text)
	for i := 0; i < n; {
		// 1. Preserve existing [REDACTED] placeholders verbatim.
		if strings.HasPrefix(text[i:], redactedPlaceholder) {
			out.WriteString(redactedPlaceholder)
			i += len(redactedPlaceholder)
			continue
		}

		// 2. Redact "HMAC-SHA256 <key>:<sig>" while preserving plain prose and JSON \".
		if end, ok := matchHMACAuth(text, i); ok {
			out.WriteString("HMAC-SHA256 [REDACTED]")
			i = end
			continue
		}

		// 3. Redact webhook "v1 = <64-hex>" (optional spaces around '=') with boundary checks.
		if end, ok := matchWebhookV1(text, i); ok {
			out.WriteString("v1=[REDACTED]")
			i = end
			continue
		}

		// 4. Redact explicit caller-supplied secret literals (case-insensitive, longest-first).
		if end, ok := matchExtraSecret(text, i, normalizedSecrets); ok {
			out.WriteString(redactedPlaceholder)
			i = end
			continue
		}

		// 5. Redact prefixed Paymos credentials with boundary check and safe-mask preservation.
		if end, preserve, ok := matchPrefixedCredential(text, i); ok {
			if preserve {
				out.WriteString(text[i:end])
			} else {
				out.WriteString(redactedPlaceholder)
			}
			i = end
			continue
		}

		out.WriteByte(text[i])
		i++
	}

	return out.String()
}

// MaskKeyID returns a non-sensitive prefix-only mask (e.g., "pk_test_****").
func MaskKeyID(apiKey string) string {
	for _, prefix := range []string{"pk_live_", "pk_test_", "rk_live_", "rk_test_"} {
		if strings.HasPrefix(apiKey, prefix) {
			return prefix + "****"
		}
	}
	return "****"
}

func normalizeExtraSecrets(secrets []string) []string {
	if len(secrets) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(secrets)*2)
	var out []string
	for _, s := range secrets {
		trimmed := strings.TrimSpace(s)
		if len(trimmed) < minExtraSecretLength {
			continue
		}
		for _, candidate := range []string{s, trimmed} {
			lower := strings.ToLower(candidate)
			if len(lower) < minExtraSecretLength || lower == strings.ToLower(redactedPlaceholder) {
				continue
			}
			if _, ok := seen[lower]; !ok {
				seen[lower] = struct{}{}
				out = append(out, lower)
			}
		}
	}
	sort.Slice(out, func(i, j int) bool {
		return len(out[i]) > len(out[j])
	})
	return out
}

func matchHMACAuth(s string, i int) (int, bool) {
	const scheme = "hmac-sha256"
	n := len(s)
	if i+len(scheme) >= n {
		return 0, false
	}
	if i > 0 && isASCIIAlphaNum(s[i-1]) {
		return 0, false
	}
	if !strings.EqualFold(s[i:i+len(scheme)], scheme) {
		return 0, false
	}
	j := i + len(scheme)
	// Require at least one space or tab (never newline) before credentials.
	spaceStart := j
	for j < n && (s[j] == ' ' || s[j] == '\t') {
		j++
	}
	if j == spaceStart || j >= n {
		return 0, false
	}

	// Handle already-redacted "HMAC-SHA256 [REDACTED]" while still redacting
	// partially redacted "HMAC-SHA256 [REDACTED]:<sig>" tokens.
	if strings.HasPrefix(s[j:], redactedPlaceholder) {
		after := j + len(redactedPlaceholder)
		if after+1 < n && s[after] == ':' && !isTokenStop(s[after+1]) {
			sigStart := after + 1
			sigEnd := sigStart
			for sigEnd < n && !isTokenStop(s[sigEnd]) {
				sigEnd++
			}
			sigEnd = trimTrailingSentencePunct(s, sigStart, sigEnd)
			if sigEnd > sigStart {
				return sigEnd, true
			}
		}
		if after == n || isTokenStop(s[after]) || isSentencePunct(s[after]) {
			return after, true
		}
	}

	// Scan <key>:<sig> stopping before whitespace, quotes, backslashes, or JSON/header delimiters.
	keyStart := j
	for j < n && s[j] != ':' && !isTokenStop(s[j]) {
		if s[j] <= 0x20 || s[j] >= 0x7f {
			return 0, false
		}
		j++
	}
	if j == keyStart || j >= n || s[j] != ':' {
		// Plain prose like "HMAC-SHA256 signing" has no key:sig token; preserve it.
		return 0, false
	}
	j++ // consume ':'
	sigStart := j
	for j < n && !isTokenStop(s[j]) {
		j++
	}
	j = trimTrailingSentencePunct(s, sigStart, j)
	if j == sigStart {
		return 0, false
	}
	return j, true
}

func matchWebhookV1(s string, i int) (int, bool) {
	n := len(s)
	if i+67 > n { // minimum: "v1=" (3) + 64 hex chars
		return 0, false
	}
	if i > 0 && (isASCIIAlphaNum(s[i-1]) || s[i-1] == '_') {
		return 0, false
	}
	if (s[i] != 'v' && s[i] != 'V') || s[i+1] != '1' {
		return 0, false
	}
	j := i + 2
	for j < n && (s[j] == ' ' || s[j] == '\t') {
		j++
	}
	if j >= n || s[j] != '=' {
		return 0, false
	}
	j++
	for j < n && (s[j] == ' ' || s[j] == '\t') {
		j++
	}
	if j+64 > n {
		return 0, false
	}
	for k := 0; k < 64; k++ {
		if !isHexDigit(s[j+k]) {
			return 0, false
		}
	}
	end := j + 64
	if end < n && isHexDigit(s[end]) {
		return 0, false
	}
	return end, true
}

func matchExtraSecret(s string, i int, lowerSecrets []string) (int, bool) {
	n := len(s)
	for _, sec := range lowerSecrets {
		if i+len(sec) <= n && strings.EqualFold(s[i:i+len(sec)], sec) {
			return i + len(sec), true
		}
	}
	return 0, false
}

func matchPrefixedCredential(s string, i int) (end int, preserve bool, ok bool) {
	if i > 0 && isASCIIAlphaNum(s[i-1]) {
		return 0, false, false
	}
	n := len(s)

	for _, rule := range caseInsensitiveSecretPrefixes {
		plen := len(rule.prefix)
		if i+plen < n && strings.EqualFold(s[i:i+plen], rule.prefix) {
			j := i + plen
			for j < n && !isTokenStop(s[j]) {
				j++
			}
			j = trimTrailingSentencePunct(s, i+plen, j)
			if j == i+plen {
				return 0, false, false
			}
			rem := s[i+plen : j]
			if rule.allowMaskEnd && rem == "****" {
				return j, true, true
			}
			return j, false, true
		}
	}

	for _, prefix := range caseSensitiveLowerPrefixes {
		plen := len(prefix)
		if i+plen < n && strings.HasPrefix(s[i:], prefix) {
			j := i + plen
			for j < n && !isTokenStop(s[j]) {
				j++
			}
			j = trimTrailingSentencePunct(s, i+plen, j)
			if j == i+plen {
				return 0, false, false
			}
			return j, false, true
		}
	}

	return 0, false, false
}

func isSentencePunct(b byte) bool {
	return b == '.' || b == '!' || b == '?' || b == ':'
}

func trimTrailingSentencePunct(s string, start, end int) int {
	for end > start && isSentencePunct(s[end-1]) {
		end--
	}
	return end
}

func isASCIIAlphaNum(b byte) bool {
	return (b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z') || (b >= '0' && b <= '9')
}

// isTokenStop marks characters that terminate a credential token so JSON quotes,
// escaped JSON `\"`, commas, semicolons, closing brackets, and whitespace stay intact.
func isTokenStop(b byte) bool {
	if b <= 0x20 || b == 0x7f {
		return true
	}
	switch b {
	case ',', ';', '"', '\'', '\\', '}', ']', ')':
		return true
	default:
		return false
	}
}
