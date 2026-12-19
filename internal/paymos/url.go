package paymos

import (
	"errors"
	"net/url"
	"strings"
	"unicode/utf8"
)

const httpsSchemePrefix = "https://"

var checkoutSecretMarkers = []string{
	"pk_live_",
	"pk_test_",
	"rk_live_",
	"rk_test_",
	"sk_live_",
	"sk_test_",
	"rs_live_",
	"rs_test_",
	"wgt_live_",
	"wgt_test_",
	"whsec_",
	"pk_",
	"rk_",
	"sk_",
	"rs_",
	"wgt_",
}

// ValidateAPIBaseURL strictly locks the Paymos Merchant API base URL to
// https://api.paymos.io (optional single trailing slash normalized away).
// Rejects non-HTTPS schemes, other hosts, embedded credentials, explicit ports,
// non-root paths, query strings, fragments, backslashes, whitespace, and control bytes.
func ValidateAPIBaseURL(raw string) (string, error) {
	if raw == "" {
		return "", errors.New("API base URL must not be empty")
	}
	if !isPrintableASCIIWithoutSpace(raw) {
		return "", errors.New("API base URL must contain printable ASCII without whitespace or control characters")
	}
	if strings.ContainsAny(raw, `\?#`) {
		return "", errors.New("API base URL must not contain backslashes, query strings, or fragments")
	}
	if len(raw) < len(httpsSchemePrefix) || !strings.EqualFold(raw[:len(httpsSchemePrefix)], httpsSchemePrefix) {
		return "", errors.New("API base URL must use https://")
	}

	rest := raw[len(httpsSchemePrefix):]
	if strings.Contains(rest, "@") {
		return "", errors.New("API base URL must not contain embedded credentials")
	}

	authority := rest
	pathPart := ""
	if idx := strings.IndexByte(rest, '/'); idx != -1 {
		authority = rest[:idx]
		pathPart = rest[idx:]
	}
	if pathPart != "" && pathPart != "/" {
		return "", errors.New("API base URL must be a root origin without a path prefix")
	}
	if strings.ContainsAny(authority, ":[]") {
		return "", errors.New("API base URL must not specify an explicit port or IPv6 literal")
	}
	if !strings.EqualFold(authority, "api.paymos.io") {
		return "", errors.New("API base URL must be strictly https://api.paymos.io")
	}

	return CanonicalAPIBaseURL, nil
}

// ValidateRequestPath validates a Paymos API request path against dot-segment
// traversal, encoded traversal (single or multi-pass), control characters,
// non-ASCII bytes, and malformed percent-encoding.
func ValidateRequestPath(path string) (string, error) {
	if path == "" || !strings.HasPrefix(path, "/") || strings.HasPrefix(path, "//") {
		return "", errors.New("request path must start with a single '/'")
	}
	for i := 0; i < len(path); i++ {
		b := path[i]
		if b <= 0x20 || b >= 0x7f {
			return "", errors.New("request path must contain printable ASCII without whitespace or control characters")
		}
		switch b {
		case '?', '#', '\\', '"', '<', '>', '{', '}', '|', '^', '`':
			return "", errors.New("request path contains disallowed characters")
		}
	}
	if hasMalformedPercentEscape(path) {
		return "", errors.New("request path contains malformed percent-encoding")
	}

	segments := strings.Split(path, "/")
	for _, seg := range segments {
		forms, ok := iterativelyDecodePercent(seg, MaxPercentDecodePasses)
		if !ok {
			return "", errors.New("request path contains malformed or excessively nested percent-encoding")
		}
		for _, form := range forms {
			if form == "." || form == ".." {
				return "", errors.New("request path must not contain dot-segment traversal")
			}
			if strings.ContainsAny(form, `/\`) {
				return "", errors.New("request path segment must not contain encoded path separators")
			}
			if containsControlOrC1(form) {
				return "", errors.New("request path segment must not contain control characters")
			}
		}
	}
	return path, nil
}

// ValidateCheckoutURL strictly validates a Paymos Hosted Checkout URL against
// the canonical allowlist:
//   - https://checkout.paymos.io/invoice/{safeId}
//   - https://pay.paymos.io/i/{safeId}
//
// where {safeId} is 1..128 ASCII [A-Za-z0-9_-] characters. Rejects non-HTTPS,
// other hosts (including apex paymos.io), credentials, ports, IP literals,
// query strings, fragments, backslashes, dot-segments, malformed/nested
// percent-encoding, control bytes, and any embedded Paymos secret markers.
func ValidateCheckoutURL(raw string) (string, error) {
	if raw == "" {
		return "", errors.New("checkout URL must not be empty")
	}
	if !isPrintableASCIIWithoutSpace(raw) {
		return "", errors.New("checkout URL must contain printable ASCII without whitespace or control characters")
	}
	if strings.ContainsAny(raw, `\?#`) {
		return "", errors.New("checkout URL must not contain backslashes, query strings, or fragments")
	}
	if len(raw) < len(httpsSchemePrefix) || !strings.EqualFold(raw[:len(httpsSchemePrefix)], httpsSchemePrefix) {
		return "", errors.New("checkout URL must use https://")
	}

	forms, ok := iterativelyDecodePercent(raw, MaxPercentDecodePasses)
	if !ok {
		return "", errors.New("checkout URL contains malformed or excessively nested percent-encoding")
	}
	for _, form := range forms {
		if containsControlOrC1(form) {
			return "", errors.New("checkout URL must not contain control characters")
		}
		if containsCheckoutSecretMarker(form) {
			return "", errors.New("checkout URL must not contain secret or widget key material")
		}
	}

	rest := raw[len(httpsSchemePrefix):]
	slash := strings.IndexByte(rest, '/')
	if slash <= 0 {
		return "", errors.New("checkout URL must include host and invoice path")
	}
	authority := rest[:slash]
	pathPart := rest[slash:]

	if strings.ContainsAny(authority, "@:[]") {
		return "", errors.New("checkout URL must not contain credentials, custom ports, or IP literals")
	}

	host := strings.ToLower(authority)
	if host != "checkout.paymos.io" && host != "pay.paymos.io" {
		return "", errors.New("checkout URL host must be checkout.paymos.io or pay.paymos.io")
	}

	if _, err := ValidateRequestPath(pathPart); err != nil {
		return "", errors.New("checkout URL path failed traversal validation")
	}

	var id string
	switch host {
	case "checkout.paymos.io":
		if !strings.HasPrefix(pathPart, "/invoice/") {
			return "", errors.New("checkout.paymos.io URL must use /invoice/{id}")
		}
		id = pathPart[len("/invoice/"):]
	case "pay.paymos.io":
		if !strings.HasPrefix(pathPart, "/i/") {
			return "", errors.New("pay.paymos.io URL must use /i/{id}")
		}
		id = pathPart[len("/i/"):]
	}

	if !isSafeCheckoutID(id) {
		return "", errors.New("checkout URL invoice ID must be 1..128 ASCII [A-Za-z0-9_-] characters")
	}

	// Double-check against net/url parsing for complete authority/path agreement.
	parsed, err := url.Parse(raw)
	if err != nil || !strings.EqualFold(parsed.Scheme, "https") || parsed.User != nil ||
		parsed.Port() != "" || !strings.EqualFold(parsed.Hostname(), host) ||
		parsed.Path != pathPart || parsed.RawQuery != "" || parsed.Fragment != "" {
		return "", errors.New("checkout URL failed strict URL normalization check")
	}

	return "https://" + host + pathPart, nil
}

// IsValidCheckoutURL reports whether raw is a valid Paymos Hosted Checkout URL.
func IsValidCheckoutURL(raw string) bool {
	_, err := ValidateCheckoutURL(raw)
	return err == nil
}

func isSafeCheckoutID(id string) bool {
	if len(id) < 1 || len(id) > 128 {
		return false
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		isValid := (c >= 'A' && c <= 'Z') ||
			(c >= 'a' && c <= 'z') ||
			(c >= '0' && c <= '9') ||
			c == '_' || c == '-'
		if !isValid {
			return false
		}
	}
	return true
}

// containsCheckoutSecretMarker matches Paymos key/secret prefixes ONLY at
// non-alphanumeric token boundaries (start of string or preceded by a
// non-alphanumeric character such as '/', '_', '-', etc.) so legitimate invoice
// IDs containing substrings like "inv_orders_123", "inv_users_789",
// "inv_task_1", or "inv_work_42" are never falsely rejected.
func containsCheckoutSecretMarker(s string) bool {
	lower := strings.ToLower(s)
	n := len(lower)
	for i := 0; i < n; i++ {
		if i > 0 && isASCIIAlphaNum(lower[i-1]) {
			continue
		}
		rem := lower[i:]
		for _, marker := range checkoutSecretMarkers {
			if strings.HasPrefix(rem, marker) {
				return true
			}
		}
	}
	return false
}

func isPrintableASCIIWithoutSpace(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] <= 0x20 || s[i] >= 0x7f {
			return false
		}
	}
	return true
}

func containsControlOrC1(s string) bool {
	for _, r := range s {
		if r <= 0x1f || (r >= 0x7f && r <= 0x9f) {
			return true
		}
	}
	return false
}

func hasMalformedPercentEscape(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] == '%' {
			if i+2 >= len(s) || !isHexDigit(s[i+1]) || !isHexDigit(s[i+2]) {
				return true
			}
			i += 2
		}
	}
	return false
}

func isHexDigit(b byte) bool {
	return (b >= '0' && b <= '9') || (b >= 'a' && b <= 'f') || (b >= 'A' && b <= 'F')
}

func percentDecodeOnce(s string) (string, bool) {
	if hasMalformedPercentEscape(s) {
		return "", false
	}
	var buf strings.Builder
	buf.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if s[i] == '%' {
			hi := fromHex(s[i+1])
			lo := fromHex(s[i+2])
			buf.WriteByte((hi << 4) | lo)
			i += 2
		} else {
			buf.WriteByte(s[i])
		}
	}
	decoded := buf.String()
	if !utf8.ValidString(decoded) {
		return "", false
	}
	return decoded, true
}

func fromHex(b byte) byte {
	switch {
	case b >= '0' && b <= '9':
		return b - '0'
	case b >= 'a' && b <= 'f':
		return b - 'a' + 10
	case b >= 'A' && b <= 'F':
		return b - 'A' + 10
	default:
		return 0
	}
}

// iterativelyDecodePercent decodes percent-escapes up to maxPasses until a
// fixed point is reached. Returns all observed forms (raw plus each pass) or
// false if any pass has malformed escapes, invalid UTF-8, or fails to stabilize.
func iterativelyDecodePercent(s string, maxPasses int) ([]string, bool) {
	forms := make([]string, 0, maxPasses+1)
	forms = append(forms, s)
	cur := s
	for range maxPasses {
		next, ok := percentDecodeOnce(cur)
		if !ok {
			return nil, false
		}
		if next == cur {
			return forms, true
		}
		forms = append(forms, next)
		cur = next
	}
	finalCheck, ok := percentDecodeOnce(cur)
	if !ok || finalCheck != cur {
		return nil, false
	}
	return forms, true
}
