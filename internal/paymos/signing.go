package paymos

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"
)

var (
	disallowedAPIKeyPrefixes = []string{
		"sk_live_", "sk_test_", "rs_live_", "rs_test_", "sk_", "rs_",
		"wgt_live_", "wgt_test_", "wgt_",
		"whsec_",
	}
	bareAPIKeyPrefixes = map[string]struct{}{
		"pk_live_": {},
		"pk_test_": {},
		"rk_live_": {},
		"rk_test_": {},
		"pk_":      {},
		"rk_":      {},
	}
	disallowedAPISecretPrefixes = []string{
		"pk_live_", "pk_test_", "pk_",
		"rk_live_", "rk_test_", "rk_",
		"wgt_live_", "wgt_test_", "wgt_",
		"whsec_",
	}
	bareAPISecretPrefixes = map[string]struct{}{
		"sk_live_": {},
		"sk_test_": {},
		"rs_live_": {},
		"rs_test_": {},
		"sk_":      {},
		"rs_":      {},
	}
)

// SignedRequest holds canonical Paymos Merchant API HMAC-SHA256 authentication output.
type SignedRequest struct {
	Timestamp       string
	BodySHA256      string
	StringToSign    string
	Signature       string
	Authorization   string
	Headers         map[string]string
}

// String returns a redacted representation safe for logging.
func (s SignedRequest) String() string {
	return fmt.Sprintf(
		"SignedRequest{Timestamp:%q BodySHA256:%q Signature:\"[REDACTED]\" Authorization:\"HMAC-SHA256 [REDACTED]\"}",
		s.Timestamp,
		s.BodySHA256,
	)
}

// GoString returns a redacted representation safe for %#v formatting.
func (s SignedRequest) GoString() string {
	return s.String()
}

// SHA256Hex returns lowercase hex SHA-256 of exact body bytes, or "" when body is empty.
// Paymos wire contract NEVER hashes an empty body to e3b0c442...
func SHA256Hex(body []byte) string {
	if len(body) == 0 {
		return ""
	}
	sum := sha256.Sum256(body)
	return hex.EncodeToString(sum[:])
}

// ValidateAPIKey validates a Paymos API key format and rejects secret, widget,
// webhook, or bare prefixes.
func ValidateAPIKey(apiKey string) error {
	if apiKey == "" {
		return errors.New("api key must not be empty")
	}
	for i := 0; i < len(apiKey); i++ {
		b := apiKey[i]
		if b <= 0x20 || b >= 0x7f || b == ':' {
			return errors.New("api key must be printable ASCII without whitespace, colons, or control characters")
		}
	}
	lower := strings.ToLower(apiKey)
	for _, prefix := range disallowedAPIKeyPrefixes {
		if strings.HasPrefix(lower, prefix) {
			return errors.New("api key must not use a secret, widget, or webhook key prefix")
		}
	}
	if _, bare := bareAPIKeyPrefixes[lower]; bare {
		return errors.New("api key must include key material after its prefix")
	}
	return nil
}

// ValidateAPISecret validates a Paymos API signing secret and rejects swapped
// public, payout, widget, or webhook prefixes.
func ValidateAPISecret(apiSecret string) error {
	if apiSecret == "" || !utf8.ValidString(apiSecret) {
		return errors.New("api secret must be non-empty valid UTF-8")
	}
	if containsWhitespaceOrControl(apiSecret) {
		return errors.New("api secret must not contain whitespace or control characters")
	}
	lower := strings.ToLower(apiSecret)
	for _, prefix := range disallowedAPISecretPrefixes {
		if strings.HasPrefix(lower, prefix) {
			return errors.New("api secret must not use an API key, widget token, or webhook prefix")
		}
	}
	if _, bare := bareAPISecretPrefixes[lower]; bare {
		return errors.New("api secret must include secret material after its prefix")
	}
	return nil
}

// CanonicalQuery encodes url.Values per the Paymos HMAC wire contract:
// RFC 3986 percent-encoding, sorted encoded keys, sorted encoded repeated values,
// with a leading "?" when non-empty and "" when empty.
func CanonicalQuery(params url.Values) (string, error) {
	if len(params) == 0 {
		return "", nil
	}
	type pair struct {
		k string
		v string
	}
	var pairs []pair
	for k, vals := range params {
		if k == "" || !utf8.ValidString(k) || containsControlOrC1(k) {
			return "", errors.New("query key must be non-empty valid UTF-8 without control characters")
		}
		if len(vals) == 0 {
			return "", errors.New("query parameter value list must not be empty")
		}
		ek := RFC3986Escape(k)
		for _, v := range vals {
			if v == "" || !utf8.ValidString(v) || containsControlOrC1(v) {
				return "", errors.New("query value must be non-empty valid UTF-8 without control characters")
			}
			pairs = append(pairs, pair{k: ek, v: RFC3986Escape(v)})
		}
	}
	if len(pairs) == 0 {
		return "", nil
	}
	sort.Slice(pairs, func(i, j int) bool {
		if pairs[i].k != pairs[j].k {
			return pairs[i].k < pairs[j].k
		}
		return pairs[i].v < pairs[j].v
	})
	var b strings.Builder
	b.WriteByte('?')
	for i, p := range pairs {
		if i > 0 {
			b.WriteByte('&')
		}
		b.WriteString(p.k)
		b.WriteByte('=')
		b.WriteString(p.v)
	}
	return b.String(), nil
}

// CanonicalQueryString validates and canonicalizes a raw query string (with or
// without leading "?") using RFC 3986 encode-before-sort semantics.
func CanonicalQueryString(raw string) (string, error) {
	if raw == "" || raw == "?" {
		return "", nil
	}
	if !isPrintableASCIIWithoutSpace(raw) || strings.Contains(raw, "#") {
		return "", errors.New("query string must be printable ASCII without whitespace, controls, or '#'")
	}
	trimmed := strings.TrimPrefix(raw, "?")
	if trimmed == "" {
		return "", nil
	}
	if strings.Contains(trimmed, "?") {
		return "", errors.New("query string must not contain multiple '?' characters")
	}

	params := make(url.Values)
	for _, seg := range strings.Split(trimmed, "&") {
		eq := strings.IndexByte(seg, '=')
		if eq <= 0 || eq == len(seg)-1 {
			return "", errors.New("each query parameter must be formatted as non-empty key=value")
		}
		rawK := seg[:eq]
		rawV := seg[eq+1:]
		decK, ok := percentDecodeOnce(rawK)
		if !ok || decK == "" || containsControlOrC1(decK) {
			return "", errors.New("query parameter key has invalid percent-encoding or control characters")
		}
		decV, ok := percentDecodeOnce(rawV)
		if !ok || decV == "" || containsControlOrC1(decV) {
			return "", errors.New("query parameter value has invalid percent-encoding or control characters")
		}
		params.Add(decK, decV)
	}
	return CanonicalQuery(params)
}

// NormalizeQueryString validates a pre-formatted query string and guarantees a
// leading "?" when non-empty.
func NormalizeQueryString(raw string) (string, error) {
	if raw == "" || raw == "?" {
		return "", nil
	}
	if !isPrintableASCIIWithoutSpace(raw) || strings.Contains(raw, "#") {
		return "", errors.New("query string must be printable ASCII without whitespace, controls, or '#'")
	}
	trimmed := strings.TrimPrefix(raw, "?")
	if trimmed == "" {
		return "", nil
	}
	if strings.Contains(trimmed, "?") {
		return "", errors.New("query string must not contain multiple '?' characters")
	}
	if hasMalformedPercentEscape(trimmed) {
		return "", errors.New("query string contains malformed percent-encoding")
	}
	return "?" + trimmed, nil
}

// StringToSign builds the canonical Paymos Merchant API string-to-sign:
//
//	{timestamp}\n{UPPERCASE_METHOD}\n{path}\n{query_with_optional_leading_question_mark}\n{body_hash}
func StringToSign(timestamp int64, method, path, query string, body []byte) (string, error) {
	if timestamp < 1 || timestamp > MaxUnixTimestamp {
		return "", errors.New("timestamp must be a positive Unix epoch second")
	}
	if !isAlphaASCII(method) {
		return "", errors.New("HTTP method must be a non-empty ASCII alphabetic token")
	}
	cleanPath, err := ValidateRequestPath(path)
	if err != nil {
		return "", err
	}
	normQuery, err := CanonicalQueryString(query)
	if err != nil {
		return "", err
	}
	tsStr := strconv.FormatInt(timestamp, 10)
	bodyHash := SHA256Hex(body)
	return tsStr + "\n" + strings.ToUpper(method) + "\n" + cleanPath + "\n" + normQuery + "\n" + bodyHash, nil
}

// SignRequest computes canonical Paymos Merchant API HMAC-SHA256 authentication headers:
//   - Authorization: HMAC-SHA256 {api_key}:{base64_hmac_sha256}
//   - X-Request-Timestamp: {unix_seconds}
func SignRequest(apiKey, apiSecret string, timestamp int64, method, path, query string, body []byte) (SignedRequest, error) {
	if err := ValidateAPIKey(apiKey); err != nil {
		return SignedRequest{}, err
	}
	if err := ValidateAPISecret(apiSecret); err != nil {
		return SignedRequest{}, err
	}
	canonical, err := StringToSign(timestamp, method, path, query, body)
	if err != nil {
		return SignedRequest{}, err
	}
	tsStr := strconv.FormatInt(timestamp, 10)
	bodyHash := SHA256Hex(body)

	mac := hmac.New(sha256.New, []byte(apiSecret))
	_, _ = mac.Write([]byte(canonical))
	sig := base64.StdEncoding.EncodeToString(mac.Sum(nil))
	auth := AuthorizationScheme + " " + apiKey + ":" + sig

	return SignedRequest{
		Timestamp:     tsStr,
		BodySHA256:    bodyHash,
		StringToSign:  canonical,
		Signature:     sig,
		Authorization: auth,
		Headers: map[string]string{
			"Authorization":        auth,
			RequestTimestampHeader: tsStr,
		},
	}, nil
}

// BuildRequestURL validates the strict https://api.paymos.io origin, path
// traversal safety, and query string before constructing the outbound URL.
func BuildRequestURL(baseURL, path, query string) (string, error) {
	origin, err := ValidateAPIBaseURL(baseURL)
	if err != nil {
		return "", err
	}
	cleanPath, err := ValidateRequestPath(path)
	if err != nil {
		return "", err
	}
	normQuery, err := CanonicalQueryString(query)
	if err != nil {
		return "", err
	}
	return origin + cleanPath + normQuery, nil
}

// RFC3986Escape percent-encodes a UTF-8 string keeping only unreserved RFC 3986
// characters (A-Z, a-z, 0-9, '-', '_', '.', '~') literal and using uppercase hex.
func RFC3986Escape(s string) string {
	const upperHex = "0123456789ABCDEF"
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'A' && c <= 'Z') ||
			(c >= 'a' && c <= 'z') ||
			(c >= '0' && c <= '9') ||
			c == '-' || c == '_' || c == '.' || c == '~' {
			b.WriteByte(c)
		} else {
			b.WriteByte('%')
			b.WriteByte(upperHex[c>>4])
			b.WriteByte(upperHex[c&0x0f])
		}
	}
	return b.String()
}

func isAlphaASCII(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z')) {
			return false
		}
	}
	return true
}

func containsWhitespaceOrControl(s string) bool {
	for _, r := range s {
		if r <= 0x20 || (r >= 0x7f && r <= 0x9f) {
			return true
		}
		if r == '\u00a0' || r == '\u2028' || r == '\u2029' || r == '\ufeff' {
			return true
		}
	}
	return false
}
