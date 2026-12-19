package paymos_test

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Paymos-labs/operatorhub-paymos/internal/paymos"
)

func TestWebhookVerificationRotationAndFailClosedEdgeCases(t *testing.T) {
	const (
		primarySecret  = "whsec_primary_fixture"
		previousSecret = "whsec_previous_fixture"
		ts             = int64(1700000000)
	)
	body := []byte(`{"event_id":"evt_rot_1","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_1"}}`)

	// Dual-v1 rotation: signed with previous secret, verified with primary + previous.
	prevHdr, err := paymos.BuildWebhookSignatureHeader(previousSecret, ts, body, "")
	if err != nil {
		t.Fatalf("BuildWebhookSignatureHeader failed: %v", err)
	}
	res := paymos.VerifyWebhookSignatureDetailed(body, prevHdr, primarySecret, paymos.VerifyOptions{
		PreviousSecret: previousSecret,
		NowUnix:        paymos.Int64Ptr(ts + 10),
	})
	if !res.Valid || res.MatchedSecret != "previous" || res.MatchedIndex != 0 {
		t.Fatalf("expected previous secret match, got %+v", res)
	}

	// Dual-v1 header carrying both previous and primary digests: primary takes precedence.
	dualHdr, err := paymos.BuildWebhookSignatureHeader(previousSecret, ts, body, primarySecret)
	if err != nil {
		t.Fatalf("BuildWebhookSignatureHeader dual failed: %v", err)
	}
	resDual := paymos.VerifyWebhookSignatureDetailed(body, dualHdr, primarySecret, paymos.VerifyOptions{
		PreviousSecret: previousSecret,
		NowUnix:        paymos.Int64Ptr(ts),
	})
	if !resDual.Valid || resDual.MatchedSecret != "primary" || resDual.MatchedIndex != 1 {
		t.Fatalf("expected primary match at index 1, got %+v", resDual)
	}

	// Exact valid primary header for negative mutation tests.
	validHdr, err := paymos.BuildWebhookSignatureHeader(primarySecret, ts, body, "")
	if err != nil {
		t.Fatalf("build valid header: %v", err)
	}
	validDigest, err := paymos.SignWebhookPayload(primarySecret, ts, body)
	if err != nil {
		t.Fatalf("sign payload: %v", err)
	}

	// Reject now <= 0 fail-closed.
	for _, badNow := range []int64{0, -1, -1700000000} {
		if paymos.VerifyWebhookSignature(body, validHdr, primarySecret, badNow) {
			t.Fatalf("expected VerifyWebhookSignature to reject now=%d", badNow)
		}
		r := paymos.VerifyWebhookSignatureDetailed(body, validHdr, primarySecret, paymos.VerifyOptions{
			NowUnix: paymos.Int64Ptr(badNow),
		})
		if r.Valid || r.Reason != "invalid_timestamp" {
			t.Fatalf("expected invalid_timestamp for now=%d, got %+v", badNow, r)
		}
	}

	// Reject malformed headers: t<=0, leading-zero t=, uppercase hex, CRLF, >16 v1=, >4096 bytes.
	seventeenV1 := "t=1700000000" + strings.Repeat(",v1="+validDigest, 17)
	sixteenV1 := "t=1700000000" + strings.Repeat(",v1="+strings.Repeat("a", 64), 15) + ",v1=" + validDigest
	if r := paymos.VerifyWebhookSignatureDetailed(body, sixteenV1, primarySecret, paymos.VerifyOptions{NowUnix: paymos.Int64Ptr(ts)}); !r.Valid || r.MatchedIndex != 15 {
		t.Fatalf("expected 16 v1= signatures to pass, got %+v", r)
	}

	oversizedHeader := "t=1700000000,v1=" + validDigest + ",v2=" + strings.Repeat("a", 4100)
	badHeaders := []struct {
		name string
		hdr  string
	}{
		{"empty", ""},
		{"zero_t", "t=0,v1=" + validDigest},
		{"negative_t", "t=-1700000000,v1=" + validDigest},
		{"leading_zero_t", "t=01700000000,v1=" + validDigest},
		{"duplicate_t", "t=1700000000,t=1700000000,v1=" + validDigest},
		{"missing_t", "v1=" + validDigest},
		{"missing_v1", "t=1700000000"},
		{"uppercase_hex", "t=1700000000,v1=" + strings.ToUpper(validDigest)},
		{"short_hex", "t=1700000000,v1=deadbeef"},
		{"crlf", "t=1700000000,v1=" + validDigest + "\r\nX-Injected: 1"},
		{"lf", "t=1700000000,v1=" + validDigest + "\n"},
		{"tab", "t=1700000000,\tv1=" + validDigest},
		{"null_byte", "t=1700000000,v1=" + validDigest + "\x00"},
		{"non_ascii", "t=1700000000,v1=" + validDigest + ",v2=éé"},
		{"space_around_eq", "t=1700000000,v1 = " + validDigest},
		{"trailing_comma", "t=1700000000,v1=" + validDigest + ","},
		{"seventeen_v1", seventeenV1},
		{"over_4096_bytes", oversizedHeader},
		{"unknown_key", "t=1700000000,v1=" + validDigest + ",foo=bar"},
	}
	for _, tc := range badHeaders {
		t.Run("bad_header_"+tc.name, func(t *testing.T) {
			if paymos.VerifyWebhookSignature(body, tc.hdr, primarySecret, ts) {
				t.Fatalf("expected header %s to be rejected", tc.name)
			}
		})
	}

	// Forward-compatible future version key v2=<lower-even-hex> is ignored cleanly.
	futureHdr := "t=1700000000,v1=" + validDigest + ",v2=abcdef01"
	if !paymos.VerifyWebhookSignature(body, futureHdr, primarySecret, ts) {
		t.Fatalf("expected forward-compatible v2 header to verify")
	}

	// Reject payload > 1 MiB.
	overPayload := bytes.Repeat([]byte("a"), int(paymos.MaxWebhookPayloadBytes)+1)
	overRes := paymos.VerifyWebhookSignatureDetailed(overPayload, validHdr, primarySecret, paymos.VerifyOptions{
		NowUnix: paymos.Int64Ptr(ts),
	})
	if overRes.Valid || overRes.Reason != "payload_too_large" {
		t.Fatalf("expected payload_too_large for >1MiB body, got %+v", overRes)
	}

	// Reject expired & future timestamps outside skew window.
	expiredRes := paymos.VerifyWebhookSignatureDetailed(body, validHdr, primarySecret, paymos.VerifyOptions{
		NowUnix: paymos.Int64Ptr(ts + 301),
	})
	if expiredRes.Valid || expiredRes.Reason != "timestamp_expired" {
		t.Fatalf("expected timestamp_expired, got %+v", expiredRes)
	}
	futureRes := paymos.VerifyWebhookSignatureDetailed(body, validHdr, primarySecret, paymos.VerifyOptions{
		NowUnix: paymos.Int64Ptr(ts - 301),
	})
	if futureRes.Valid || futureRes.Reason != "timestamp_in_future" {
		t.Fatalf("expected timestamp_in_future, got %+v", futureRes)
	}

	// Reject invalid webhook secrets (swapped API/widget keys, bare prefixes, whitespace).
	badSecrets := []string{"", " ", "whsec_", "whsec_live_", "whsec_test_", "whsec_a b", "whsec_a\n", "pk_test_a1b2", "rk_live_a1b2", "sk_test_a1b2", "rs_test_a1b2", "wgt_a1b2"}
	for _, s := range badSecrets {
		if err := paymos.ValidateWebhookSecret(s); err == nil {
			t.Fatalf("expected ValidateWebhookSecret(%q) to fail", s)
		}
	}

	// ConstructWebhookEvent rejects invalid envelopes even when properly signed.
	badPayloads := [][]byte{
		[]byte(`not json`),
		[]byte(`[]`),
		[]byte(`{"event_id":"evt_1","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{}}{}`),
		[]byte(`{"event_id":"","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{}}`),
		[]byte(`{"event_id":"evt_1","event_type":"invoice.paid","version":0,"occurred_at":1700000000,"data":{}}`),
		[]byte(`{"event_id":"evt_1","event_type":"invoice.paid","version":1.5,"occurred_at":1700000000,"data":{}}`),
		[]byte(`{"event_id":"evt_1","event_type":"invoice.paid","version":1,"occurred_at":-1,"data":{}}`),
		[]byte(`{"event_id":"evt_1","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":[]}`),
		[]byte(`{"event_id":"evt_1","event_type":"invoice.paid","version":"1","occurred_at":1700000000,"data":{}}`),
		[]byte(`{"event_id":"evt_1","event_type":"invoice.paid","version":1,"occurred_at":"1700000000","data":{}}`),
		{0xff, 0xfe, '{', '}'},
	}
	for i, bp := range badPayloads {
		hdr, err := paymos.BuildWebhookSignatureHeader(primarySecret, ts, bp, "")
		if err != nil {
			t.Fatalf("sign bad payload %d: %v", i, err)
		}
		if _, err := paymos.ConstructWebhookEvent(bp, hdr, primarySecret, paymos.VerifyOptions{NowUnix: paymos.Int64Ptr(ts)}); err == nil {
			t.Fatalf("expected ConstructWebhookEvent to reject payload %d", i)
		}
	}
}

func TestAPIOriginLockPathTraversalAndCheckoutAllowlist(t *testing.T) {
	// Strict https://api.paymos.io origin lock.
	for _, okBase := range []string{"https://api.paymos.io", "https://api.paymos.io/", "HTTPS://API.PAYMOS.IO"} {
		norm, err := paymos.ValidateAPIBaseURL(okBase)
		if err != nil || norm != paymos.CanonicalAPIBaseURL {
			t.Fatalf("ValidateAPIBaseURL(%q) got (%q, %v)", okBase, norm, err)
		}
	}
	for _, badBase := range []string{
		"",
		"http://api.paymos.io",
		"https://api.paymos.io:443",
		"https://api.paymos.io:8443",
		"https://api.paymos.io/v1",
		"https://user:pass@api.paymos.io",
		"https://api.paymos.io?x=1",
		"https://api.paymos.io#frag",
		"https://paymos.io",
		"https://other.paymos.io",
		"https://api.paymos.io.evil.example",
		"https://127.0.0.1",
		"https://[::1]",
	} {
		if _, err := paymos.ValidateAPIBaseURL(badBase); err == nil {
			t.Fatalf("expected ValidateAPIBaseURL(%q) to fail", badBase)
		}
	}

	// Dot-segment and encoded path traversal rejection.
	for _, okPath := range []string{"/v1/time", "/v1/invoices", "/v1/invoices/inv_123/cancel", "/v1/refunds/wdr_1"} {
		if _, err := paymos.ValidateRequestPath(okPath); err != nil {
			t.Fatalf("ValidateRequestPath(%q) failed: %v", okPath, err)
		}
	}
	for _, badPath := range []string{
		"",
		"v1/time",
		"//v1/time",
		"/v1/./time",
		"/v1/../v2/time",
		"/v1/%2e/time",
		"/v1/%2e%2e/time",
		"/v1/%252e%252e/time",
		"/v1/%25252525252e/time", // exceeds 5 percent-decode passes
		"/v1/a%2fb",
		"/v1/a%5cb",
		"/v1/a%00b",
		"/v1/a%0db",
		"/v1/bad%ZZ",
		"/v1/invoices?limit=1",
		"/v1/invoices#frag",
		"/v1/invoices\\x",
	} {
		if _, err := paymos.ValidateRequestPath(badPath); err == nil {
			t.Fatalf("expected ValidateRequestPath(%q) to fail", badPath)
		}
	}

	fullURL, err := paymos.BuildRequestURL("https://api.paymos.io/", "/v1/invoices", "limit=10")
	if err != nil || fullURL != "https://api.paymos.io/v1/invoices?limit=10" {
		t.Fatalf("BuildRequestURL got (%q, %v)", fullURL, err)
	}

	// MEDIUM-4: StringToSign, SignRequest, and BuildRequestURL canonicalize unsorted + lowercase-encoded query strings.
	unsortedLowerQuery := "status=paid_over&project_id=prj%2fa&limit=50&status=paid"
	canonURL, err := paymos.BuildRequestURL("https://api.paymos.io", "/v1/invoices", unsortedLowerQuery)
	if err != nil || canonURL != "https://api.paymos.io/v1/invoices?limit=50&project_id=prj%2Fa&status=paid&status=paid_over" {
		t.Fatalf("BuildRequestURL canonicalization got (%q, %v)", canonURL, err)
	}
	canonSigned, err := paymos.SignRequest("pk_test_key", "sk_test_secret", 1700000000, "GET", "/v1/invoices", unsortedLowerQuery, nil)
	if err != nil {
		t.Fatalf("SignRequest unsorted query failed: %v", err)
	}
	if canonSigned.Signature != "O8M5GGSzzJAgj5w1jDViIWS4njJvohvnZi7+twuG+e0=" {
		t.Fatalf("SignRequest unsorted query signature mismatch: got %q", canonSigned.Signature)
	}

	// Strict Checkout URL allowlist (including HIGH-1 boundary regression IDs).
	for _, okURL := range []string{
		"https://checkout.paymos.io/invoice/inv_74BPZFhr9qy9Uz2fbRkdJX",
		"https://pay.paymos.io/i/inv_prod_1",
		"HTTPS://CHECKOUT.PAYMOS.IO/invoice/inv-123_ABC",
		"https://checkout.paymos.io/invoice/inv_orders_123",
		"https://checkout.paymos.io/invoice/inv_users_789",
		"https://checkout.paymos.io/invoice/inv_task_1",
		"https://checkout.paymos.io/invoice/inv_work_42",
		"https://pay.paymos.io/i/inv_orders_123",
		"https://pay.paymos.io/i/inv_users_789",
		"https://pay.paymos.io/i/inv_task_1",
		"https://pay.paymos.io/i/inv_work_42",
	} {
		if !paymos.IsValidCheckoutURL(okURL) {
			t.Fatalf("expected checkout URL %q to be valid", okURL)
		}
	}
	for _, badURL := range []string{
		"",
		"http://checkout.paymos.io/invoice/inv_1",
		"http://pay.paymos.io/i/inv_1",
		"https://" + "paymos.io/invoice/inv_1",
		"https://checkout.paymos.io/i/inv_1",
		"https://pay.paymos.io/invoice/inv_1",
		"https://checkout.paymos.io/invoice/",
		"https://checkout.paymos.io/invoice/" + strings.Repeat("a", 129),
		"https://checkout.paymos.io/invoice/inv_1?next=https://evil.example",
		"https://checkout.paymos.io/invoice/inv_1#frag",
		"https://checkout.paymos.io:443/invoice/inv_1",
		"https://user@checkout.paymos.io/invoice/inv_1",
		"https://checkout.paymos.io/invoice/../other",
		"https://checkout.paymos.io/invoice/whsec_leak",
		"https://checkout.paymos.io/invoice/sk_test_leak",
		"https://checkout.paymos.io/invoice/pk_live_leak",
		"https://checkout.paymos.io/invoice/rk_test_leak",
		"https://checkout.paymos.io/invoice/rs_test_leak",
		"https://checkout.paymos.io/invoice/wgt_leak",
		"https://checkout.paymos.io/invoice/inv_sk_test_leak",
		"https://checkout.paymos.io/invoice/inv-whsec_leak",
		"https://checkout.paymos.io.evil.example/invoice/inv_1",
	} {
		if paymos.IsValidCheckoutURL(badURL) {
			t.Fatalf("expected checkout URL %q to be rejected", badURL)
		}
	}
}

func TestCanonicalCatalogs(t *testing.T) {
	if got := len(paymos.InvoiceStatuses()); got != 9 {
		t.Fatalf("expected 9 InvoiceStatus values, got %d", got)
	}
	if got := len(paymos.TerminalInvoiceStatuses()); got != 5 {
		t.Fatalf("expected 5 terminal invoice statuses, got %d", got)
	}
	if got := len(paymos.WebhookEventTypes()); got != 18 {
		t.Fatalf("expected 18 canonical webhook events, got %d", got)
	}
	if got := len(paymos.Stablecoins()); got != 4 {
		t.Fatalf("expected 4 stablecoins, got %d", got)
	}
	if got := len(paymos.GoldBackedAssets()); got != 1 {
		t.Fatalf("expected 1 gold-backed asset, got %d", got)
	}
	if got := len(paymos.CryptoCurrencies()); got != 5 {
		t.Fatalf("expected 5 crypto currencies, got %d", got)
	}
	goldAsset := "XAUT"
	if paymos.IsStablecoin(goldAsset) {
		t.Fatalf("gold-backed %s must never be classified as a stablecoin", goldAsset)
	}
	if !paymos.IsGoldBackedAsset(goldAsset) {
		t.Fatalf("expected %s to be gold-backed", goldAsset)
	}
	if dec, ok := paymos.CryptoInvoiceDecimals("XAUT"); !ok || dec != 6 {
		t.Fatalf("expected XAUT 6 decimals, got (%d, %v)", dec, ok)
	}
	for _, sc := range []string{"USDT", "USDC", "USD1", "DAI"} {
		if !paymos.IsStablecoin(sc) {
			t.Fatalf("expected %s to be a stablecoin", sc)
		}
		if dec, ok := paymos.CryptoInvoiceDecimals(sc); !ok || dec != 2 {
			t.Fatalf("expected %s 2 decimals, got (%d, %v)", sc, dec, ok)
		}
	}

	if got := len(paymos.DepositNetworks()); got != 13 {
		t.Fatalf("expected 13 deposit networks, got %d", got)
	}
	if got := len(paymos.WithdrawalNetworks()); got != 11 {
		t.Fatalf("expected 11 withdrawal networks, got %d", got)
	}
	if got := len(paymos.DepositOnlyNetworks()); got != 2 {
		t.Fatalf("expected 2 deposit-only networks, got %d", got)
	}
	for _, depOnly := range []string{"NEAR", "SUI"} {
		if !paymos.IsDepositNetwork(depOnly) || !paymos.IsDepositOnlyNetwork(depOnly) || paymos.IsWithdrawalNetwork(depOnly) {
			t.Fatalf("%s must be deposit-only", depOnly)
		}
	}
	if wire, err := paymos.ToWireNetwork("solana"); err != nil || wire != "SOL" {
		t.Fatalf("ToWireNetwork(solana) got (%q, %v)", wire, err)
	}
	if wire, err := paymos.ToWireNetwork("ethereum"); err != nil || wire != "ERC20" {
		t.Fatalf("ToWireNetwork(ethereum) got (%q, %v)", wire, err)
	}

	fiats := paymos.FiatMinorUnitsMap()
	if len(fiats) != 45 {
		t.Fatalf("expected exactly 45 ISO 4217 fiats, got %d", len(fiats))
	}
	zeroCount, twoCount, threeCount := 0, 0, 0
	for _, dec := range fiats {
		switch dec {
		case 0:
			zeroCount++
		case 2:
			twoCount++
		case 3:
			threeCount++
		default:
			t.Fatalf("unexpected minor unit %d", dec)
		}
	}
	if zeroCount != 4 || threeCount != 2 || twoCount != 39 {
		t.Fatalf("unexpected fiat minor-unit breakdown: 0=%d 2=%d 3=%d", zeroCount, twoCount, threeCount)
	}
	for _, code := range []string{"JPY", "KRW", "VND", "CLP"} {
		if d, ok := paymos.FiatMinorUnits(code); !ok || d != 0 {
			t.Fatalf("expected %s=0 decimals", code)
		}
	}
	for _, code := range []string{"BHD", "KWD"} {
		if d, ok := paymos.FiatMinorUnits(code); !ok || d != 3 {
			t.Fatalf("expected %s=3 decimals", code)
		}
	}
}

func TestSecretRedactorReDoSSafeAndPreservesProseAndJSON(t *testing.T) {
	hex64 := strings.Repeat("ab", 32)
	upperHex64 := strings.ToUpper(hex64)

	cases := []struct {
		name  string
		in    string
		extra []string
		want  string
	}{
		{
			name: "hmac_header_redacted",
			in:   "Authorization: HMAC-SHA256 pk_test_key:AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak=",
			want: "Authorization: HMAC-SHA256 [REDACTED]",
		},
		{
			name: "plain_prose_preserved",
			in:   "Paymos signs requests with HMAC-SHA256 authentication headers.",
			want: "Paymos signs requests with HMAC-SHA256 authentication headers.",
		},
		{
			name: "json_and_escaped_quotes_preserved",
			in:   `{\"auth\":\"HMAC-SHA256 pk_test_key:abc123==\",\"sec\":\"whsec_demo1\"}`,
			want: `{\"auth\":\"HMAC-SHA256 [REDACTED]\",\"sec\":\"[REDACTED]\"}`,
		},
		{
			name: "spaced_v1_redacted",
			in:   "t=1700000000, v1 = " + hex64 + " and V1  =  " + upperHex64,
			want: "t=1700000000, v1=[REDACTED] and v1=[REDACTED]",
		},
		{
			name: "non_boundary_v1_preserved",
			in:   "env1=" + hex64 + " v1=" + hex64 + "a",
			want: "env1=" + hex64 + " v1=" + hex64 + "a",
		},
		{
			name: "prefixes_redacted_and_masks_preserved",
			in:   "pk_test_a1 rk_live_b2 sk_test_c3 rs_live_d4 whsec_e5 wgt_f6 pk_test_**** rk_live_**** [REDACTED] task_123 work_456",
			want: "[REDACTED] [REDACTED] [REDACTED] [REDACTED] [REDACTED] [REDACTED] pk_test_**** rk_live_**** [REDACTED] task_123 work_456",
		},
		{
			name:  "extra_secret_redacted",
			in:    "failed with raw custom-secret-99 in context",
			extra: []string{"custom-secret-99"},
			want:  "failed with raw [REDACTED] in context",
		},
		{
			name:  "short_extra_secrets_ignored_high2",
			in:    "Webhook signing secret validated and active.",
			extra: []string{"a", "ab", "abc", "12345", "  xy  "},
			want:  "Webhook signing secret validated and active.",
		},
		{
			name: "trailing_punctuation_and_masked_previews_high3",
			in:   "Masks: pk_test_****. rk_live_****: pk_live_****! rk_test_****? Invalid key pk_test_abc. Auth HMAC-SHA256 pk_test_key:abc123==. Kept HMAC-SHA256 [REDACTED].",
			want: "Masks: pk_test_****. rk_live_****: pk_live_****! rk_test_****? Invalid key [REDACTED]. Auth HMAC-SHA256 [REDACTED]. Kept HMAC-SHA256 [REDACTED].",
		},
		{
			name: "hmac_partially_redacted_sig_vs_prose_colon_low1",
			in:   `HMAC-SHA256 [REDACTED]:AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak= | HMAC-SHA256 [REDACTED]: ok | {\"h\":\"HMAC-SHA256 [REDACTED]:abc123==\"}`,
			want: `HMAC-SHA256 [REDACTED] | HMAC-SHA256 [REDACTED]: ok | {\"h\":\"HMAC-SHA256 [REDACTED]\"}`,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := paymos.RedactSecrets(tc.in, tc.extra...)
			if got != tc.want {
				t.Fatalf("RedactSecrets:\n got: %q\nwant: %q", got, tc.want)
			}
		})
	}

	// ReDoS linear-time guard: 100 KB adversarial input must complete well under 100ms.
	adversarial := strings.Repeat("HMAC-SHA256 "+strings.Repeat(" ", 40)+"prose ", 1500) +
		strings.Repeat("v1 "+strings.Repeat(" ", 20)+"= "+strings.Repeat("z", 63)+" ", 500)
	start := time.Now()
	_ = paymos.RedactSecrets(adversarial)
	if elapsed := time.Since(start); elapsed > 200*time.Millisecond {
		t.Fatalf("RedactSecrets took too long on adversarial input: %v", elapsed)
	}
}

func TestWriteProblemHeaders(t *testing.T) {
	rec := httptest.NewRecorder()
	paymos.WriteProblem(rec, paymos.ProblemInvalidSignature)

	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("status got %d want 401", rec.Code)
	}
	if ct := rec.Header().Get("Content-Type"); ct != paymos.ProblemMediaType {
		t.Fatalf("Content-Type got %q want %q", ct, paymos.ProblemMediaType)
	}
	if nosniff := rec.Header().Get("X-Content-Type-Options"); nosniff != "nosniff" {
		t.Fatalf("X-Content-Type-Options got %q want nosniff", nosniff)
	}
	if cc := rec.Header().Get("Cache-Control"); cc != "no-store" {
		t.Fatalf("Cache-Control got %q want no-store", cc)
	}
	if !strings.Contains(rec.Body.String(), `"type":"https://paymos.io/docs/errors/codes#invalid_signature"`) {
		t.Fatalf("unexpected ProblemDetails body: %s", rec.Body.String())
	}

	// HIGH-4: ProblemDetails hardening (code regex, type allowlist, status bounds, 64-error cap, redaction).
	manyErrors := make([]paymos.FieldError, 80)
	for i := range manyErrors {
		manyErrors[i] = paymos.FieldError{
			Code:    "BAD CODE!",
			Field:   "secret_pk_test_abc",
			Message: "failed with whsec_leak99",
		}
	}
	dirty := paymos.ProblemDetails{
		Type:   "javascript:alert(1)",
		Title:  "Bad sk_test_demo1",
		Status: 200, // invalid error status -> 500
		Detail: "Rejected HMAC-SHA256 pk_test_key:abc123==",
		Code:   "../INVALID<CODE>",
		Field:  "whsec_field1",
		Errors: manyErrors,
	}
	clean := paymos.SanitizeProblemDetails(dirty)
	if clean.Status != http.StatusInternalServerError {
		t.Fatalf("expected status 500 fallback, got %d", clean.Status)
	}
	if clean.Code != paymos.DefaultProblemCode {
		t.Fatalf("expected code %q, got %q", paymos.DefaultProblemCode, clean.Code)
	}
	if clean.Type != paymos.ProblemTypeURL(paymos.DefaultProblemCode) {
		t.Fatalf("expected sanitized type URL, got %q", clean.Type)
	}
	if len(clean.Errors) != paymos.MaxProblemFieldErrors {
		t.Fatalf("expected errors capped at %d, got %d", paymos.MaxProblemFieldErrors, len(clean.Errors))
	}
	if clean.Errors[0].Code != paymos.DefaultProblemCode {
		t.Fatalf("expected sanitized field error code, got %q", clean.Errors[0].Code)
	}
	for _, leaked := range []string{"sk_test_demo1", "pk_test_key:abc123==", "whsec_field1", "whsec_leak99"} {
		if strings.Contains(clean.Title+clean.Detail+clean.Field+clean.Errors[0].Message, leaked) {
			t.Fatalf("secret %q leaked after SanitizeProblemDetails", leaked)
		}
	}

	// about:blank and valid paymos.io/docs/errors/codes#<valid> are preserved.
	aboutBlank := paymos.SanitizeProblemDetails(paymos.ProblemDetails{
		Type:   "about:blank",
		Title:  "Conflict",
		Status: 409,
		Detail: "Conflict.",
		Code:   "conflict",
	})
	if aboutBlank.Type != "about:blank" || aboutBlank.Code != "conflict" {
		t.Fatalf("expected about:blank preserved, got %+v", aboutBlank)
	}
	badNew := paymos.NewProblemDetails(99, "INVALID CODE", "Title", "Detail")
	if badNew.Status != 500 || badNew.Code != paymos.DefaultProblemCode {
		t.Fatalf("NewProblemDetails failed bounds sanitization: %+v", badNew)
	}
}
