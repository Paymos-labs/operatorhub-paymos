package paymos

import (
	"encoding/json"
	"net/http"
	"strings"
)

const (
	// ProblemMediaType is the canonical RFC 9457 content type.
	ProblemMediaType = "application/problem+json; charset=utf-8"

	// ErrorDocsBaseURL is the verified Paymos RFC 9457 error reference URL.
	ErrorDocsBaseURL = "https://paymos.io/docs/errors/codes"

	// DefaultProblemCode is the fail-closed fallback code when an invalid code is supplied.
	DefaultProblemCode = "internal_error"

	// MaxProblemFieldErrors caps the number of FieldError items serialized per response.
	MaxProblemFieldErrors = 64

	maxProblemCodeLen = 64
)

// FieldError describes an individual validation error in an RFC 9457 ProblemDetails payload.
type FieldError struct {
	Code    string `json:"code"`
	Field   string `json:"field,omitempty"`
	Message string `json:"message"`
}

// ProblemDetails represents a strict RFC 9457 Problem Details envelope.
type ProblemDetails struct {
	Type   string       `json:"type"`
	Title  string       `json:"title"`
	Status int          `json:"status"`
	Detail string       `json:"detail"`
	Code   string       `json:"code"`
	Field  string       `json:"field,omitempty"`
	Errors []FieldError `json:"errors,omitempty"`
}

// IsValidProblemCode reports whether code matches ^[a-z0-9_.-]{1,64}$.
func IsValidProblemCode(code string) bool {
	if len(code) < 1 || len(code) > maxProblemCodeLen {
		return false
	}
	for i := 0; i < len(code); i++ {
		c := code[i]
		ok := (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || c == '.' || c == '-'
		if !ok {
			return false
		}
	}
	return true
}

func sanitizeProblemCode(code string) string {
	if IsValidProblemCode(code) {
		return code
	}
	return DefaultProblemCode
}

func sanitizeProblemType(rawType, safeCode string) string {
	if rawType == "about:blank" {
		return rawType
	}
	const prefix = ErrorDocsBaseURL + "#"
	if strings.HasPrefix(rawType, prefix) {
		frag := rawType[len(prefix):]
		if IsValidProblemCode(frag) {
			return rawType
		}
	}
	return ProblemTypeURL(safeCode)
}

// ProblemTypeURL builds the canonical Paymos RFC 9457 problem type URI for code.
func ProblemTypeURL(code string) string {
	return ErrorDocsBaseURL + "#" + sanitizeProblemCode(code)
}

// NewProblemDetails constructs a canonical RFC 9457 ProblemDetails response.
func NewProblemDetails(status int, code, title, detail string) ProblemDetails {
	if status < 100 || status > 599 {
		status = http.StatusInternalServerError
	}
	safeCode := sanitizeProblemCode(code)
	return ProblemDetails{
		Type:   ProblemTypeURL(safeCode),
		Title:  RedactSecrets(title),
		Status: status,
		Detail: RedactSecrets(detail),
		Code:   safeCode,
	}
}

// SanitizeProblemDetails validates and hardens an arbitrary ProblemDetails
// envelope before serialization: validates status (400..599 for error responses),
// restricts code and FieldError.Code to ^[a-z0-9_.-]{1,64}$, allowlists Type to
// "about:blank" or https://paymos.io/docs/errors/codes#<valid-code>, caps Errors
// to 64 items, and redacts any dynamic text fields.
func SanitizeProblemDetails(p ProblemDetails) ProblemDetails {
	if p.Status < 400 || p.Status > 599 {
		p.Status = http.StatusInternalServerError
	}
	p.Code = sanitizeProblemCode(p.Code)
	p.Type = sanitizeProblemType(p.Type, p.Code)
	p.Title = RedactSecrets(p.Title)
	if p.Title == "" {
		p.Title = http.StatusText(p.Status)
		if p.Title == "" {
			p.Title = "Error"
		}
	}
	p.Detail = RedactSecrets(p.Detail)
	p.Field = RedactSecrets(p.Field)

	if len(p.Errors) > 0 {
		limit := len(p.Errors)
		if limit > MaxProblemFieldErrors {
			limit = MaxProblemFieldErrors
		}
		sanitized := make([]FieldError, limit)
		for i := 0; i < limit; i++ {
			sanitized[i] = FieldError{
				Code:    sanitizeProblemCode(p.Errors[i].Code),
				Field:   RedactSecrets(p.Errors[i].Field),
				Message: RedactSecrets(p.Errors[i].Message),
			}
		}
		p.Errors = sanitized
	}
	return p
}

// WriteProblem writes a hardened RFC 9457 ProblemDetails response with strict
// security headers (Content-Type, X-Content-Type-Options: nosniff, Cache-Control: no-store).
func WriteProblem(w http.ResponseWriter, p ProblemDetails) {
	safe := SanitizeProblemDetails(p)
	body, err := json.Marshal(safe)
	if err != nil {
		body = []byte(`{"type":"https://paymos.io/docs/errors/codes#internal_error","title":"Internal Server Error","status":500,"detail":"An internal error occurred.","code":"internal_error"}`)
		safe.Status = http.StatusInternalServerError
	}
	w.Header().Set("Content-Type", ProblemMediaType)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(safe.Status)
	_, _ = w.Write(body)
}

// Static canonical ProblemDetails envelopes (zero raw Go error leakage).
var (
	ProblemNotFound = NewProblemDetails(
		http.StatusNotFound,
		"not_found",
		"Not Found",
		"The requested route does not exist on this server.",
	)

	ProblemMethodNotAllowed = NewProblemDetails(
		http.StatusMethodNotAllowed,
		"method_not_allowed",
		"Method Not Allowed",
		"Only POST requests are accepted on this webhook verification endpoint.",
	)

	ProblemInvalidSignature = NewProblemDetails(
		http.StatusUnauthorized,
		"invalid_signature",
		"Invalid Webhook Signature",
		"The X-Webhook-Signature header is missing, malformed, expired, or does not match the payload.",
	)

	ProblemPayloadTooLarge = NewProblemDetails(
		http.StatusRequestEntityTooLarge,
		"payload_too_large",
		"Payload Too Large",
		"The webhook request body exceeds the maximum allowed size.",
	)

	ProblemInvalidRequestBody = NewProblemDetails(
		http.StatusBadRequest,
		"invalid_request_body",
		"Invalid Request Body",
		"The webhook request body could not be read.",
	)

	ProblemInvalidPayload = NewProblemDetails(
		http.StatusBadRequest,
		"invalid_payload",
		"Invalid Webhook Payload",
		"The signed webhook body is not a valid Paymos JSON event envelope.",
	)

	ProblemEventTypeNotAllowed = NewProblemDetails(
		http.StatusBadRequest,
		"event_type_not_allowed",
		"Event Type Not Allowed",
		"The verified webhook event type is not enabled for this endpoint.",
	)

	ProblemEndpointNotFound = NewProblemDetails(
		http.StatusNotFound,
		"endpoint_not_found",
		"Webhook Endpoint Not Found",
		"No active PaymosWebhookEndpoint matched the requested target.",
	)

	ProblemEndpointNotReady = NewProblemDetails(
		http.StatusServiceUnavailable,
		"endpoint_not_ready",
		"Webhook Endpoint Not Ready",
		"The target PaymosWebhookEndpoint is not ready to verify webhooks.",
	)

	ProblemBadTargetHeader = NewProblemDetails(
		http.StatusBadRequest,
		"invalid_endpoint_target",
		"Invalid Endpoint Target",
		"The requested PaymosWebhookEndpoint namespace or name is malformed.",
	)
)
