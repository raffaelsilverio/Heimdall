// Package browser is the Go-side contract for the loopback browser worker.
//
// The worker owns isolated Chromium contexts. This package only carries session
// metadata: cookies, tokens, storage state, and credentials never cross the
// wire, and the client refuses any non-loopback endpoint.
package browser

import (
	"errors"
	"fmt"
	"time"

	"github.com/raffaelsilverio/Heimdall/internal/assessment"
)

// ProtocolVersion is the only worker protocol version accepted by this client.
const ProtocolVersion = "1"

// Limits enforced on both sides of the contract.
const (
	MaxResponseBytes          = 256 << 10
	MaxRequestBytes           = 16 << 10
	DefaultTimeout            = 5 * time.Second
	MinTimeout                = time.Second
	MaxTimeout                = 30 * time.Second
	MinTokenBytes             = 32
	MaxTokenBytes             = 256
	MaxPolicyRevision         = 1_000_000_000
	MinPolicyRevision         = 1
	MaxURLBytes               = 2048
	MaxNavigationObservations = 64
	MaxDOMForms               = 8
	MaxDOMFields              = 32
	MaxDOMControls            = 64
	MaxDOMNameBytes           = 128
	MaxDOMTypeBytes           = 32
	MaxDOMAutocompleteBytes   = 64
	MaxDOMElements            = 1_000_000_000
	MaxJSIssues               = 32
	MaxJSScripts              = 32
	MaxJSStorageKeys          = 64
	MaxJSKeyBytes             = 128
	MaxJSScriptTypeBytes      = 32
	MaxJSIssueNameBytes       = 64
	MaxJSHashBytes            = 64
	MaxJSElements             = 1_000_000_000
	MaxJSScanElements         = 5000
	LoopbackIPv4Address       = "127.0.0.1"
	LoopbackIPv6Address       = "::1"
)

var (
	// ErrUnauthorized reports an invalid or missing worker token.
	ErrUnauthorized = errors.New("browser worker rejected the bearer token")
	// ErrRequestRejected reports a request the worker refused as invalid.
	ErrRequestRejected = errors.New("browser worker rejected the request")
	// ErrSessionNotFound reports an unknown or already closed session.
	ErrSessionNotFound = errors.New("browser session not found")
	// ErrSessionExists reports a duplicate session for one program/account pair.
	ErrSessionExists = errors.New("browser session already exists for this program and test account")
	// ErrSessionLimit reports the worker-wide concurrent session cap.
	ErrSessionLimit = errors.New("browser worker session limit reached")
	// ErrDriverFailure reports a browser driver failure while opening/closing.
	ErrDriverFailure = errors.New("browser worker driver failed")
	// ErrDriverUnavailable reports that no reviewed browser driver is available.
	ErrDriverUnavailable = errors.New("browser worker driver is unavailable")
	// ErrProtocol reports a malformed or contradictory worker response.
	ErrProtocol = errors.New("browser worker protocol violation")
	// ErrEgressBlocked reports a navigation the worker refused because the
	// target or a redirect left the program's active scope.
	ErrEgressBlocked = errors.New("browser worker blocked navigation outside the program scope")
	// ErrActionFailed reports an interaction the worker could not complete,
	// for example a selector that never became actionable.
	ErrActionFailed = errors.New("browser worker could not complete the action")
	// ErrInspectionFailed reports a DOM snapshot the worker could not produce,
	// for example before the session navigated to an authorized page.
	ErrInspectionFailed = errors.New("browser worker could not inspect the page")
)

// APIError is an unmapped worker response. It never contains the response body.
type APIError struct {
	StatusCode int
	Code       string
}

func (e *APIError) Error() string {
	if e.Code == "" {
		return fmt.Sprintf("browser worker returned HTTP %d", e.StatusCode)
	}
	return fmt.Sprintf("browser worker returned HTTP %d (%s)", e.StatusCode, e.Code)
}

// DriverHealth describes the worker's browser driver without exposing secrets.
type DriverHealth struct {
	Name      string `json:"name"`
	Browser   string `json:"browser"`
	Available bool   `json:"available"`
}

// Health is the worker handshake and capability report.
type Health struct {
	Version string       `json:"version"`
	Driver  DriverHealth `json:"driver"`
}

// SessionRequest binds one isolated browser session to a program, test account,
// scope snapshot, data-access revision, the mandatory request profile, and the
// program's active scope used by the worker as a defense-in-depth egress guard.
//
// Profile values are sent to the worker only. They are never returned in session
// metadata, never logged, and never persisted by this package. The client builds
// a separate wire body so the internal profile revision is never transmitted.
type SessionRequest struct {
	ProgramID      string                    `json:"program_id"`
	TestAccountID  string                    `json:"test_account_id"`
	ScopeHash      string                    `json:"scope_hash"`
	PolicyRevision int64                     `json:"policy_revision"`
	Profile        assessment.RequestProfile `json:"request_profile"`
	Egress         assessment.Scope          `json:"egress_scope"`
}

// Session is the metadata the worker returns. It intentionally has no cookie,
// token, or storage-state fields.
type Session struct {
	ID             string    `json:"session_id"`
	ProgramID      string    `json:"program_id"`
	TestAccountID  string    `json:"test_account_id"`
	ScopeHash      string    `json:"scope_hash"`
	PolicyRevision int64     `json:"policy_revision"`
	CreatedAt      time.Time `json:"created_at"`
}

// NetworkObservation is one secret-free request/response observation. It never
// carries headers, bodies, cookies, or credentials.
type NetworkObservation struct {
	Method   string `json:"method"`
	URL      string `json:"url"`
	Status   int    `json:"status"`
	Redirect bool   `json:"redirect"`
	Blocked  bool   `json:"blocked"`
}

// Navigation is the secret-free outcome of one top-level navigation. The URL is
// the final URL after redirects; Requests carries bounded request/response
// metadata observed while the navigation settled. Cookies, headers, and bodies
// never cross the wire.
type Navigation struct {
	URL       string               `json:"url"`
	Status    int                  `json:"status"`
	Requests  []NetworkObservation `json:"requests"`
	Truncated bool                 `json:"truncated"`
}
