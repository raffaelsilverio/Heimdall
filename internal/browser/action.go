package browser

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
)

// Supported page interactions. Selectors are CSS selectors evaluated inside the
// already authorized session; the core authorizes the session before sending
// one, and the worker never broadens the program scope.
const (
	ActionClick  = "click"
	ActionFill   = "fill"
	ActionSubmit = "submit"

	MaxActionSelectorBytes = 512
	MaxActionValueBytes    = 1024
)

// ActionRequest is one page interaction. Value is the text typed by fill and is
// commonly a credential: it is sent to the worker only, never logged, never
// persisted, and never echoed in any response.
type ActionRequest struct {
	Action   string `json:"action"`
	Selector string `json:"selector"`
	Value    string `json:"value,omitempty"`
}

// String redacts the fill value so accidental logging or error formatting
// cannot leak a typed credential.
func (action ActionRequest) String() string {
	return fmt.Sprintf("{Action:%s Selector:%s Value:[REDACTED]}", action.Action, action.Selector)
}

// ActionOutcome is the secret-free result of one interaction. Navigated reports
// whether the page URL changed; Requests carries the same bounded observations
// as a navigation. The selector and fill value are never returned.
type ActionOutcome struct {
	URL       string               `json:"url"`
	Navigated bool                 `json:"navigated"`
	Requests  []NetworkObservation `json:"requests"`
	Truncated bool                 `json:"truncated"`
}

// ValidateActionRequest enforces the transport shape shared with the worker.
// Session authorization is a separate, stricter check performed by the store.
func ValidateActionRequest(action ActionRequest) error {
	switch action.Action {
	case ActionClick, ActionSubmit:
		if action.Value != "" {
			return errors.New("browser action value is only valid for fill")
		}
	case ActionFill:
		if err := validateActionValue(action.Value); err != nil {
			return err
		}
	default:
		return errors.New("browser action must be click, fill, or submit")
	}
	return validateActionSelector(action.Selector)
}

func validateActionSelector(selector string) error {
	if len(selector) == 0 || len(selector) > MaxActionSelectorBytes {
		return fmt.Errorf("browser action selector must be between 1 and %d bytes", MaxActionSelectorBytes)
	}
	for index := 0; index < len(selector); index++ {
		if selector[index] < 0x20 || selector[index] > 0x7e {
			return errors.New("browser action selector must contain printable ASCII bytes only")
		}
	}
	if strings.Trim(selector, " ") != selector {
		return errors.New("browser action selector must not have leading or trailing spaces")
	}
	return nil
}

func validateActionValue(value string) error {
	if len(value) > MaxActionValueBytes {
		return fmt.Errorf("browser action value must be at most %d bytes", MaxActionValueBytes)
	}
	for index := 0; index < len(value); index++ {
		if value[index] < 0x20 || value[index] > 0x7e {
			return errors.New("browser action value must contain printable ASCII bytes only")
		}
	}
	return nil
}

// actionRequestWire is the exact body the worker accepts. Value is a pointer so
// fill can send an explicit empty string while click and submit omit the field.
type actionRequestWire struct {
	Action   string  `json:"action"`
	Selector string  `json:"selector"`
	Value    *string `json:"value,omitempty"`
}

func (action ActionRequest) wire() actionRequestWire {
	wire := actionRequestWire{Action: action.Action, Selector: action.Selector}
	if action.Action == ActionFill {
		value := action.Value
		wire.Value = &value
	}
	return wire
}

// Act asks the worker to perform one interaction on the session's current page.
// The caller must authorize the session against the program before calling.
func (c *Client) Act(ctx context.Context, sessionID string, action ActionRequest) (ActionOutcome, error) {
	if err := validateSessionID(sessionID); err != nil {
		return ActionOutcome{}, err
	}
	if err := ValidateActionRequest(action); err != nil {
		return ActionOutcome{}, err
	}
	raw, err := c.do(ctx, http.MethodPost,
		"/v1/sessions/"+url.PathEscape(sessionID)+"/act", action.wire())
	if err != nil {
		return ActionOutcome{}, err
	}
	var outcome ActionOutcome
	if err := decodeStrict(raw, &outcome); err != nil {
		return ActionOutcome{}, err
	}
	if err := validateActionOutcome(outcome); err != nil {
		return ActionOutcome{}, err
	}
	return outcome, nil
}

func validateActionOutcome(outcome ActionOutcome) error {
	if err := ValidateNavigationURL(outcome.URL); err != nil {
		return fmt.Errorf("%w: invalid action URL", ErrProtocol)
	}
	return validateObservations(outcome.Requests)
}
