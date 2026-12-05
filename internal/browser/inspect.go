package browser

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
)

// DOMField is the structural metadata of one form control. It never carries a
// value, placeholder, label, text content, or arbitrary attribute.
type DOMField struct {
	Name         string `json:"name"`
	Type         string `json:"type"`
	Required     bool   `json:"required"`
	Disabled     bool   `json:"disabled"`
	Autocomplete string `json:"autocomplete"`
}

// DOMForm describes one form without exposing its values.
type DOMForm struct {
	Action string     `json:"action"`
	Method string     `json:"method"`
	Fields []DOMField `json:"fields"`
}

// DOMControl is one interactive element. URL is only populated for links and is
// always sanitized.
type DOMControl struct {
	Tag  string `json:"tag"`
	Type string `json:"type"`
	Name string `json:"name"`
	URL  string `json:"url"`
}

// DOMCounts is the bounded element count summary for the inspected page.
type DOMCounts struct {
	Forms     int `json:"forms"`
	Inputs    int `json:"inputs"`
	Buttons   int `json:"buttons"`
	Links     int `json:"links"`
	Selects   int `json:"selects"`
	Textareas int `json:"textareas"`
	Scripts   int `json:"scripts"`
	Iframes   int `json:"iframes"`
}

// DOMSnapshot is the secret-free structural snapshot returned by the worker. It
// never contains page text, control values, cookies, storage, headers, or
// credentials; every list and string is capped and every URL is sanitized.
type DOMSnapshot struct {
	URL       string       `json:"url"`
	Elements  int          `json:"elements"`
	Counts    DOMCounts    `json:"counts"`
	Forms     []DOMForm    `json:"forms"`
	Controls  []DOMControl `json:"controls"`
	Truncated bool         `json:"truncated"`
}

// Inspect asks the worker for a structural DOM snapshot of the session's
// current page. The caller must authorize the session before calling; the worker
// separately enforces its egress guard on the current page.
func (c *Client) Inspect(ctx context.Context, sessionID string) (DOMSnapshot, error) {
	return inspectSnapshot(ctx, c, sessionID, "/dom", validateDOMSnapshot)
}

// inspectSnapshot implements the shared authorized read of one inspection
// endpoint. The caller supplies the response validator; only a validated
// snapshot ever reaches the core.
func inspectSnapshot[T any](
	ctx context.Context,
	client *Client,
	sessionID string,
	suffix string,
	validate func(T) error,
) (T, error) {
	var zero T
	if err := validateSessionID(sessionID); err != nil {
		return zero, err
	}
	raw, err := client.do(ctx, http.MethodGet,
		"/v1/sessions/"+url.PathEscape(sessionID)+suffix, nil)
	if err != nil {
		return zero, err
	}
	var snapshot T
	if err := decodeStrict(raw, &snapshot); err != nil {
		return zero, err
	}
	if err := validate(snapshot); err != nil {
		return zero, err
	}
	return snapshot, nil
}

func validateDOMSnapshot(snapshot DOMSnapshot) error {
	if err := validateInspectedURL(snapshot.URL); err != nil {
		return fmt.Errorf("%w: invalid inspected page URL", ErrProtocol)
	}
	if snapshot.Elements < 0 || snapshot.Elements > MaxDOMElements {
		return fmt.Errorf("%w: invalid element count", ErrProtocol)
	}
	if err := validateDOMCounts(snapshot.Counts); err != nil {
		return err
	}
	if err := validateDOMForms(snapshot.Forms); err != nil {
		return err
	}
	return validateDOMControls(snapshot.Controls)
}

func validateDOMForms(forms []DOMForm) error {
	if len(forms) > MaxDOMForms {
		return fmt.Errorf("%w: too many inspected forms", ErrProtocol)
	}
	for _, form := range forms {
		if err := validateDOMForm(form); err != nil {
			return err
		}
	}
	return nil
}

func validateDOMForm(form DOMForm) error {
	if err := validateInspectedURL(form.Action); err != nil {
		return fmt.Errorf("%w: invalid inspected form action", ErrProtocol)
	}
	if form.Method != "get" && form.Method != "post" {
		return fmt.Errorf("%w: invalid inspected form method", ErrProtocol)
	}
	if len(form.Fields) > MaxDOMFields {
		return fmt.Errorf("%w: too many inspected form fields", ErrProtocol)
	}
	for _, field := range form.Fields {
		if err := validateDOMField(field); err != nil {
			return err
		}
	}
	return nil
}

func validateDOMField(field DOMField) error {
	if err := validateDOMString(field.Name, MaxDOMNameBytes); err != nil {
		return fmt.Errorf("%w: invalid inspected field name", ErrProtocol)
	}
	if err := validateDOMString(field.Type, MaxDOMTypeBytes); err != nil {
		return fmt.Errorf("%w: invalid inspected field type", ErrProtocol)
	}
	if err := validateDOMString(field.Autocomplete, MaxDOMAutocompleteBytes); err != nil {
		return fmt.Errorf("%w: invalid inspected autocomplete value", ErrProtocol)
	}
	return nil
}

func validateDOMControls(controls []DOMControl) error {
	if len(controls) > MaxDOMControls {
		return fmt.Errorf("%w: too many inspected controls", ErrProtocol)
	}
	for _, control := range controls {
		if err := validateDOMControl(control); err != nil {
			return err
		}
	}
	return nil
}

func validateDOMControl(control DOMControl) error {
	switch control.Tag {
	case "a", "button", "input", "select", "textarea":
	default:
		return fmt.Errorf("%w: invalid inspected control tag", ErrProtocol)
	}
	if err := validateDOMString(control.Type, MaxDOMTypeBytes); err != nil {
		return fmt.Errorf("%w: invalid inspected control type", ErrProtocol)
	}
	if err := validateDOMString(control.Name, MaxDOMNameBytes); err != nil {
		return fmt.Errorf("%w: invalid inspected control name", ErrProtocol)
	}
	if control.Tag != "a" && control.URL != "" {
		return fmt.Errorf("%w: only inspected links may carry a URL", ErrProtocol)
	}
	if control.Tag == "a" {
		if err := validateInspectedURL(control.URL); err != nil {
			return fmt.Errorf("%w: invalid inspected link URL", ErrProtocol)
		}
	}
	return nil
}

func validateDOMCounts(counts DOMCounts) error {
	values := []int{
		counts.Forms,
		counts.Inputs,
		counts.Buttons,
		counts.Links,
		counts.Selects,
		counts.Textareas,
		counts.Scripts,
		counts.Iframes,
	}
	for _, value := range values {
		if value < 0 || value > MaxDOMElements {
			return fmt.Errorf("%w: invalid inspected element count", ErrProtocol)
		}
	}
	return nil
}

// validateInspectedURL allows an empty action or link and otherwise requires a
// sanitized http(s) URL: no query, fragment, or credentials.
func validateInspectedURL(raw string) error {
	if raw == "" {
		return nil
	}
	if err := ValidateNavigationURL(raw); err != nil {
		return err
	}
	parsed, err := url.Parse(raw)
	if err != nil {
		return errors.New("inspected URL is not parseable")
	}
	if parsed.RawQuery != "" || parsed.Fragment != "" || parsed.User != nil || parsed.ForceQuery {
		return errors.New("inspected URL must not carry a query, fragment, or credentials")
	}
	return nil
}

func validateDOMString(value string, limit int) error {
	if len(value) > limit {
		return fmt.Errorf("inspected string exceeds %d bytes", limit)
	}
	if strings.TrimSpace(value) != value {
		return errors.New("inspected string must not have leading or trailing spaces")
	}
	for index := 0; index < len(value); index++ {
		if value[index] < 0x20 || value[index] > 0x7e {
			return errors.New("inspected string must contain printable ASCII bytes only")
		}
	}
	return nil
}
