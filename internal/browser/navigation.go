package browser

import (
	"errors"
	"fmt"
	"net/url"
	"strconv"
	"strings"
)

type navigationRequest struct {
	URL string `json:"url"`
}

// ValidateNavigationURL enforces the transport-level URL shape shared with the
// worker: printable ASCII, no backslashes or credentials, absolute http(s), and
// a valid port. Program scope authorization is a separate, stricter check.
func ValidateNavigationURL(raw string) error {
	if len(raw) == 0 || len(raw) > MaxURLBytes {
		return fmt.Errorf("browser navigation URL must be between 1 and %d bytes", MaxURLBytes)
	}
	for index := 0; index < len(raw); index++ {
		if raw[index] < 0x21 || raw[index] > 0x7e {
			return errors.New("browser navigation URL must contain printable ASCII bytes only")
		}
	}
	if strings.Contains(raw, "\\") {
		return errors.New("browser navigation URL must not contain backslashes")
	}
	parsed, err := url.Parse(raw)
	if err != nil {
		return errors.New("browser navigation URL must be an absolute http(s) URL")
	}
	if parsed.Scheme != "http" && parsed.Scheme != "https" {
		return errors.New("browser navigation URL must use http or https")
	}
	if parsed.Hostname() == "" || parsed.User != nil {
		return errors.New("browser navigation URL must include a host and no credentials")
	}
	if portText := parsed.Port(); portText != "" {
		port, err := strconv.ParseUint(portText, 10, 16)
		if err != nil || port == 0 {
			return errors.New("browser navigation URL has an invalid port")
		}
	}
	return nil
}
