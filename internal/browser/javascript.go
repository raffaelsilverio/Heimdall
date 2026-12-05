package browser

import (
	"context"
	"fmt"
)

// JSIssue is the secret-free metadata of one captured JavaScript error. The
// page-controlled message and stack are only represented by SHA-256 digests.
type JSIssue struct {
	Kind          string `json:"kind"`
	Name          string `json:"name"`
	Source        string `json:"source"`
	Line          int    `json:"line"`
	Column        int    `json:"column"`
	MessageSHA256 string `json:"message_sha256"`
	StackSHA256   string `json:"stack_sha256"`
}

// JSScript is one script element without its inline content.
type JSScript struct {
	Src    string `json:"src"`
	Type   string `json:"type"`
	Inline bool   `json:"inline"`
}

// JSStorage carries storage keys only; values never leave the browser.
type JSStorage struct {
	LocalKeys   []string `json:"local_keys"`
	SessionKeys []string `json:"session_keys"`
	Truncated   bool     `json:"truncated"`
}

// JavaScriptSnapshot is the bounded, secret-free JavaScript inspection result.
type JavaScriptSnapshot struct {
	URL                   string     `json:"url"`
	Issues                []JSIssue  `json:"issues"`
	IssueCount            int        `json:"issue_count"`
	Storage               JSStorage  `json:"storage"`
	Scripts               []JSScript `json:"scripts"`
	InlineHandlerElements int        `json:"inline_handler_elements"`
	Truncated             bool       `json:"truncated"`
}

// InspectJavaScript asks the worker for a JavaScript/storage snapshot of the
// session's current page. The caller must authorize the session before calling.
func (c *Client) InspectJavaScript(ctx context.Context, sessionID string) (JavaScriptSnapshot, error) {
	return inspectSnapshot(ctx, c, sessionID, "/js", validateJavaScriptSnapshot)
}

func validateJavaScriptSnapshot(snapshot JavaScriptSnapshot) error {
	if err := validateInspectedURL(snapshot.URL); err != nil {
		return fmt.Errorf("%w: invalid inspected JavaScript URL", ErrProtocol)
	}
	if snapshot.IssueCount < len(snapshot.Issues) || snapshot.IssueCount > MaxJSElements {
		return fmt.Errorf("%w: invalid JavaScript issue count", ErrProtocol)
	}
	if err := validateJSIssues(snapshot.Issues); err != nil {
		return err
	}
	if err := validateJSStorage(snapshot.Storage); err != nil {
		return err
	}
	if err := validateJSScripts(snapshot.Scripts); err != nil {
		return err
	}
	if snapshot.InlineHandlerElements < 0 || snapshot.InlineHandlerElements > MaxJSScanElements {
		return fmt.Errorf("%w: invalid inline handler count", ErrProtocol)
	}
	return nil
}

func validateJSIssues(issues []JSIssue) error {
	if len(issues) > MaxJSIssues {
		return fmt.Errorf("%w: too many JavaScript issues", ErrProtocol)
	}
	for _, issue := range issues {
		if err := validateJSIssue(issue); err != nil {
			return err
		}
	}
	return nil
}

func validateJSIssue(issue JSIssue) error {
	if err := validateJSIssueKind(issue); err != nil {
		return err
	}
	if err := validateJSIssueName(issue); err != nil {
		return err
	}
	if err := validateInspectedURL(issue.Source); err != nil {
		return fmt.Errorf("%w: invalid JavaScript issue source", ErrProtocol)
	}
	if err := validateJSIssueLocation(issue); err != nil {
		return err
	}
	return validateJSIssueDigests(issue)
}

func validateJSIssueKind(issue JSIssue) error {
	switch issue.Kind {
	case "pageerror", "console":
		return nil
	default:
		return fmt.Errorf("%w: invalid JavaScript issue kind", ErrProtocol)
	}
}

func validateJSIssueName(issue JSIssue) error {
	if err := validateDOMString(issue.Name, MaxJSIssueNameBytes); err != nil {
		return fmt.Errorf("%w: invalid JavaScript issue name", ErrProtocol)
	}
	if issue.Kind == "pageerror" && issue.Name == "" {
		return fmt.Errorf("%w: page errors require a class name", ErrProtocol)
	}
	if issue.Kind == "console" && issue.Name != "" {
		return fmt.Errorf("%w: console issues have no class name", ErrProtocol)
	}
	return nil
}

func validateJSIssueLocation(issue JSIssue) error {
	if issue.Line < 0 || issue.Line > MaxJSElements ||
		issue.Column < 0 || issue.Column > MaxJSElements {
		return fmt.Errorf("%w: invalid JavaScript issue location", ErrProtocol)
	}
	return nil
}

func validateJSIssueDigests(issue JSIssue) error {
	if !scopeHashPattern.MatchString(issue.MessageSHA256) {
		return fmt.Errorf("%w: invalid JavaScript message digest", ErrProtocol)
	}
	if issue.StackSHA256 != "" && !scopeHashPattern.MatchString(issue.StackSHA256) {
		return fmt.Errorf("%w: invalid JavaScript stack digest", ErrProtocol)
	}
	if issue.Kind == "console" && issue.StackSHA256 != "" {
		return fmt.Errorf("%w: console issues have no stack digest", ErrProtocol)
	}
	return nil
}

func validateJSStorage(storage JSStorage) error {
	if err := validateJSStorageKeys(storage.LocalKeys); err != nil {
		return err
	}
	return validateJSStorageKeys(storage.SessionKeys)
}

func validateJSStorageKeys(keys []string) error {
	if len(keys) > MaxJSStorageKeys {
		return fmt.Errorf("%w: too many storage keys", ErrProtocol)
	}
	seen := make(map[string]struct{}, len(keys))
	for _, key := range keys {
		if key == "" {
			return fmt.Errorf("%w: storage keys must not be empty", ErrProtocol)
		}
		if err := validateDOMString(key, MaxJSKeyBytes); err != nil {
			return fmt.Errorf("%w: invalid storage key", ErrProtocol)
		}
		if _, exists := seen[key]; exists {
			return fmt.Errorf("%w: duplicate storage key", ErrProtocol)
		}
		seen[key] = struct{}{}
	}
	return nil
}

func validateJSScripts(scripts []JSScript) error {
	if len(scripts) > MaxJSScripts {
		return fmt.Errorf("%w: too many inspected scripts", ErrProtocol)
	}
	for _, script := range scripts {
		if err := validateInspectedURL(script.Src); err != nil {
			return fmt.Errorf("%w: invalid inspected script URL", ErrProtocol)
		}
		if err := validateDOMString(script.Type, MaxJSScriptTypeBytes); err != nil {
			return fmt.Errorf("%w: invalid inspected script type", ErrProtocol)
		}
	}
	return nil
}
