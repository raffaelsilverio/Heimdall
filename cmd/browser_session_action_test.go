package cmd

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/raffaelsilverio/Heimdall/internal/browser"
	"github.com/raffaelsilverio/Heimdall/internal/store"
)

func TestBrowserSessionActionsStayInsideScopeAndHideFillValue(t *testing.T) {
	home := t.TempDir()
	programID, accountID := createBrowserTestProgram(t, home)
	token := strings.Repeat("a", 40)
	t.Setenv("HEIMDALL_BROWSER_TOKEN", token)
	stub := newBrowserWorkerStub(t, token)

	output, err := executeCommandInput(t, home, "", "browser", "session", "open",
		"--program", programID, "--account", accountID, "--url", stub.server.URL, "--json")
	if err != nil {
		t.Fatalf("open failed: %v\n%s", err, output)
	}
	var opened browserSessionView
	if err := json.Unmarshal([]byte(output), &opened); err != nil {
		t.Fatalf("decode open output: %v\n%s", err, output)
	}

	stub.setAction("https://cli.example.test/dashboard", true, 0)
	output, err = executeCommandInput(t, home, "", "browser", "session", "act",
		opened.SessionID, "--action", "click", "--selector", "#login",
		"--url", stub.server.URL, "--json")
	if err != nil {
		t.Fatalf("click failed: %v\n%s", err, output)
	}
	var outcome browser.ActionOutcome
	if err := json.Unmarshal([]byte(output), &outcome); err != nil ||
		outcome.URL != "https://cli.example.test/dashboard" || !outcome.Navigated {
		t.Fatalf("click outcome = %+v, err = %v", outcome, err)
	}
	actions, lastAction := stub.actionState()
	if actions != 1 || lastAction.Action != "click" || lastAction.Selector != "#login" ||
		lastAction.Value != "" {
		t.Fatalf("worker click action = %+v (actions=%d)", lastAction, actions)
	}

	const marker = "s3cret-marker"
	output, err = executeCommandInput(t, home, "", "browser", "session", "act",
		opened.SessionID, "--action", "fill", "--selector", "#password",
		"--value", marker, "--url", stub.server.URL, "--json")
	if err != nil {
		t.Fatalf("fill failed: %v\n%s", err, output)
	}
	if strings.Contains(output, marker) {
		t.Fatalf("fill output leaked the value: %s", output)
	}
	actions, lastAction = stub.actionState()
	if actions != 2 || lastAction.Action != "fill" || lastAction.Selector != "#password" ||
		lastAction.Value != marker {
		t.Fatalf("worker fill action = %+v (actions=%d)", lastAction, actions)
	}

	output, err = executeCommandInput(t, home, "", "browser", "session", "act",
		opened.SessionID, "--action", "fill", "--selector", "#password",
		"--value", marker, "--url", stub.server.URL)
	if err != nil {
		t.Fatalf("text fill failed: %v\n%s", err, output)
	}
	if strings.Contains(output, marker) {
		t.Fatalf("text fill output leaked the value: %s", output)
	}

	output, err = executeCommandInput(t, home, "", "browser", "session", "act",
		opened.SessionID, "--action", "submit", "--selector", "form#login",
		"--url", stub.server.URL)
	if err != nil {
		t.Fatalf("submit failed: %v\n%s", err, output)
	}
	actions, lastAction = stub.actionState()
	if actions != 4 || lastAction.Action != "submit" || lastAction.Selector != "form#login" {
		t.Fatalf("worker submit action = %+v (actions=%d)", lastAction, actions)
	}

	if _, err := executeCommandInput(t, home, "", "browser", "session", "act",
		opened.SessionID, "--action", "fill", "--selector", "#password",
		"--url", stub.server.URL); err == nil || !strings.Contains(err.Error(), "required") {
		t.Fatalf("fill without value error = %v", err)
	}
	if _, err := executeCommandInput(t, home, "", "browser", "session", "act",
		opened.SessionID, "--action", "click", "--selector", "#login",
		"--value", marker, "--url", stub.server.URL); err == nil ||
		!strings.Contains(err.Error(), "only valid for fill") {
		t.Fatalf("click with value error = %v", err)
	}
	if _, err := executeCommandInput(t, home, "", "browser", "session", "act",
		opened.SessionID, "--action", "press", "--selector", "#login",
		"--url", stub.server.URL); err == nil || !strings.Contains(err.Error(), "click, fill, or submit") {
		t.Fatalf("unknown action error = %v", err)
	}
	if actions, _ := stub.actionState(); actions != 4 {
		t.Fatalf("invalid actions reached the worker: %d", actions)
	}

	// An action that finishes outside the scope must close the session.
	stub.setAction("https://evil.example.test/", true, 0)
	if _, err := executeCommandInput(t, home, "", "browser", "session", "act",
		opened.SessionID, "--action", "click", "--selector", "#login",
		"--url", stub.server.URL); err == nil ||
		!strings.Contains(err.Error(), "left the authorized scope") ||
		!strings.Contains(err.Error(), "was closed") {
		t.Fatalf("escaped action error = %v", err)
	}
	if _, closes := stub.counts(); closes != 1 {
		t.Fatalf("escaped action worker closes = %d, want 1", closes)
	}
	output, err = executeCommandInput(t, home, "", "browser", "session", "list", "--json")
	if err != nil {
		t.Fatalf("list failed: %v\n%s", err, output)
	}
	var listed []browserSessionView
	if err := json.Unmarshal([]byte(output), &listed); err != nil || len(listed) != 1 ||
		listed[0].Status != store.BrowserSessionClosed {
		t.Fatalf("sessions after escaped action = %+v, err = %v", listed, err)
	}
}

func TestBrowserSessionActionWorkerFailures(t *testing.T) {
	home := t.TempDir()
	programID, accountID := createBrowserTestProgram(t, home)
	token := strings.Repeat("b", 40)
	t.Setenv("HEIMDALL_BROWSER_TOKEN", token)
	stub := newBrowserWorkerStub(t, token)

	output, err := executeCommandInput(t, home, "", "browser", "session", "open",
		"--program", programID, "--account", accountID, "--url", stub.server.URL, "--json")
	if err != nil {
		t.Fatalf("open failed: %v\n%s", err, output)
	}
	var opened browserSessionView
	if err := json.Unmarshal([]byte(output), &opened); err != nil {
		t.Fatalf("decode open output: %v\n%s", err, output)
	}

	stub.setAction("", false, http.StatusUnprocessableEntity)
	if _, err := executeCommandInput(t, home, "", "browser", "session", "act",
		opened.SessionID, "--action", "click", "--selector", "#missing",
		"--url", stub.server.URL); err == nil ||
		!strings.Contains(err.Error(), "could not complete the action") {
		t.Fatalf("action failure error = %v", err)
	}
	if _, closes := stub.counts(); closes != 0 {
		t.Fatalf("action failure closed the session: %d", closes)
	}

	stub.setAction("", false, http.StatusPreconditionFailed)
	if _, err := executeCommandInput(t, home, "", "browser", "session", "act",
		opened.SessionID, "--action", "click", "--selector", "#login",
		"--url", stub.server.URL); err == nil ||
		!strings.Contains(err.Error(), "left the authorized scope") ||
		!strings.Contains(err.Error(), "was closed") {
		t.Fatalf("egress block error = %v", err)
	}
	if _, closes := stub.counts(); closes != 1 {
		t.Fatalf("egress block worker closes = %d, want 1", closes)
	}
}
