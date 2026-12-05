package cmd

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/raffaelsilverio/Heimdall/internal/store"
)

func openBrowserSession(t *testing.T, home string, stub *browserWorkerStub, programID, accountID string) browserSessionView {
	t.Helper()
	output, err := executeCommandInput(t, home, "", "browser", "session", "open",
		"--program", programID, "--account", accountID, "--url", stub.server.URL, "--json")
	if err != nil {
		t.Fatalf("open failed: %v\n%s", err, output)
	}
	var opened browserSessionView
	if err := json.Unmarshal([]byte(output), &opened); err != nil {
		t.Fatalf("decode open output: %v\n%s", err, output)
	}
	return opened
}

func escapedInspectionScenario(t *testing.T, command string, setEscaped func(*browserWorkerStub)) {
	t.Helper()
	home := t.TempDir()
	programID, accountID := createBrowserTestProgram(t, home)
	token := strings.Repeat("e", 40)
	t.Setenv("HEIMDALL_BROWSER_TOKEN", token)
	stub := newBrowserWorkerStub(t, token)
	opened := openBrowserSession(t, home, stub, programID, accountID)

	setEscaped(stub)
	if _, err := executeCommandInput(t, home, "", "browser", "session", command,
		opened.SessionID, "--url", stub.server.URL); err == nil ||
		!strings.Contains(err.Error(), "left the authorized scope") ||
		!strings.Contains(err.Error(), "was closed") {
		t.Fatalf("escaped %s error = %v", command, err)
	}
	if _, closes := stub.counts(); closes != 1 {
		t.Fatalf("escaped %s worker closes = %d, want 1", command, closes)
	}
	output, err := executeCommandInput(t, home, "", "browser", "session", "list", "--json")
	if err != nil {
		t.Fatalf("list failed: %v\n%s", err, output)
	}
	var listed []browserSessionView
	if err := json.Unmarshal([]byte(output), &listed); err != nil || len(listed) != 1 ||
		listed[0].Status != store.BrowserSessionClosed {
		t.Fatalf("sessions after escaped %s = %+v, err = %v", command, listed, err)
	}
}

func inspectionFailureScenario(t *testing.T, command string, setFailure func(*browserWorkerStub), count func(*browserWorkerStub) int) {
	t.Helper()
	home := t.TempDir()
	programID, accountID := createBrowserTestProgram(t, home)
	token := strings.Repeat("f", 40)
	t.Setenv("HEIMDALL_BROWSER_TOKEN", token)
	stub := newBrowserWorkerStub(t, token)
	opened := openBrowserSession(t, home, stub, programID, accountID)

	setFailure(stub)
	if _, err := executeCommandInput(t, home, "", "browser", "session", command,
		opened.SessionID, "--url", stub.server.URL); err == nil ||
		!strings.Contains(err.Error(), "could not inspect the page") {
		t.Fatalf("%s failure error = %v", command, err)
	}
	if _, closes := stub.counts(); closes != 0 {
		t.Fatalf("%s failure closed the session: %d", command, closes)
	}

	if _, err := executeCommandInput(t, home, "", "browser", "session", command,
		"22222222-2222-4222-8222-222222222222", "--url", stub.server.URL); err == nil ||
		!strings.Contains(err.Error(), "not found") {
		t.Fatalf("unknown session error = %v", err)
	}
	if got := count(stub); got != 1 {
		t.Fatalf("unknown session reached the worker: %d", got)
	}
}
