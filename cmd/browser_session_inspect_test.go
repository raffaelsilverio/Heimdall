package cmd

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/raffaelsilverio/Heimdall/internal/browser"
	"github.com/raffaelsilverio/Heimdall/internal/store"
)

func TestBrowserSessionInspectReturnsASecretFreeSnapshot(t *testing.T) {
	home := t.TempDir()
	programID, accountID := createBrowserTestProgram(t, home)
	token := strings.Repeat("e", 40)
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

	output, err = executeCommandInput(t, home, "", "browser", "session", "inspect",
		opened.SessionID, "--url", stub.server.URL, "--json")
	if err != nil {
		t.Fatalf("inspect failed: %v\n%s", err, output)
	}
	var snapshot browser.DOMSnapshot
	if err := json.Unmarshal([]byte(output), &snapshot); err != nil {
		t.Fatalf("decode inspect output: %v\n%s", err, output)
	}
	if snapshot.URL != "https://cli.example.test/dashboard" || snapshot.Elements != 4 ||
		len(snapshot.Forms) != 1 || len(snapshot.Forms[0].Fields) != 1 ||
		len(snapshot.Controls) != 1 ||
		snapshot.Controls[0].URL != "https://cli.example.test/help" {
		t.Fatalf("inspection output = %+v", snapshot)
	}
	lower := strings.ToLower(output)
	for _, forbidden := range []string{"cookie", "token", "authorization", "storage", "value", "placeholder"} {
		if strings.Contains(lower, forbidden) {
			t.Fatalf("inspection output leaked %q: %s", forbidden, output)
		}
	}
	inspections, last := stub.inspectionState()
	if inspections != 1 || last.URL != snapshot.URL {
		t.Fatalf("worker inspections = %d, last = %+v", inspections, last)
	}

	output, err = executeCommandInput(t, home, "", "browser", "session", "inspect",
		opened.SessionID, "--url", stub.server.URL)
	if err != nil {
		t.Fatalf("text inspect failed: %v\n%s", err, output)
	}
	for _, expected := range []string{"Elements: 4", "Forms: 1", "Fields: 1", "Controls: 1"} {
		if !strings.Contains(output, expected) {
			t.Fatalf("text inspection omitted %q: %s", expected, output)
		}
	}
}

func TestBrowserSessionInspectClosesOnAnEscapedSnapshot(t *testing.T) {
	home := t.TempDir()
	programID, accountID := createBrowserTestProgram(t, home)
	token := strings.Repeat("f", 40)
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

	escaped := browserInspectionSnapshot()
	escaped.URL = "https://evil.example.test/"
	stub.setInspection(escaped, 0)
	if _, err := executeCommandInput(t, home, "", "browser", "session", "inspect",
		opened.SessionID, "--url", stub.server.URL); err == nil ||
		!strings.Contains(err.Error(), "left the authorized scope") ||
		!strings.Contains(err.Error(), "was closed") {
		t.Fatalf("escaped inspection error = %v", err)
	}
	if _, closes := stub.counts(); closes != 1 {
		t.Fatalf("escaped inspection worker closes = %d, want 1", closes)
	}
	output, err = executeCommandInput(t, home, "", "browser", "session", "list", "--json")
	if err != nil {
		t.Fatalf("list failed: %v\n%s", err, output)
	}
	var listed []browserSessionView
	if err := json.Unmarshal([]byte(output), &listed); err != nil || len(listed) != 1 ||
		listed[0].Status != store.BrowserSessionClosed {
		t.Fatalf("sessions after escaped inspection = %+v, err = %v", listed, err)
	}
}

func TestBrowserSessionInspectMapsWorkerFailureAndUnknownSession(t *testing.T) {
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

	stub.setInspection(browserInspectionSnapshot(), http.StatusUnprocessableEntity)
	if _, err := executeCommandInput(t, home, "", "browser", "session", "inspect",
		opened.SessionID, "--url", stub.server.URL); err == nil ||
		!strings.Contains(err.Error(), "could not inspect the page") {
		t.Fatalf("inspection failure error = %v", err)
	}
	if _, closes := stub.counts(); closes != 0 {
		t.Fatalf("inspection failure closed the session: %d", closes)
	}

	if _, err := executeCommandInput(t, home, "", "browser", "session", "inspect",
		"22222222-2222-4222-8222-222222222222", "--url", stub.server.URL); err == nil ||
		!strings.Contains(err.Error(), "not found") {
		t.Fatalf("unknown session error = %v", err)
	}
	if inspections, _ := stub.inspectionState(); inspections != 1 {
		t.Fatalf("unknown session reached the worker: %d", inspections)
	}
}
func (stub *browserWorkerStub) inspectionState() (int, browser.DOMSnapshot) {
	stub.mutex.Lock()
	defer stub.mutex.Unlock()
	return stub.inspections, stub.lastInspection
}

func (stub *browserWorkerStub) setInspection(snapshot browser.DOMSnapshot, status int) {
	stub.mutex.Lock()
	defer stub.mutex.Unlock()
	stub.inspection = snapshot
	stub.inspectionStatus = status
}

func browserInspectionSnapshot() browser.DOMSnapshot {
	return browser.DOMSnapshot{
		URL:      "https://cli.example.test/dashboard",
		Elements: 4,
		Counts: browser.DOMCounts{
			Forms: 1, Inputs: 1, Buttons: 0, Links: 1,
			Selects: 0, Textareas: 0, Scripts: 0, Iframes: 0,
		},
		Forms: []browser.DOMForm{{
			Action: "https://cli.example.test/login",
			Method: "post",
			Fields: []browser.DOMField{{
				Name: "username", Type: "text", Autocomplete: "username",
			}},
		}},
		Controls: []browser.DOMControl{{
			Tag: "a", URL: "https://cli.example.test/help",
		}},
	}
}
