package cmd

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/raffaelsilverio/Heimdall/internal/browser"
)

func handleJavaScriptInspection(stub *browserWorkerStub, response http.ResponseWriter) {
	stub.mutex.Lock()
	stub.javascriptInspections++
	snapshot := stub.javascript
	if snapshot.URL == "" {
		snapshot = browserJavaScriptSnapshot()
	}
	stub.lastJavaScript = snapshot
	status := stub.javascriptStatus
	stub.mutex.Unlock()
	writeBrowserStubSnapshot(response, snapshot, status)
}

func (stub *browserWorkerStub) javascriptState() (int, browser.JavaScriptSnapshot) {
	stub.mutex.Lock()
	defer stub.mutex.Unlock()
	return stub.javascriptInspections, stub.lastJavaScript
}

func (stub *browserWorkerStub) setJavaScript(snapshot browser.JavaScriptSnapshot, status int) {
	stub.mutex.Lock()
	defer stub.mutex.Unlock()
	stub.javascript = snapshot
	stub.javascriptStatus = status
}

func browserJavaScriptSnapshot() browser.JavaScriptSnapshot {
	return browser.JavaScriptSnapshot{
		URL: "https://cli.example.test/dashboard",
		Issues: []browser.JSIssue{{
			Kind: "pageerror", Name: "TypeError",
			Source: "https://cli.example.test/app.js",
			Line:   9, Column: 3,
			MessageSHA256: strings.Repeat("a", 64),
			StackSHA256:   strings.Repeat("b", 64),
		}},
		IssueCount: 1,
		Storage: browser.JSStorage{
			LocalKeys: []string{"theme"}, SessionKeys: []string{"csrf"},
		},
		Scripts: []browser.JSScript{{
			Src: "https://cli.example.test/app.js", Type: "module",
		}},
		InlineHandlerElements: 2,
	}
}

func TestBrowserSessionInspectJavaScriptReturnsASecretFreeSnapshot(t *testing.T) {
	home := t.TempDir()
	programID, accountID := createBrowserTestProgram(t, home)
	token := strings.Repeat("b", 40)
	t.Setenv("HEIMDALL_BROWSER_TOKEN", token)
	stub := newBrowserWorkerStub(t, token)

	opened := openBrowserSession(t, home, stub, programID, accountID)

	output, err := executeCommandInput(t, home, "", "browser", "session", "inspect-js",
		opened.SessionID, "--url", stub.server.URL, "--json")
	if err != nil {
		t.Fatalf("inspect-js failed: %v\n%s", err, output)
	}
	var snapshot browser.JavaScriptSnapshot
	if err := json.Unmarshal([]byte(output), &snapshot); err != nil {
		t.Fatalf("decode inspect-js output: %v\n%s", err, output)
	}
	if snapshot.URL != "https://cli.example.test/dashboard" || snapshot.IssueCount != 1 ||
		len(snapshot.Issues) != 1 || snapshot.Issues[0].Kind != "pageerror" ||
		len(snapshot.Storage.LocalKeys) != 1 || snapshot.Storage.LocalKeys[0] != "theme" ||
		len(snapshot.Storage.SessionKeys) != 1 || snapshot.Storage.SessionKeys[0] != "csrf" ||
		len(snapshot.Scripts) != 1 || snapshot.Scripts[0].Src != "https://cli.example.test/app.js" ||
		snapshot.InlineHandlerElements != 2 {
		t.Fatalf("JavaScript snapshot = %+v", snapshot)
	}
	lower := strings.ToLower(output)
	for _, forbidden := range []string{"cookie", "authorization", "credential", "local_values"} {
		if strings.Contains(lower, forbidden) {
			t.Fatalf("inspect-js output leaked %q: %s", forbidden, output)
		}
	}
	inspections, last := stub.javascriptState()
	if inspections != 1 || last.URL != snapshot.URL {
		t.Fatalf("worker JavaScript inspections = %d, last = %+v", inspections, last)
	}

	output, err = executeCommandInput(t, home, "", "browser", "session", "inspect-js",
		opened.SessionID, "--url", stub.server.URL)
	if err != nil {
		t.Fatalf("text inspect-js failed: %v\n%s", err, output)
	}
	for _, expected := range []string{"Issues: 1", "Local keys: 1", "Session keys: 1", "Scripts: 1", "Inline handler elements: 2"} {
		if !strings.Contains(output, expected) {
			t.Fatalf("text inspect-js omitted %q: %s", expected, output)
		}
	}
}

func TestBrowserSessionInspectJavaScriptClosesOnAnEscapedSnapshot(t *testing.T) {
	escapedInspectionScenario(t, "inspect-js", func(stub *browserWorkerStub) {
		escaped := browserJavaScriptSnapshot()
		escaped.URL = "https://evil.example.test/"
		stub.setJavaScript(escaped, 0)
	})
}

func TestBrowserSessionInspectJavaScriptMapsWorkerFailureAndUnknownSession(t *testing.T) {
	inspectionFailureScenario(t, "inspect-js",
		func(stub *browserWorkerStub) {
			stub.setJavaScript(browserJavaScriptSnapshot(), 422)
		},
		func(stub *browserWorkerStub) int {
			count, _ := stub.javascriptState()
			return count
		},
	)
}
