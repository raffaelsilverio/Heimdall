package cmd

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/raffaelsilverio/Heimdall/internal/browser"
)

func TestBrowserSessionInspectReturnsASecretFreeSnapshot(t *testing.T) {
	home := t.TempDir()
	programID, accountID := createBrowserTestProgram(t, home)
	token := strings.Repeat("e", 40)
	t.Setenv("HEIMDALL_BROWSER_TOKEN", token)
	stub := newBrowserWorkerStub(t, token)

	opened := openBrowserSession(t, home, stub, programID, accountID)

	output, err := executeCommandInput(t, home, "", "browser", "session", "inspect",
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
	escapedInspectionScenario(t, "inspect", func(stub *browserWorkerStub) {
		escaped := browserInspectionSnapshot()
		escaped.URL = "https://evil.example.test/"
		stub.setInspection(escaped, 0)
	})
}

func TestBrowserSessionInspectMapsWorkerFailureAndUnknownSession(t *testing.T) {
	inspectionFailureScenario(t, "inspect",
		func(stub *browserWorkerStub) {
			stub.setInspection(browserInspectionSnapshot(), 422)
		},
		func(stub *browserWorkerStub) int {
			count, _ := stub.inspectionState()
			return count
		},
	)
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

func handleBrowserInspection(stub *browserWorkerStub, response http.ResponseWriter) {
	stub.mutex.Lock()
	stub.inspections++
	snapshot := stub.inspection
	if snapshot.URL == "" {
		snapshot = browserInspectionSnapshot()
	}
	stub.lastInspection = snapshot
	status := stub.inspectionStatus
	stub.mutex.Unlock()
	writeBrowserStubSnapshot(response, snapshot, status)
}

func writeBrowserStubSnapshot(response http.ResponseWriter, value any, status int) {
	if status != 0 {
		response.WriteHeader(status)
		_, _ = response.Write([]byte(`{"error":{"code":"inspection_failed","message":"failed"}}`))
		return
	}
	response.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(response).Encode(value)
}
