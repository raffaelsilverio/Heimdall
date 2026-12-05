package cmd

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/raffaelsilverio/Heimdall/internal/assessment"
	"github.com/raffaelsilverio/Heimdall/internal/browser"
	"github.com/raffaelsilverio/Heimdall/internal/store"
)

type browserWorkerStub struct {
	server           *httptest.Server
	token            string
	mutex            sync.Mutex
	opens            int
	closes           int
	navigations      int
	actions          int
	inspections      int
	lastOpen         browser.SessionRequest
	lastNavigation   browser.Navigation
	lastAction       browser.ActionRequest
	lastInspection   browser.DOMSnapshot
	navigateURL      string
	navigateStatus   int
	actionURL        string
	actionStatus     int
	actionNavigated  bool
	inspection       browser.DOMSnapshot
	inspectionStatus int
	returnErr        int
}

func newBrowserWorkerStub(t *testing.T, token string) *browserWorkerStub {
	t.Helper()
	stub := &browserWorkerStub{token: token}
	stub.server = httptest.NewServer(http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		if request.Header.Get("Authorization") != "Bearer "+stub.token {
			response.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch {
		case request.Method == http.MethodPost && request.URL.Path == "/v1/sessions":
			var input browser.SessionRequest
			if err := json.NewDecoder(request.Body).Decode(&input); err != nil {
				t.Errorf("decode session request: %v", err)
				response.WriteHeader(http.StatusBadRequest)
				return
			}
			stub.mutex.Lock()
			stub.opens++
			stub.lastOpen = input
			status := stub.returnErr
			stub.mutex.Unlock()
			if status != 0 {
				response.WriteHeader(status)
				_, _ = response.Write([]byte(`{"error":{"code":"driver_unavailable","message":"unavailable"}}`))
				return
			}
			response.Header().Set("Content-Type", "application/json")
			response.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(response).Encode(map[string]any{
				"session_id":      uuid.NewString(),
				"program_id":      input.ProgramID,
				"test_account_id": input.TestAccountID,
				"scope_hash":      input.ScopeHash,
				"policy_revision": input.PolicyRevision,
				"created_at":      time.Now().UTC().Format(time.RFC3339),
			})
		case request.Method == http.MethodPost && strings.HasSuffix(request.URL.Path, "/navigate"):
			var input struct {
				URL string `json:"url"`
			}
			if err := json.NewDecoder(request.Body).Decode(&input); err != nil {
				t.Errorf("decode navigation request: %v", err)
				response.WriteHeader(http.StatusBadRequest)
				return
			}
			stub.mutex.Lock()
			stub.navigations++
			stub.lastNavigation = browser.Navigation{URL: input.URL, Status: http.StatusOK}
			finalURL := stub.navigateURL
			status := stub.navigateStatus
			if finalURL == "" {
				finalURL = input.URL
			}
			if status == 0 {
				status = http.StatusOK
			}
			stub.mutex.Unlock()
			response.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(response).Encode(browser.Navigation{URL: finalURL, Status: status})
		case request.Method == http.MethodPost && strings.HasSuffix(request.URL.Path, "/act"):
			var input browser.ActionRequest
			if err := json.NewDecoder(request.Body).Decode(&input); err != nil {
				t.Errorf("decode action request: %v", err)
				response.WriteHeader(http.StatusBadRequest)
				return
			}
			stub.mutex.Lock()
			stub.actions++
			stub.lastAction = input
			finalURL := stub.actionURL
			navigated := stub.actionNavigated
			status := stub.actionStatus
			stub.mutex.Unlock()
			if status != 0 {
				response.WriteHeader(status)
				_, _ = response.Write([]byte(`{"error":{"code":"action_failed","message":"failed"}}`))
				return
			}
			if finalURL == "" {
				finalURL = "https://cli.example.test/dashboard"
			}
			response.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(response).Encode(browser.ActionOutcome{
				URL:       finalURL,
				Navigated: navigated,
				Requests:  []browser.NetworkObservation{},
			})
		case request.Method == http.MethodGet && strings.HasSuffix(request.URL.Path, "/dom"):
			stub.mutex.Lock()
			stub.inspections++
			snapshot := stub.inspection
			if snapshot.URL == "" {
				snapshot = browserInspectionSnapshot()
			}
			stub.lastInspection = snapshot
			status := stub.inspectionStatus
			stub.mutex.Unlock()
			if status != 0 {
				response.WriteHeader(status)
				_, _ = response.Write([]byte(`{"error":{"code":"inspection_failed","message":"failed"}}`))
				return
			}
			response.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(response).Encode(snapshot)
		case request.Method == http.MethodDelete && strings.HasPrefix(request.URL.Path, "/v1/sessions/"):
			stub.mutex.Lock()
			stub.closes++
			stub.mutex.Unlock()
			response.WriteHeader(http.StatusNoContent)
		default:
			response.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(stub.server.Close)
	return stub
}

func (stub *browserWorkerStub) counts() (int, int) {
	stub.mutex.Lock()
	defer stub.mutex.Unlock()
	return stub.opens, stub.closes
}

func (stub *browserWorkerStub) lastRequest() browser.SessionRequest {
	stub.mutex.Lock()
	defer stub.mutex.Unlock()
	return stub.lastOpen
}

func (stub *browserWorkerStub) navigationState() (int, browser.Navigation) {
	stub.mutex.Lock()
	defer stub.mutex.Unlock()
	return stub.navigations, stub.lastNavigation
}

func (stub *browserWorkerStub) setFinalURL(finalURL string) {
	stub.mutex.Lock()
	defer stub.mutex.Unlock()
	stub.navigateURL = finalURL
}

func (stub *browserWorkerStub) actionState() (int, browser.ActionRequest) {
	stub.mutex.Lock()
	defer stub.mutex.Unlock()
	return stub.actions, stub.lastAction
}

func (stub *browserWorkerStub) setAction(finalURL string, navigated bool, status int) {
	stub.mutex.Lock()
	defer stub.mutex.Unlock()
	stub.actionURL = finalURL
	stub.actionNavigated = navigated
	stub.actionStatus = status
}

func createBrowserTestProgram(t *testing.T, home string) (string, string) {
	t.Helper()
	ctx := context.Background()
	database, err := store.Open(ctx, filepath.Join(home, "heimdall.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := database.Close(); err != nil {
			t.Fatal(err)
		}
	}()
	now := time.Now().UTC()
	program, err := database.CreateProgram(ctx, store.CreateProgramParams{
		Name:                   "Browser CLI",
		AuthorizationReference: "internal:browser-cli-test",
		ExpiresAt:              now.Add(24 * time.Hour),
		Timezone:               "UTC",
		Scope: assessment.Scope{Entries: []assessment.ScopeEntry{{
			Effect: assessment.ScopeInclude, Type: assessment.ScopeDomain,
			Value: "cli.example.test", Ports: []uint16{443},
		}}},
	}, now)
	if err != nil {
		t.Fatal(err)
	}
	if err := database.ActivateProgram(ctx, program.ID, now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	account, err := database.AddProgramTestAccount(ctx, program.ID, assessment.TestAccount{
		ID: "cli-account", Identity: "cli-account@example.test", Role: assessment.TestAccountRoleUser,
	}, now.Add(2*time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	return program.ID, account.ID
}

func TestBrowserSessionCommandsOpenListAndClose(t *testing.T) {
	home := t.TempDir()
	programID, accountID := createBrowserTestProgram(t, home)
	token := strings.Repeat("c", 40)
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
	if opened.Status != store.BrowserSessionOpen || opened.ProgramID != programID ||
		opened.TestAccountID != accountID || opened.PolicyRevision != 1 {
		t.Fatalf("unexpected opened session: %+v", opened)
	}
	if _, err := uuid.Parse(opened.SessionID); err != nil {
		t.Fatalf("session id is not a UUID: %v", err)
	}
	opens, _ := stub.counts()
	lastOpen := stub.lastRequest()
	if opens != 1 || lastOpen.ProgramID != programID || lastOpen.TestAccountID != accountID {
		t.Fatalf("worker open request = %+v (opens=%d)", lastOpen, opens)
	}
	if lastOpen.ScopeHash != opened.ScopeHash || lastOpen.PolicyRevision != opened.PolicyRevision {
		t.Fatalf("worker request did not bind the authorized scope/policy: %+v", lastOpen)
	}
	if lastOpen.Profile.UserAgent != assessment.DefaultRequestUserAgent || len(lastOpen.Profile.Headers) != 0 {
		t.Fatalf("worker request did not carry the default request profile: %+v", lastOpen.Profile)
	}

	if _, err := executeCommandInput(t, home, "", "browser", "session", "open",
		"--program", programID, "--account", accountID, "--url", stub.server.URL); err == nil ||
		!strings.Contains(err.Error(), "already exists") {
		t.Fatalf("duplicate open error = %v", err)
	}
	if opens, _ := stub.counts(); opens != 1 {
		t.Fatalf("duplicate open reached the worker: %d", opens)
	}

	output, err = executeCommandInput(t, home, "", "browser", "session", "list", "--json")
	if err != nil {
		t.Fatalf("list failed: %v\n%s", err, output)
	}
	var listed []browserSessionView
	if err := json.Unmarshal([]byte(output), &listed); err != nil || len(listed) != 1 || listed[0].SessionID != opened.SessionID {
		t.Fatalf("listed sessions = %+v, err = %v", listed, err)
	}

	output, err = executeCommandInput(t, home, "", "browser", "session", "close", opened.SessionID, "--url", stub.server.URL)
	if err != nil {
		t.Fatalf("close failed: %v\n%s", err, output)
	}
	if !strings.Contains(output, opened.SessionID) {
		t.Fatalf("close output omitted the session id: %s", output)
	}
	if _, closes := stub.counts(); closes != 1 {
		t.Fatalf("worker close calls = %d", closes)
	}

	output, err = executeCommandInput(t, home, "", "browser", "session", "list", programID, "--json")
	if err != nil {
		t.Fatalf("list after close failed: %v\n%s", err, output)
	}
	listed = nil
	if err := json.Unmarshal([]byte(output), &listed); err != nil || len(listed) != 1 ||
		listed[0].Status != store.BrowserSessionClosed || listed[0].ClosedAt == nil {
		t.Fatalf("closed session listing = %+v, err = %v", listed, err)
	}

	output, err = executeCommandInput(t, home, "", "browser", "session", "open",
		"--program", programID, "--account", accountID, "--url", stub.server.URL, "--json")
	if err != nil {
		t.Fatalf("reopen failed: %v\n%s", err, output)
	}
	var reopened browserSessionView
	if err := json.Unmarshal([]byte(output), &reopened); err != nil || reopened.SessionID == opened.SessionID {
		t.Fatalf("reopened session = %+v, err = %v", reopened, err)
	}
	if _, err := executeCommandInput(t, home, "", "browser", "session", "close", reopened.SessionID, "--force"); err != nil {
		t.Fatalf("forced close failed: %v", err)
	}
	if _, closes := stub.counts(); closes != 1 {
		t.Fatalf("forced close contacted the worker: %d", closes)
	}

	t.Setenv("HEIMDALL_BROWSER_TOKEN", "")
	if _, err := executeCommandInput(t, home, "", "browser", "session", "open",
		"--program", programID, "--account", accountID, "--url", stub.server.URL); err == nil ||
		!strings.Contains(err.Error(), "HEIMDALL_BROWSER_TOKEN") {
		t.Fatalf("missing token error = %v", err)
	}
}

func TestBrowserSessionCommandsRefuseUnauthorizedAccounts(t *testing.T) {
	home := t.TempDir()
	programID, accountID := createBrowserTestProgram(t, home)
	token := strings.Repeat("d", 40)
	t.Setenv("HEIMDALL_BROWSER_TOKEN", token)
	stub := newBrowserWorkerStub(t, token)

	database, err := store.Open(context.Background(), filepath.Join(home, "heimdall.db"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := database.RevokeProgramTestAccount(context.Background(), programID, accountID, time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	if err := database.Close(); err != nil {
		t.Fatal(err)
	}

	if _, err := executeCommandInput(t, home, "", "browser", "session", "open",
		"--program", programID, "--account", accountID, "--url", stub.server.URL); err == nil ||
		!strings.Contains(err.Error(), "revoked") {
		t.Fatalf("revoked account error = %v", err)
	}
	if opens, _ := stub.counts(); opens != 0 {
		t.Fatalf("revoked account reached the worker: %d", opens)
	}

	database, err = store.Open(context.Background(), filepath.Join(home, "heimdall.db"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := database.SetKillSwitch(context.Background(), true, "operator", "test halt", time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	if err := database.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := executeCommandInput(t, home, "", "browser", "session", "open",
		"--program", programID, "--account", accountID, "--url", stub.server.URL); err == nil ||
		!strings.Contains(err.Error(), "kill switch") {
		t.Fatalf("kill switch error = %v", err)
	}
	if opens, _ := stub.counts(); opens != 0 {
		t.Fatalf("kill-switched open reached the worker: %d", opens)
	}
}

func TestBrowserSessionOpenRejectsUnknownAccountAndWorkerFailure(t *testing.T) {
	home := t.TempDir()
	programID, accountID := createBrowserTestProgram(t, home)
	token := strings.Repeat("e", 40)
	t.Setenv("HEIMDALL_BROWSER_TOKEN", token)
	stub := newBrowserWorkerStub(t, token)

	output, err := executeCommandInput(t, home, "", "browser", "session", "open",
		"--program", programID, "--account", "unknown-account", "--url", stub.server.URL)
	if err == nil || output != "" {
		t.Fatalf("unknown account open = %q, err = %v", output, err)
	}
	if opens, _ := stub.counts(); opens != 0 {
		t.Fatalf("unknown account reached the worker: %d", opens)
	}

	// A worker failure must not leave a recorded row behind.
	stub.mutex.Lock()
	stub.returnErr = http.StatusServiceUnavailable
	stub.mutex.Unlock()
	if _, err := executeCommandInput(t, home, "", "browser", "session", "open",
		"--program", programID, "--account", accountID, "--url", stub.server.URL); err == nil {
		t.Fatal("worker failure was accepted")
	}
	output, err = executeCommandInput(t, home, "", "browser", "session", "list", "--json")
	if err != nil {
		t.Fatalf("list failed: %v\n%s", err, output)
	}
	var listed []browserSessionView
	if err := json.Unmarshal([]byte(output), &listed); err != nil || len(listed) != 0 {
		t.Fatalf("sessions after worker failure = %+v, err = %v", listed, err)
	}
}

func TestBrowserSessionNavigateStaysInsideScope(t *testing.T) {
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

	target := "https://cli.example.test/login?next=%2Fdashboard"
	output, err = executeCommandInput(t, home, "", "browser", "session", "navigate",
		opened.SessionID, "--target", target, "--url", stub.server.URL, "--json")
	if err != nil {
		t.Fatalf("navigate failed: %v\n%s", err, output)
	}
	var navigation browser.Navigation
	if err := json.Unmarshal([]byte(output), &navigation); err != nil || navigation.URL != target ||
		navigation.Status != http.StatusOK {
		t.Fatalf("navigation output = %+v, err = %v", navigation, err)
	}
	navigations, lastNavigation := stub.navigationState()
	if navigations != 1 || lastNavigation.URL != target {
		t.Fatalf("worker navigations = %d, last = %+v", navigations, lastNavigation)
	}

	if _, err := executeCommandInput(t, home, "", "browser", "session", "navigate",
		opened.SessionID, "--target", "https://evil.example.test/", "--url", stub.server.URL); err == nil ||
		!strings.Contains(err.Error(), "outside the program") {
		t.Fatalf("out-of-scope target error = %v", err)
	}
	if navigations, _ := stub.navigationState(); navigations != 1 {
		t.Fatalf("out-of-scope target reached the worker: %d", navigations)
	}

	// A worker-reported redirect outside the scope must close the session.
	stub.setFinalURL("https://evil.example.test/")
	if _, err := executeCommandInput(t, home, "", "browser", "session", "navigate",
		opened.SessionID, "--target", "https://cli.example.test/dashboard", "--url", stub.server.URL); err == nil ||
		!strings.Contains(err.Error(), "left the authorized scope") ||
		!strings.Contains(err.Error(), "was closed") {
		t.Fatalf("escaped redirect error = %v", err)
	}
	if navigations, _ := stub.navigationState(); navigations != 2 {
		t.Fatalf("redirect escape did not reach the worker: %d", navigations)
	}
	if _, closes := stub.counts(); closes != 1 {
		t.Fatalf("escaped session worker closes = %d, want 1", closes)
	}
	output, err = executeCommandInput(t, home, "", "browser", "session", "list", "--json")
	if err != nil {
		t.Fatalf("list failed: %v\n%s", err, output)
	}
	var listed []browserSessionView
	if err := json.Unmarshal([]byte(output), &listed); err != nil || len(listed) != 1 ||
		listed[0].Status != store.BrowserSessionClosed {
		t.Fatalf("sessions after redirect escape = %+v, err = %v", listed, err)
	}
}
