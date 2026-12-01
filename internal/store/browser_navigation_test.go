package store

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/raffaelsilverio/Heimdall/internal/assessment"
)

func browserNavigationFixture(t *testing.T, now time.Time) (*Store, BrowserSession, assessment.Program) {
	t.Helper()
	database := openTestStore(t)
	ctx := context.Background()
	program, err := database.CreateProgram(ctx, CreateProgramParams{
		Name:                   "Browser Navigation",
		AuthorizationReference: "internal:browser-navigation-test",
		ExpiresAt:              now.Add(24 * time.Hour),
		Timezone:               "UTC",
		Scope: assessment.Scope{Entries: []assessment.ScopeEntry{{
			Effect: assessment.ScopeInclude, Type: assessment.ScopeDomain,
			Value: "browser.example.test", Ports: []uint16{443},
		}}},
	}, now)
	if err != nil {
		t.Fatal(err)
	}
	if err := database.ActivateProgram(ctx, program.ID, now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	account, err := database.AddProgramTestAccount(ctx, program.ID, assessment.TestAccount{
		ID: "navigation-account", Identity: "navigation@example.test", Role: assessment.TestAccountRoleUser,
	}, now.Add(2*time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	authorization, err := database.AuthorizeBrowserSession(ctx, program.ID, account.ID, now.Add(3*time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	session, err := database.RecordBrowserSession(ctx, BrowserSession{
		ID:             uuid.NewString(),
		ProgramID:      program.ID,
		TestAccountID:  account.ID,
		ScopeHash:      program.ScopeHash,
		PolicyRevision: authorization.BrowserSessionPolicyRevision(),
		CreatedAt:      now.Add(3 * time.Minute),
	}, now.Add(3*time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	return database, session, program
}

func TestBrowserNavigationAuthorization(t *testing.T) {
	now := time.Date(2026, time.November, 30, 9, 0, 0, 0, time.UTC)
	database, session, program := browserNavigationFixture(t, now)
	ctx := context.Background()

	navigation, err := database.AuthorizeBrowserNavigation(ctx, session.ID,
		"https://browser.example.test/login?next=%2Fdashboard", now.Add(4*time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if navigation.Session.ID != session.ID || navigation.Program.ID != program.ID ||
		navigation.Profile.UserAgent != assessment.DefaultRequestUserAgent ||
		navigation.Target != "https://browser.example.test/login?next=%2Fdashboard" {
		t.Fatalf("unexpected navigation authorization: %+v", navigation)
	}
	if err := navigation.VerifyBrowserNavigationOutcome("https://browser.example.test/dashboard"); err != nil {
		t.Fatalf("in-scope redirect was rejected: %v", err)
	}
	if err := navigation.VerifyBrowserNavigationOutcome("https://evil.example.test/"); err == nil {
		t.Fatal("out-of-scope redirect was accepted")
	}

	if _, err := database.AuthorizeBrowserNavigation(ctx, session.ID,
		"https://evil.example.test/", now.Add(4*time.Minute)); err == nil ||
		!strings.Contains(err.Error(), "outside the program") {
		t.Fatalf("out-of-scope target error = %v", err)
	}
	if _, err := database.AuthorizeBrowserNavigation(ctx, session.ID,
		"http://browser.example.test/", now.Add(4*time.Minute)); err == nil ||
		!strings.Contains(err.Error(), "outside the program") {
		t.Fatalf("unauthorized port error = %v", err)
	}
	if _, err := database.AuthorizeBrowserNavigation(ctx, session.ID,
		"https://browser.example.test/\n", now.Add(4*time.Minute)); err == nil {
		t.Fatal("control character was accepted")
	}
	if _, err := database.AuthorizeBrowserNavigation(ctx, "not-a-uuid",
		"https://browser.example.test/", now.Add(4*time.Minute)); err == nil ||
		!strings.Contains(err.Error(), "session id") {
		t.Fatalf("invalid session id error = %v", err)
	}
	if _, err := database.AuthorizeBrowserNavigation(ctx, uuid.NewString(),
		"https://browser.example.test/", now.Add(4*time.Minute)); err == nil ||
		!strings.Contains(err.Error(), "not found") {
		t.Fatalf("unknown session error = %v", err)
	}

	if _, err := database.CloseBrowserSession(ctx, session.ID, now.Add(5*time.Minute)); err != nil {
		t.Fatal(err)
	}
	if _, err := database.AuthorizeBrowserNavigation(ctx, session.ID,
		"https://browser.example.test/", now.Add(5*time.Minute)); err == nil ||
		!strings.Contains(err.Error(), "closed") {
		t.Fatalf("closed session error = %v", err)
	}
}

func TestBrowserNavigationRejectsStaleSessionState(t *testing.T) {
	now := time.Date(2026, time.November, 30, 10, 0, 0, 0, time.UTC)
	database, session, program := browserNavigationFixture(t, now)
	ctx := context.Background()

	changedScope, err := assessment.NormalizeScope(assessment.Scope{Entries: []assessment.ScopeEntry{{
		Effect: assessment.ScopeInclude, Type: assessment.ScopeDomain,
		Value: "other.example.test", Ports: []uint16{443},
	}}})
	if err != nil {
		t.Fatal(err)
	}
	scopeJSON, err := json.Marshal(changedScope)
	if err != nil {
		t.Fatal(err)
	}
	fingerprint, err := assessment.ScopeFingerprint(changedScope)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := database.db.ExecContext(ctx,
		`UPDATE programs SET scope_json = ?, scope_hash = ? WHERE id = ?`,
		string(scopeJSON), fingerprint, program.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := database.AuthorizeBrowserNavigation(ctx, session.ID,
		"https://browser.example.test/", now.Add(4*time.Minute)); err == nil ||
		!strings.Contains(err.Error(), "scope changed") {
		t.Fatalf("changed scope error = %v", err)
	}

	// Restore the authorized scope and tighten an unrelated data-access rule so
	// the policy revision moves while the owned test account stays admitted.
	originalScope, err := assessment.NormalizeScope(program.Scope)
	if err != nil {
		t.Fatal(err)
	}
	originalJSON, err := json.Marshal(originalScope)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := database.db.ExecContext(ctx,
		`UPDATE programs SET scope_json = ?, scope_hash = ? WHERE id = ?`,
		string(originalJSON), program.ScopeHash, program.ID); err != nil {
		t.Fatal(err)
	}
	tightened := assessment.DefaultDataAccessPolicy()
	tightened.AllowExplicitlyAuthorizedAccounts = false
	saved, err := database.SetProgramDataAccess(ctx, program.ID, tightened, now.Add(4*time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if saved.Revision == session.PolicyRevision {
		t.Fatalf("policy revision did not move: %+v", saved)
	}
	if _, err := database.AuthorizeBrowserNavigation(ctx, session.ID,
		"https://browser.example.test/", now.Add(5*time.Minute)); err == nil ||
		!strings.Contains(err.Error(), "policy changed") {
		t.Fatalf("changed policy error = %v", err)
	}
}

func TestBrowserNavigationRespectsKillSwitch(t *testing.T) {
	now := time.Date(2026, time.November, 30, 11, 0, 0, 0, time.UTC)
	database, session, _ := browserNavigationFixture(t, now)
	ctx := context.Background()
	if _, err := database.SetKillSwitch(ctx, true, "operator", "navigation halt", now.Add(4*time.Minute)); err != nil {
		t.Fatal(err)
	}
	if _, err := database.AuthorizeBrowserNavigation(ctx, session.ID,
		"https://browser.example.test/", now.Add(4*time.Minute)); !errors.Is(err, ErrKillSwitchEngaged) {
		t.Fatalf("kill switch error = %v, want ErrKillSwitchEngaged", err)
	}
	if _, err := database.SetKillSwitch(ctx, false, "operator", "resume", now.Add(5*time.Minute)); err != nil {
		t.Fatal(err)
	}
	if _, err := database.AuthorizeBrowserNavigation(ctx, session.ID,
		"https://browser.example.test/", now.Add(5*time.Minute)); err != nil {
		t.Fatalf("navigation after release failed: %v", err)
	}
}
