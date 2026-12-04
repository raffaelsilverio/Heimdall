package store

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/raffaelsilverio/Heimdall/internal/assessment"
)

func TestBrowserSessionAuthorizationFailsClosed(t *testing.T) {
	database := openTestStore(t)
	ctx := context.Background()
	now := time.Date(2026, time.November, 27, 10, 0, 0, 0, time.UTC)
	program := createMemoryTestProgram(t, database, "Browser Auth", now)
	if err := database.ActivateProgram(ctx, program.ID, now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	account, err := database.AddProgramTestAccount(ctx, program.ID, assessment.TestAccount{
		ID: "test-user-1", Identity: "test-user-1@example.test", Role: assessment.TestAccountRoleUser,
	}, now.Add(2*time.Minute))
	if err != nil {
		t.Fatal(err)
	}

	authorization, err := database.AuthorizeBrowserSession(ctx, program.ID, account.ID, now.Add(3*time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if authorization.Program.ID != program.ID || authorization.Account.ID != account.ID ||
		authorization.BrowserSessionPolicyRevision() != 1 ||
		authorization.Profile.UserAgent != assessment.DefaultRequestUserAgent {
		t.Fatalf("unexpected authorization: %+v", authorization)
	}

	if _, err := database.AuthorizeBrowserSession(ctx, program.ID, "missing-account", now.Add(3*time.Minute)); err == nil ||
		!strings.Contains(err.Error(), "not registered") {
		t.Fatalf("missing account error = %v", err)
	}
	if _, err := database.AuthorizeBrowserSession(ctx, "not-a-uuid", account.ID, now.Add(3*time.Minute)); err == nil ||
		!strings.Contains(err.Error(), "canonical UUID") {
		t.Fatalf("invalid program id error = %v", err)
	}

	draft := createMemoryTestProgram(t, database, "Browser Draft", now)
	if _, err := database.AuthorizeBrowserSession(ctx, draft.ID, account.ID, now.Add(3*time.Minute)); err == nil ||
		!strings.Contains(err.Error(), "active program") {
		t.Fatalf("draft program error = %v", err)
	}

	if _, err := database.RevokeProgramTestAccount(ctx, program.ID, account.ID, now.Add(4*time.Minute)); err != nil {
		t.Fatal(err)
	}
	if _, err := database.AuthorizeBrowserSession(ctx, program.ID, account.ID, now.Add(5*time.Minute)); err == nil ||
		!strings.Contains(err.Error(), "revoked") {
		t.Fatalf("revoked account error = %v", err)
	}
}

func TestBrowserSessionAuthorizationChecksExpiryScopeAndKillSwitch(t *testing.T) {
	database := openTestStore(t)
	ctx := context.Background()
	now := time.Date(2026, time.November, 27, 11, 0, 0, 0, time.UTC)
	program, err := database.CreateProgram(ctx, CreateProgramParams{
		Name:                   "Browser Expiry",
		AuthorizationReference: "internal:browser-test",
		ExpiresAt:              now.Add(2 * time.Hour),
		Timezone:               "UTC",
		Scope: assessment.Scope{Entries: []assessment.ScopeEntry{{
			Effect: assessment.ScopeInclude, Type: assessment.ScopeDomain, Value: "browser.example.test",
		}}},
	}, now)
	if err != nil {
		t.Fatal(err)
	}
	if err := database.ActivateProgram(ctx, program.ID, now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if _, err := database.AddProgramTestAccount(ctx, program.ID, assessment.TestAccount{
		ID: "expiry-account", Identity: "expiry@example.test", Role: assessment.TestAccountRoleUser,
	}, now.Add(2*time.Minute)); err != nil {
		t.Fatal(err)
	}

	if _, err := database.AuthorizeBrowserSession(ctx, program.ID, "expiry-account", now.Add(3*time.Hour)); err == nil ||
		!strings.Contains(err.Error(), "expired") {
		t.Fatalf("expired authorization error = %v", err)
	}

	if _, err := database.db.ExecContext(ctx, `UPDATE programs SET scope_hash = ? WHERE id = ?`,
		strings.Repeat("a", 64), program.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := database.AuthorizeBrowserSession(ctx, program.ID, "expiry-account", now.Add(3*time.Minute)); err == nil ||
		!strings.Contains(err.Error(), "scope hash") {
		t.Fatalf("scope mismatch error = %v", err)
	}

	if _, err := database.SetKillSwitch(ctx, true, "operator", "browser halt", now.Add(4*time.Minute)); err != nil {
		t.Fatal(err)
	}
	if _, err := database.AuthorizeBrowserSession(ctx, program.ID, "expiry-account", now.Add(4*time.Minute)); !errors.Is(err, ErrKillSwitchEngaged) {
		t.Fatalf("kill switch error = %v, want ErrKillSwitchEngaged", err)
	}
}

func TestBrowserSessionLifecycle(t *testing.T) {
	database := openTestStore(t)
	ctx := context.Background()
	now := time.Date(2026, time.November, 27, 12, 0, 0, 0, time.UTC)
	program := createMemoryTestProgram(t, database, "Browser Lifecycle", now)
	if err := database.ActivateProgram(ctx, program.ID, now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if _, err := database.AddProgramTestAccount(ctx, program.ID, assessment.TestAccount{
		ID: "lifecycle-account", Identity: "lifecycle@example.test", Role: assessment.TestAccountRoleUser,
	}, now.Add(2*time.Minute)); err != nil {
		t.Fatal(err)
	}

	session := BrowserSession{
		ID:             uuid.NewString(),
		ProgramID:      program.ID,
		TestAccountID:  "lifecycle-account",
		ScopeHash:      program.ScopeHash,
		PolicyRevision: 1,
		CreatedAt:      now.Add(3 * time.Minute),
	}
	recorded, err := database.RecordBrowserSession(ctx, session, now.Add(3*time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if recorded.Status != BrowserSessionOpen || !recorded.ClosedAt.IsZero() {
		t.Fatalf("recorded session = %+v", recorded)
	}
	stored, err := database.GetBrowserSession(ctx, session.ID)
	if err != nil || stored != recorded {
		t.Fatalf("stored session = %+v, err = %v", stored, err)
	}
	if _, err := database.RecordBrowserSession(ctx, session, now.Add(4*time.Minute)); err == nil ||
		!strings.Contains(err.Error(), "already exists") {
		t.Fatalf("duplicate open session error = %v", err)
	}
	if _, err := database.AuthorizeBrowserSession(ctx, program.ID, "lifecycle-account", now.Add(4*time.Minute)); err == nil ||
		!strings.Contains(err.Error(), "already exists") {
		t.Fatalf("authorization with open session error = %v", err)
	}
	sessions, err := database.ListBrowserSessions(ctx, program.ID)
	if err != nil || len(sessions) != 1 || sessions[0].ID != session.ID {
		t.Fatalf("listed sessions = %+v, err = %v", sessions, err)
	}
	if all, err := database.ListBrowserSessions(ctx, ""); err != nil || len(all) != 1 {
		t.Fatalf("unfiltered sessions = %+v, err = %v", all, err)
	}

	closed, err := database.CloseBrowserSession(ctx, session.ID, now.Add(5*time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if closed.Status != BrowserSessionClosed || !closed.ClosedAt.Equal(now.Add(5*time.Minute)) {
		t.Fatalf("closed session = %+v", closed)
	}
	again, err := database.CloseBrowserSession(ctx, session.ID, now.Add(6*time.Minute))
	if err != nil || !again.ClosedAt.Equal(closed.ClosedAt) {
		t.Fatalf("repeated close = %+v, err = %v", again, err)
	}
	if _, err := database.AuthorizeBrowserSession(ctx, program.ID, "lifecycle-account", now.Add(7*time.Minute)); err != nil {
		t.Fatalf("authorization after close failed: %v", err)
	}

	reopened := session
	reopened.ID = uuid.NewString()
	reopened.CreatedAt = now.Add(8 * time.Minute)
	if _, err := database.RecordBrowserSession(ctx, reopened, now.Add(8*time.Minute)); err != nil {
		t.Fatalf("record after close failed: %v", err)
	}

	if _, err := database.CloseBrowserSession(ctx, uuid.NewString(), now.Add(9*time.Minute)); err == nil ||
		!strings.Contains(err.Error(), "not found") {
		t.Fatalf("unknown close error = %v", err)
	}
}

func TestBrowserSessionValidation(t *testing.T) {
	database := openTestStore(t)
	ctx := context.Background()
	now := time.Date(2026, time.November, 27, 13, 0, 0, 0, time.UTC)
	program := createMemoryTestProgram(t, database, "Browser Validation", now)
	valid := BrowserSession{
		ID:             uuid.NewString(),
		ProgramID:      program.ID,
		TestAccountID:  "validation-account",
		ScopeHash:      program.ScopeHash,
		PolicyRevision: 1,
		CreatedAt:      now,
	}
	cases := []struct {
		name    string
		mutate  func(*BrowserSession)
		message string
	}{
		{name: "session id", mutate: func(s *BrowserSession) { s.ID = "not-a-uuid" }, message: "session id"},
		{name: "program id", mutate: func(s *BrowserSession) { s.ProgramID = "../program" }, message: "program id"},
		{name: "account id", mutate: func(s *BrowserSession) { s.TestAccountID = "Bad Account" }, message: "test account id"},
		{name: "scope hash", mutate: func(s *BrowserSession) { s.ScopeHash = strings.Repeat("A", 64) }, message: "scope hash"},
		{name: "policy revision", mutate: func(s *BrowserSession) { s.PolicyRevision = 0 }, message: "policy revision"},
		{name: "future created", mutate: func(s *BrowserSession) { s.CreatedAt = now.Add(time.Hour) }, message: "future"},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			candidate := valid
			testCase.mutate(&candidate)
			if _, err := database.RecordBrowserSession(ctx, candidate, now); err == nil ||
				!strings.Contains(err.Error(), testCase.message) {
				t.Fatalf("error = %v, want %q", err, testCase.message)
			}
		})
	}
	if _, err := database.ListBrowserSessions(ctx, "not-a-uuid"); err == nil ||
		!strings.Contains(err.Error(), "canonical UUID") {
		t.Fatalf("invalid list program error = %v", err)
	}
}
