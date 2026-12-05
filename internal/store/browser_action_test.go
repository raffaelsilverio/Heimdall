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

func TestBrowserActionAuthorization(t *testing.T) {
	now := time.Date(2026, time.December, 1, 9, 0, 0, 0, time.UTC)
	database, session, program := browserNavigationFixture(t, now)
	ctx := context.Background()

	action, err := database.AuthorizeBrowserAction(ctx, session.ID, now.Add(4*time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if action.Session.ID != session.ID || action.Program.ID != program.ID ||
		action.Profile.UserAgent != assessment.DefaultRequestUserAgent {
		t.Fatalf("unexpected action authorization: %+v", action)
	}
	if err := action.VerifyBrowserActionOutcome("https://browser.example.test/dashboard"); err != nil {
		t.Fatalf("in-scope outcome was rejected: %v", err)
	}
	if err := action.VerifyBrowserActionOutcome("https://evil.example.test/"); err == nil {
		t.Fatal("out-of-scope outcome was accepted")
	}
	if err := action.VerifyBrowserActionOutcome("https://browser.example.test/\n"); err == nil {
		t.Fatal("control character outcome was accepted")
	}

	if _, err := database.AuthorizeBrowserAction(ctx, "not-a-uuid", now.Add(4*time.Minute)); err == nil ||
		!strings.Contains(err.Error(), "session id") {
		t.Fatalf("invalid session id error = %v", err)
	}
	if _, err := database.AuthorizeBrowserAction(ctx, uuid.NewString(), now.Add(4*time.Minute)); err == nil ||
		!strings.Contains(err.Error(), "not found") {
		t.Fatalf("unknown session error = %v", err)
	}

	if _, err := database.CloseBrowserSession(ctx, session.ID, now.Add(5*time.Minute)); err != nil {
		t.Fatal(err)
	}
	if _, err := database.AuthorizeBrowserAction(ctx, session.ID, now.Add(5*time.Minute)); err == nil ||
		!strings.Contains(err.Error(), "closed") {
		t.Fatalf("closed session error = %v", err)
	}
}

func TestBrowserActionRejectsStaleSessionState(t *testing.T) {
	now := time.Date(2026, time.December, 1, 10, 0, 0, 0, time.UTC)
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
	if _, err := database.AuthorizeBrowserAction(ctx, session.ID, now.Add(4*time.Minute)); err == nil ||
		!strings.Contains(err.Error(), "scope changed") {
		t.Fatalf("changed scope error = %v", err)
	}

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
	if _, err := database.AuthorizeBrowserAction(ctx, session.ID, now.Add(5*time.Minute)); err == nil ||
		!strings.Contains(err.Error(), "policy changed") {
		t.Fatalf("changed policy error = %v", err)
	}
}

func TestBrowserActionRejectsExpiredProgram(t *testing.T) {
	now := time.Date(2026, time.December, 1, 11, 0, 0, 0, time.UTC)
	database, session, program := browserNavigationFixture(t, now)
	ctx := context.Background()
	if _, err := database.db.ExecContext(ctx,
		`UPDATE authorizations SET expires_at_ns = ? WHERE program_id = ? AND replaced_at IS NULL`,
		now.Add(-time.Minute).UnixNano(), program.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := database.AuthorizeBrowserAction(ctx, session.ID, now.Add(4*time.Minute)); err == nil ||
		!strings.Contains(err.Error(), "expired") {
		t.Fatalf("expired program error = %v", err)
	}
}

func TestBrowserActionRespectsKillSwitch(t *testing.T) {
	now := time.Date(2026, time.December, 1, 12, 0, 0, 0, time.UTC)
	database, session, _ := browserNavigationFixture(t, now)
	ctx := context.Background()
	if _, err := database.SetKillSwitch(ctx, true, "operator", "action halt", now.Add(4*time.Minute)); err != nil {
		t.Fatal(err)
	}
	if _, err := database.AuthorizeBrowserAction(ctx, session.ID, now.Add(4*time.Minute)); !errors.Is(err, ErrKillSwitchEngaged) {
		t.Fatalf("kill switch error = %v, want ErrKillSwitchEngaged", err)
	}
	if _, err := database.SetKillSwitch(ctx, false, "operator", "resume", now.Add(5*time.Minute)); err != nil {
		t.Fatal(err)
	}
	if _, err := database.AuthorizeBrowserAction(ctx, session.ID, now.Add(5*time.Minute)); err != nil {
		t.Fatalf("action after release failed: %v", err)
	}
}
