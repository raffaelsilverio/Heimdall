package store

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestBrowserInspectionAuthorization(t *testing.T) {
	now := time.Date(2026, time.December, 2, 9, 0, 0, 0, time.UTC)
	database, session, program := browserNavigationFixture(t, now)
	ctx := context.Background()

	inspection, err := database.AuthorizeBrowserInspection(ctx, session.ID, now.Add(4*time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if inspection.Session.ID != session.ID || inspection.Program.ID != program.ID ||
		inspection.Profile.UserAgent == "" {
		t.Fatalf("unexpected inspection authorization: %+v", inspection)
	}
	if err := inspection.VerifyBrowserActionOutcome("https://browser.example.test/dashboard"); err != nil {
		t.Fatalf("in-scope snapshot URL was rejected: %v", err)
	}
	if err := inspection.VerifyBrowserActionOutcome("https://evil.example.test/"); err == nil {
		t.Fatal("out-of-scope snapshot URL was accepted")
	}

	if _, err := database.AuthorizeBrowserInspection(ctx, "not-a-uuid", now.Add(4*time.Minute)); err == nil {
		t.Fatal("invalid session id was accepted")
	}
	if _, err := database.CloseBrowserSession(ctx, session.ID, now.Add(5*time.Minute)); err != nil {
		t.Fatal(err)
	}
	if _, err := database.AuthorizeBrowserInspection(ctx, session.ID, now.Add(5*time.Minute)); err == nil ||
		!strings.Contains(err.Error(), "closed") {
		t.Fatalf("closed session error = %v", err)
	}
}

func TestJavaScriptInspectionAuthorization(t *testing.T) {
	now := time.Date(2026, time.December, 3, 9, 0, 0, 0, time.UTC)
	database, session, program := browserNavigationFixture(t, now)
	ctx := context.Background()

	inspection, err := database.AuthorizeJavaScriptInspection(ctx, session.ID, now.Add(4*time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if inspection.Session.ID != session.ID || inspection.Program.ID != program.ID {
		t.Fatalf("unexpected JavaScript authorization: %+v", inspection)
	}
	if err := inspection.VerifyBrowserActionOutcome("https://browser.example.test/dashboard"); err != nil {
		t.Fatalf("in-scope JavaScript snapshot URL was rejected: %v", err)
	}
	if err := inspection.VerifyBrowserActionOutcome("https://evil.example.test/"); err == nil {
		t.Fatal("out-of-scope JavaScript snapshot URL was accepted")
	}

	if _, err := database.SetKillSwitch(ctx, true, "operator", "js halt", now.Add(5*time.Minute)); err != nil {
		t.Fatal(err)
	}
	if _, err := database.AuthorizeJavaScriptInspection(ctx, session.ID, now.Add(5*time.Minute)); !errors.Is(err, ErrKillSwitchEngaged) ||
		!strings.Contains(err.Error(), "JavaScript inspection is blocked") {
		t.Fatalf("kill switch error = %v", err)
	}
}

func TestBrowserInspectionRespectsKillSwitch(t *testing.T) {
	now := time.Date(2026, time.December, 2, 10, 0, 0, 0, time.UTC)
	database, session, _ := browserNavigationFixture(t, now)
	ctx := context.Background()
	if _, err := database.SetKillSwitch(ctx, true, "operator", "inspection halt", now.Add(4*time.Minute)); err != nil {
		t.Fatal(err)
	}
	if _, err := database.AuthorizeBrowserInspection(ctx, session.ID, now.Add(4*time.Minute)); !errors.Is(err, ErrKillSwitchEngaged) ||
		!strings.Contains(err.Error(), "inspection is blocked") {
		t.Fatalf("kill switch error = %v", err)
	}
	if _, err := database.SetKillSwitch(ctx, false, "operator", "resume", now.Add(5*time.Minute)); err != nil {
		t.Fatal(err)
	}
	if _, err := database.AuthorizeBrowserInspection(ctx, session.ID, now.Add(5*time.Minute)); err != nil {
		t.Fatalf("inspection after release failed: %v", err)
	}
}
