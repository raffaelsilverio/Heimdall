package store

import (
	"context"
	"fmt"
	"time"

	"github.com/raffaelsilverio/Heimdall/internal/assessment"
)

// BrowserAction is the reviewed authorization for one page interaction. It
// binds the live session to the current program authorization, the unchanged
// data-access revision, and the mandatory request profile. The selector and any
// fill value stay with the caller and are never persisted here.
type BrowserAction struct {
	Session BrowserSession
	Program assessment.Program
	Profile assessment.RequestProfile
}

// AuthorizeBrowserAction revalidates the whole session chain before an
// interaction: kill switch released, session open, program active and
// unexpired, scope unchanged since the session opened, and the test account
// still admitted by the same data-access revision. The worker separately
// enforces its egress guard on the page's current URL and any navigation the
// action triggers.
func (s *Store) AuthorizeBrowserAction(ctx context.Context, sessionID string, now time.Time) (BrowserAction, error) {
	return s.authorizeBrowserInteraction(ctx, sessionID, now, "browser actions are blocked")
}

// AuthorizeBrowserInspection revalidates the same session chain as an action
// before a read-only DOM snapshot. A snapshot can expose page structure, so it
// is denied while the kill switch is engaged and whenever the session chain is
// stale.
func (s *Store) AuthorizeBrowserInspection(ctx context.Context, sessionID string, now time.Time) (BrowserAction, error) {
	return s.authorizeBrowserInteraction(ctx, sessionID, now, "browser inspection is blocked")
}

// AuthorizeJavaScriptInspection revalidates the same chain for a JavaScript and
// storage snapshot. Error messages and storage values stay in the browser, but
// the snapshot still exposes page structure, so it is denied while the kill
// switch is engaged.
func (s *Store) AuthorizeJavaScriptInspection(ctx context.Context, sessionID string, now time.Time) (BrowserAction, error) {
	return s.authorizeBrowserInteraction(ctx, sessionID, now, "browser JavaScript inspection is blocked")
}

func (s *Store) authorizeBrowserInteraction(ctx context.Context, sessionID string, now time.Time, blocked string) (BrowserAction, error) {
	if err := validateBrowserSessionID(sessionID); err != nil {
		return BrowserAction{}, err
	}
	now = now.UTC()

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return BrowserAction{}, fmt.Errorf("begin browser interaction authorization: %w", err)
	}
	defer tx.Rollback()

	engaged, err := killSwitchEngaged(ctx, tx)
	if err != nil {
		return BrowserAction{}, fmt.Errorf("check kill switch: %w", err)
	}
	if engaged {
		return BrowserAction{}, fmt.Errorf("%w; %s", ErrKillSwitchEngaged, blocked)
	}
	session, program, profile, err := loadAuthorizedBrowserSessionState(ctx, tx, sessionID, now)
	if err != nil {
		return BrowserAction{}, err
	}
	if err := tx.Commit(); err != nil {
		return BrowserAction{}, fmt.Errorf("commit browser interaction authorization: %w", err)
	}
	return BrowserAction{Session: session, Program: program, Profile: profile}, nil
}

// VerifyBrowserActionOutcome rejects an interaction that left the page outside
// the authorized scope, for example a same-origin history change into an
// excluded path.
func (action BrowserAction) VerifyBrowserActionOutcome(finalURL string) error {
	return verifyBrowserOutcome(action.Program, finalURL)
}
