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
	if err := validateBrowserSessionID(sessionID); err != nil {
		return BrowserAction{}, err
	}
	now = now.UTC()

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return BrowserAction{}, fmt.Errorf("begin browser action authorization: %w", err)
	}
	defer tx.Rollback()

	engaged, err := killSwitchEngaged(ctx, tx)
	if err != nil {
		return BrowserAction{}, fmt.Errorf("check kill switch: %w", err)
	}
	if engaged {
		return BrowserAction{}, fmt.Errorf("%w; browser actions are blocked", ErrKillSwitchEngaged)
	}
	session, program, profile, err := loadAuthorizedBrowserSessionState(ctx, tx, sessionID, now)
	if err != nil {
		return BrowserAction{}, err
	}
	if err := tx.Commit(); err != nil {
		return BrowserAction{}, fmt.Errorf("commit browser action authorization: %w", err)
	}
	return BrowserAction{Session: session, Program: program, Profile: profile}, nil
}

// VerifyBrowserActionOutcome rejects an interaction that left the page outside
// the authorized scope, for example a same-origin history change into an
// excluded path.
func (action BrowserAction) VerifyBrowserActionOutcome(finalURL string) error {
	return verifyBrowserOutcome(action.Program, finalURL)
}
