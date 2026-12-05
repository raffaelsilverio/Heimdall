package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/raffaelsilverio/Heimdall/internal/assessment"
)

const maxBrowserNavigationURLBytes = 2048

// BrowserNavigation is the reviewed outcome of the pre-flight check the core
// performs before asking the worker to navigate. It binds the target to the
// live session, the current program authorization, the data-access policy
// revision, and the mandatory request profile.
type BrowserNavigation struct {
	Session BrowserSession
	Program assessment.Program
	Profile assessment.RequestProfile
	Target  string
}

// AuthorizeBrowserNavigation revalidates the whole chain for one navigation:
// kill switch released, session open, program active and unexpired, scope
// unchanged since the session opened, test account still admitted by the same
// data-access revision, and the target inside the program's active scope.
func (s *Store) AuthorizeBrowserNavigation(ctx context.Context, sessionID, target string, now time.Time) (BrowserNavigation, error) {
	if err := validateBrowserSessionID(sessionID); err != nil {
		return BrowserNavigation{}, err
	}
	if err := validateBrowserNavigationTarget(target); err != nil {
		return BrowserNavigation{}, err
	}
	now = now.UTC()

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return BrowserNavigation{}, fmt.Errorf("begin browser navigation authorization: %w", err)
	}
	defer tx.Rollback()

	engaged, err := killSwitchEngaged(ctx, tx)
	if err != nil {
		return BrowserNavigation{}, fmt.Errorf("check kill switch: %w", err)
	}
	if engaged {
		return BrowserNavigation{}, fmt.Errorf("%w; browser navigation is blocked", ErrKillSwitchEngaged)
	}
	session, program, profile, err := loadAuthorizedNavigationState(ctx, tx, sessionID, target, now)
	if err != nil {
		return BrowserNavigation{}, err
	}
	if err := tx.Commit(); err != nil {
		return BrowserNavigation{}, fmt.Errorf("commit browser navigation authorization: %w", err)
	}
	return BrowserNavigation{Session: session, Program: program, Profile: profile, Target: target}, nil
}

func loadAuthorizedNavigationState(ctx context.Context, tx *sql.Tx, sessionID, target string, now time.Time) (BrowserSession, assessment.Program, assessment.RequestProfile, error) {
	session, program, profile, err := loadAuthorizedBrowserSessionState(ctx, tx, sessionID, now)
	if err != nil {
		return BrowserSession{}, assessment.Program{}, assessment.RequestProfile{}, err
	}
	if !program.Scope.AllowsActiveURL(target) {
		return BrowserSession{}, assessment.Program{}, assessment.RequestProfile{},
			fmt.Errorf("navigation target %q is outside the program's active scope", target)
	}
	return session, program, profile, nil
}

// loadAuthorizedBrowserSessionState revalidates the chain every interaction
// needs: open session, active unexpired program, unchanged scope and data-access
// revision, and the mandatory request profile. Callers add their own target
// checks on top.
func loadAuthorizedBrowserSessionState(ctx context.Context, tx *sql.Tx, sessionID string, now time.Time) (BrowserSession, assessment.Program, assessment.RequestProfile, error) {
	session, err := loadBrowserSession(ctx, tx, sessionID)
	if errors.Is(err, sql.ErrNoRows) {
		return BrowserSession{}, assessment.Program{}, assessment.RequestProfile{},
			fmt.Errorf("browser session %q not found", sessionID)
	}
	if err != nil {
		return BrowserSession{}, assessment.Program{}, assessment.RequestProfile{},
			fmt.Errorf("load browser session: %w", err)
	}
	if session.Status != BrowserSessionOpen {
		return BrowserSession{}, assessment.Program{}, assessment.RequestProfile{},
			fmt.Errorf("browser session %q is %s", session.ID, session.Status)
	}
	program, err := loadBrowserSessionProgram(ctx, tx, session.ProgramID)
	if err != nil {
		return BrowserSession{}, assessment.Program{}, assessment.RequestProfile{}, err
	}
	if err := validateBrowserSessionProgram(program, now); err != nil {
		return BrowserSession{}, assessment.Program{}, assessment.RequestProfile{}, err
	}
	if program.ScopeHash != session.ScopeHash {
		return BrowserSession{}, assessment.Program{}, assessment.RequestProfile{},
			errors.New("the program scope changed since the browser session opened")
	}
	_, policy, err := loadAuthorizedBrowserSessionAccount(ctx, tx, session.ProgramID, session.TestAccountID)
	if err != nil {
		return BrowserSession{}, assessment.Program{}, assessment.RequestProfile{}, err
	}
	if policy.RevisionOrDefault() != session.PolicyRevision {
		return BrowserSession{}, assessment.Program{}, assessment.RequestProfile{},
			errors.New("the program data access policy changed since the browser session opened")
	}
	profile, err := loadProgramRequestProfile(ctx, tx, session.ProgramID)
	if err != nil {
		return BrowserSession{}, assessment.Program{}, assessment.RequestProfile{},
			fmt.Errorf("load request profile: %w", err)
	}
	return session, program, profile, nil
}

// VerifyBrowserNavigationOutcome rejects a navigation that finished outside the
// authorized scope, for example after an unapproved redirect.
func (navigation BrowserNavigation) VerifyBrowserNavigationOutcome(finalURL string) error {
	return verifyBrowserOutcome(navigation.Program, finalURL)
}

func verifyBrowserOutcome(program assessment.Program, finalURL string) error {
	if err := validateBrowserNavigationTarget(finalURL); err != nil {
		return err
	}
	if !program.Scope.AllowsActiveURL(finalURL) {
		return fmt.Errorf("browser finished on %q, outside the program's active scope", finalURL)
	}
	return nil
}

func loadBrowserSession(ctx context.Context, tx *sql.Tx, sessionID string) (BrowserSession, error) {
	return scanBrowserSession(tx.QueryRowContext(ctx, `SELECT id, program_id, test_account_id,
		scope_hash, policy_revision, status, created_at, closed_at FROM browser_sessions WHERE id = ?`, sessionID))
}

func validateBrowserNavigationTarget(target string) error {
	if len(target) == 0 || len(target) > maxBrowserNavigationURLBytes {
		return fmt.Errorf("navigation target must be between 1 and %d bytes", maxBrowserNavigationURLBytes)
	}
	for index := 0; index < len(target); index++ {
		if target[index] < 0x21 || target[index] > 0x7e {
			return errors.New("navigation target must contain printable ASCII bytes only")
		}
	}
	if containsBackslash(target) {
		return errors.New("navigation target must not contain backslashes")
	}
	return nil
}

func containsBackslash(value string) bool {
	for index := 0; index < len(value); index++ {
		if value[index] == '\\' {
			return true
		}
	}
	return false
}
