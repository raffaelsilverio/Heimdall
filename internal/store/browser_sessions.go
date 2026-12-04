package store

import (
	"context"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/raffaelsilverio/Heimdall/internal/assessment"
)

const (
	// BrowserSessionOpen marks a session the worker may still be serving.
	BrowserSessionOpen = "open"
	// BrowserSessionClosed marks a session whose browser context was released.
	BrowserSessionClosed = "closed"

	// MaxBrowserPolicyRevision mirrors the worker protocol bound.
	MaxBrowserPolicyRevision = 1_000_000_000
)

// BrowserSession is durable, secret-free metadata for one worker session. It
// never stores cookies, tokens, storage state, or credentials.
type BrowserSession struct {
	ID             string    `json:"id"`
	ProgramID      string    `json:"program_id"`
	TestAccountID  string    `json:"test_account_id"`
	ScopeHash      string    `json:"scope_hash"`
	PolicyRevision int64     `json:"policy_revision"`
	Status         string    `json:"status"`
	CreatedAt      time.Time `json:"created_at"`
	ClosedAt       time.Time `json:"closed_at,omitempty"`
}

// BrowserSessionAuthorization is the reviewed identity a worker session may be
// opened for. Callers must authorize before calling the worker, never after.
// Profile is the mandatory request identity the worker must apply; it is sent to
// the worker but never logged or persisted by the core.
type BrowserSessionAuthorization struct {
	Program assessment.Program
	Account assessment.TestAccount
	Policy  assessment.DataAccessPolicy
	Profile assessment.RequestProfile
}

// AuthorizeBrowserSession is the single pre-flight check for opening an
// authenticated browser session. It fails closed on the global kill switch, an
// inactive or expired program, a changed scope, a missing/revoked test account,
// or a data-access policy that no longer admits the account.
func (s *Store) AuthorizeBrowserSession(ctx context.Context, programID, accountID string, now time.Time) (BrowserSessionAuthorization, error) {
	programID = strings.TrimSpace(programID)
	accountID = strings.TrimSpace(accountID)
	if _, err := uuid.Parse(programID); err != nil {
		return BrowserSessionAuthorization{}, errors.New("program id must be a canonical UUID")
	}
	if err := validateBrowserAccountID(accountID); err != nil {
		return BrowserSessionAuthorization{}, err
	}
	now = now.UTC()

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return BrowserSessionAuthorization{}, fmt.Errorf("begin browser session authorization: %w", err)
	}
	defer tx.Rollback()

	engaged, err := killSwitchEngaged(ctx, tx)
	if err != nil {
		return BrowserSessionAuthorization{}, fmt.Errorf("check kill switch: %w", err)
	}
	if engaged {
		return BrowserSessionAuthorization{}, fmt.Errorf("%w; browser sessions may not open", ErrKillSwitchEngaged)
	}

	program, err := loadBrowserSessionProgram(ctx, tx, programID)
	if err != nil {
		return BrowserSessionAuthorization{}, err
	}
	if err := validateBrowserSessionProgram(program, now); err != nil {
		return BrowserSessionAuthorization{}, err
	}
	account, policy, err := loadAuthorizedBrowserSessionAccount(ctx, tx, programID, accountID)
	if err != nil {
		return BrowserSessionAuthorization{}, err
	}
	profile, err := loadProgramRequestProfile(ctx, tx, programID)
	if err != nil {
		return BrowserSessionAuthorization{}, fmt.Errorf("load request profile: %w", err)
	}
	var openSessions int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM browser_sessions
		WHERE program_id = ? AND test_account_id = ? AND status = 'open'`,
		programID, accountID).Scan(&openSessions); err != nil {
		return BrowserSessionAuthorization{}, fmt.Errorf("check open browser sessions: %w", err)
	}
	if openSessions != 0 {
		return BrowserSessionAuthorization{}, errors.New("an open browser session already exists for this program and test account")
	}
	if err := tx.Commit(); err != nil {
		return BrowserSessionAuthorization{}, fmt.Errorf("commit browser session authorization: %w", err)
	}
	return BrowserSessionAuthorization{Program: program, Account: account, Policy: policy, Profile: profile}, nil
}

func loadBrowserSessionProgram(ctx context.Context, tx *sql.Tx, programID string) (assessment.Program, error) {
	program, err := scanProgram(tx.QueryRowContext(ctx, `SELECT p.id, p.name, p.status, p.scope_json, p.scope_hash,
		p.source_platform, COALESCE(p.source_url, ''), a.reference, a.expires_at_ns, p.created_at, p.updated_at
		FROM programs p JOIN authorizations a ON a.program_id = p.id AND a.replaced_at IS NULL
		WHERE p.id = ?`, programID))
	if errors.Is(err, sql.ErrNoRows) {
		return assessment.Program{}, fmt.Errorf("program %q not found", programID)
	}
	if err != nil {
		return assessment.Program{}, fmt.Errorf("load program for browser session: %w", err)
	}
	return program, nil
}

func validateBrowserSessionProgram(program assessment.Program, now time.Time) error {
	if program.Status != assessment.ProgramActive {
		return fmt.Errorf("program %q is %s; browser sessions require an active program", program.ID, program.Status)
	}
	if program.ExpiresAt.IsZero() || !now.Before(program.ExpiresAt) {
		return fmt.Errorf("program %q authorization has expired", program.ID)
	}
	fingerprint, err := assessment.ScopeFingerprint(program.Scope)
	if err != nil {
		return fmt.Errorf("recompute program scope: %w", err)
	}
	if fingerprint != program.ScopeHash {
		return fmt.Errorf("program %q scope hash does not match its stored scope", program.ID)
	}
	return nil
}

func loadAuthorizedBrowserSessionAccount(ctx context.Context, tx *sql.Tx, programID, accountID string) (assessment.TestAccount, assessment.DataAccessPolicy, error) {
	policy, err := loadProgramDataAccess(ctx, tx, programID)
	if err != nil {
		return assessment.TestAccount{}, assessment.DataAccessPolicy{}, fmt.Errorf("load data access policy: %w", err)
	}
	account, err := loadProgramTestAccount(ctx, tx, programID, accountID)
	if errors.Is(err, sql.ErrNoRows) {
		return assessment.TestAccount{}, assessment.DataAccessPolicy{}, fmt.Errorf("test account %q is not registered for program %q", accountID, programID)
	}
	if err != nil {
		return assessment.TestAccount{}, assessment.DataAccessPolicy{}, fmt.Errorf("load test account: %w", err)
	}
	if err := policy.AuthorizeTestAccount(account); err != nil {
		return assessment.TestAccount{}, assessment.DataAccessPolicy{}, fmt.Errorf("browser session refused: %w", err)
	}
	return account, policy, nil
}

// BrowserSessionPolicyRevision returns the revision a worker session must bind.
func (authorization BrowserSessionAuthorization) BrowserSessionPolicyRevision() int64 {
	return authorization.Policy.RevisionOrDefault()
}

// RecordBrowserSession persists an already opened worker session. It never
// stores secrets and refuses a second open row for the same program/account.
func (s *Store) RecordBrowserSession(ctx context.Context, session BrowserSession, now time.Time) (BrowserSession, error) {
	session.ID = strings.TrimSpace(session.ID)
	session.ProgramID = strings.TrimSpace(session.ProgramID)
	session.TestAccountID = strings.TrimSpace(session.TestAccountID)
	session.ScopeHash = strings.TrimSpace(session.ScopeHash)
	if err := validateBrowserSessionID(session.ID); err != nil {
		return BrowserSession{}, err
	}
	if _, err := uuid.Parse(session.ProgramID); err != nil {
		return BrowserSession{}, errors.New("program id must be a canonical UUID")
	}
	if err := validateBrowserAccountID(session.TestAccountID); err != nil {
		return BrowserSession{}, err
	}
	if err := validateBrowserScopeHash(session.ScopeHash); err != nil {
		return BrowserSession{}, err
	}
	if session.PolicyRevision < 1 || session.PolicyRevision > MaxBrowserPolicyRevision {
		return BrowserSession{}, fmt.Errorf("browser session policy revision must be between 1 and %d", MaxBrowserPolicyRevision)
	}
	now = now.UTC().Truncate(time.Second)
	if session.CreatedAt.IsZero() {
		session.CreatedAt = now
	}
	session.CreatedAt = session.CreatedAt.UTC().Truncate(time.Second)
	if session.CreatedAt.After(now.Add(5 * time.Minute)) {
		return BrowserSession{}, errors.New("browser session creation time is in the future")
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return BrowserSession{}, fmt.Errorf("begin browser session record: %w", err)
	}
	defer tx.Rollback()
	var existing int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM browser_sessions
		WHERE program_id = ? AND test_account_id = ? AND status = 'open'`,
		session.ProgramID, session.TestAccountID).Scan(&existing); err != nil {
		return BrowserSession{}, fmt.Errorf("check existing browser session: %w", err)
	}
	if existing != 0 {
		return BrowserSession{}, errors.New("an open browser session already exists for this program and test account")
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO browser_sessions(id, program_id, test_account_id,
		scope_hash, policy_revision, status, created_at, closed_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, NULL)`, session.ID, session.ProgramID, session.TestAccountID,
		session.ScopeHash, session.PolicyRevision, BrowserSessionOpen, session.CreatedAt.Unix()); err != nil {
		return BrowserSession{}, fmt.Errorf("record browser session: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return BrowserSession{}, fmt.Errorf("commit browser session: %w", err)
	}
	session.Status = BrowserSessionOpen
	session.ClosedAt = time.Time{}
	return session, nil
}

// GetBrowserSession returns one recorded session.
func (s *Store) GetBrowserSession(ctx context.Context, sessionID string) (BrowserSession, error) {
	sessionID = strings.TrimSpace(sessionID)
	if err := validateBrowserSessionID(sessionID); err != nil {
		return BrowserSession{}, err
	}
	session, err := scanBrowserSession(s.db.QueryRowContext(ctx, `SELECT id, program_id, test_account_id,
		scope_hash, policy_revision, status, created_at, closed_at FROM browser_sessions WHERE id = ?`, sessionID))
	if errors.Is(err, sql.ErrNoRows) {
		return BrowserSession{}, fmt.Errorf("browser session %q not found", sessionID)
	}
	if err != nil {
		return BrowserSession{}, fmt.Errorf("get browser session: %w", err)
	}
	return session, nil
}

// ListBrowserSessions returns recorded sessions, optionally filtered by
// program, newest first.
func (s *Store) ListBrowserSessions(ctx context.Context, programID string) ([]BrowserSession, error) {
	programID = strings.TrimSpace(programID)
	query := `SELECT id, program_id, test_account_id, scope_hash, policy_revision, status,
		created_at, closed_at FROM browser_sessions`
	arguments := make([]any, 0, 1)
	if programID != "" {
		if _, err := uuid.Parse(programID); err != nil {
			return nil, errors.New("program id must be a canonical UUID")
		}
		query += ` WHERE program_id = ?`
		arguments = append(arguments, programID)
	}
	query += ` ORDER BY created_at DESC, id`
	rows, err := s.db.QueryContext(ctx, query, arguments...)
	if err != nil {
		return nil, fmt.Errorf("list browser sessions: %w", err)
	}
	defer rows.Close()
	sessions := make([]BrowserSession, 0)
	for rows.Next() {
		session, err := scanBrowserSession(rows)
		if err != nil {
			return nil, fmt.Errorf("scan browser session: %w", err)
		}
		sessions = append(sessions, session)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate browser sessions: %w", err)
	}
	return sessions, nil
}

// CloseBrowserSession marks a recorded session closed. Repeating the call is
// idempotent; callers close the worker context before or after this step.
func (s *Store) CloseBrowserSession(ctx context.Context, sessionID string, now time.Time) (BrowserSession, error) {
	session, err := s.GetBrowserSession(ctx, sessionID)
	if err != nil {
		return BrowserSession{}, err
	}
	if session.Status == BrowserSessionClosed {
		return session, nil
	}
	closedAt := now.UTC().Truncate(time.Second)
	result, err := s.db.ExecContext(ctx, `UPDATE browser_sessions SET status = 'closed', closed_at = ?
		WHERE id = ? AND status = 'open'`, closedAt.Unix(), session.ID)
	if err != nil {
		return BrowserSession{}, fmt.Errorf("close browser session: %w", err)
	}
	if affected, err := result.RowsAffected(); err != nil {
		return BrowserSession{}, fmt.Errorf("verify closed browser session: %w", err)
	} else if affected == 0 {
		return s.GetBrowserSession(ctx, session.ID)
	}
	session.Status = BrowserSessionClosed
	session.ClosedAt = closedAt
	return session, nil
}

func scanBrowserSession(row rowScanner) (BrowserSession, error) {
	var session BrowserSession
	var createdAt int64
	var closedAt sql.NullInt64
	if err := row.Scan(&session.ID, &session.ProgramID, &session.TestAccountID, &session.ScopeHash,
		&session.PolicyRevision, &session.Status, &createdAt, &closedAt); err != nil {
		return BrowserSession{}, err
	}
	session.CreatedAt = time.Unix(createdAt, 0).UTC()
	if closedAt.Valid {
		session.ClosedAt = time.Unix(closedAt.Int64, 0).UTC()
	}
	return session, nil
}

func validateBrowserSessionID(sessionID string) error {
	parsed, err := uuid.Parse(sessionID)
	if err != nil || parsed.String() != sessionID {
		return errors.New("browser session id must be a canonical UUID")
	}
	return nil
}

func validateBrowserAccountID(accountID string) error {
	if accountID == "" || len(accountID) > assessment.MaxTestAccountIDBytes {
		return fmt.Errorf("test account id must be between 1 and %d bytes", assessment.MaxTestAccountIDBytes)
	}
	for index, character := range accountID {
		valid := (character >= 'a' && character <= 'z') || (character >= '0' && character <= '9') ||
			(index > 0 && (character == '-' || character == '_'))
		if !valid {
			return fmt.Errorf("test account id %q must use lowercase letters, digits, '-' or '_', starting with a letter or digit", accountID)
		}
	}
	return nil
}

func validateBrowserScopeHash(scopeHash string) error {
	if len(scopeHash) != 64 {
		return errors.New("browser session scope hash must be 64 lowercase hexadecimal characters")
	}
	if _, err := hex.DecodeString(scopeHash); err != nil || strings.ToLower(scopeHash) != scopeHash {
		return errors.New("browser session scope hash must be 64 lowercase hexadecimal characters")
	}
	return nil
}
