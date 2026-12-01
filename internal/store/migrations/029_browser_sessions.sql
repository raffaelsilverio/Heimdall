CREATE TABLE browser_sessions (
    id TEXT PRIMARY KEY,
    program_id TEXT NOT NULL REFERENCES programs(id) ON DELETE CASCADE,
    test_account_id TEXT NOT NULL,
    scope_hash TEXT NOT NULL CHECK (length(scope_hash) = 64),
    policy_revision INTEGER NOT NULL CHECK (policy_revision > 0),
    status TEXT NOT NULL CHECK (status IN ('open', 'closed')),
    created_at INTEGER NOT NULL,
    closed_at INTEGER,
    CHECK (
        (status = 'open' AND closed_at IS NULL)
        OR (status = 'closed' AND closed_at IS NOT NULL)
    ),
    FOREIGN KEY (program_id, test_account_id)
        REFERENCES program_test_accounts(program_id, account_id)
);

CREATE INDEX browser_sessions_program_status
ON browser_sessions(program_id, status, created_at);

-- The worker also enforces one live session per program/account pair; this
-- partial index makes the invariant durable across worker restarts.
CREATE UNIQUE INDEX browser_sessions_open_pair
ON browser_sessions(program_id, test_account_id)
WHERE status = 'open';
