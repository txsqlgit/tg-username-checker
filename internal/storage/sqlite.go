package storage

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"

	_ "modernc.org/sqlite"

	"github.com/k3bit/tg-username-checker/internal/model"
)

const filterChunkSize = 500

const upsertResultSQL = `
INSERT INTO results (
	username, status, details, http_status, proxy_used, latency_ms, is_four_char, checked_at, session_id
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
ON CONFLICT(username) DO UPDATE SET
	status = excluded.status,
	details = excluded.details,
	http_status = excluded.http_status,
	proxy_used = excluded.proxy_used,
	latency_ms = excluded.latency_ms,
	is_four_char = excluded.is_four_char,
	checked_at = excluded.checked_at,
	session_id = excluded.session_id
`

const schemaSQL = `
CREATE TABLE IF NOT EXISTS results (
	username TEXT PRIMARY KEY,
	status TEXT NOT NULL,
	details TEXT NOT NULL DEFAULT '',
	http_status INTEGER NOT NULL DEFAULT 0,
	proxy_used TEXT NOT NULL DEFAULT '',
	latency_ms INTEGER NOT NULL DEFAULT 0,
	is_four_char INTEGER NOT NULL DEFAULT 0,
	checked_at TEXT NOT NULL,
	session_id TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_results_status ON results(status);
CREATE INDEX IF NOT EXISTS idx_results_session_id ON results(session_id);
CREATE INDEX IF NOT EXISTS idx_results_checked_at ON results(checked_at DESC, username ASC);
CREATE INDEX IF NOT EXISTS idx_results_status_checked_at ON results(status, checked_at DESC, username ASC);
`

// Store persists username check results in a pure-Go SQLite database.
type Store struct {
	db      *sql.DB
	version atomic.Uint64
}

// Version returns a monotonically increasing write-generation counter
// incremented on every successful mutation (Upsert, UpsertWithPrev, UpsertBatch, ClearAll).
func (s *Store) Version() uint64 {
	if s == nil {
		return 0
	}
	return s.version.Load()
}

// Open creates parent directories as needed, opens the SQLite database at dbPath,
// applies WAL and busy-timeout pragmas, and ensures the schema exists.
func Open(dbPath string) (*Store, error) {
	trimmed := strings.TrimSpace(dbPath)
	if trimmed == "" {
		return nil, errors.New("storage: empty database path")
	}

	if trimmed != ":memory:" && !strings.HasPrefix(trimmed, "file:") {
		dir := filepath.Dir(trimmed)
		if dir != "" && dir != "." {
			if err := os.MkdirAll(dir, 0o700); err != nil {
				return nil, fmt.Errorf("storage: create db dir: %w", err)
			}
		}
	}

	db, err := sql.Open("sqlite", trimmed)
	if err != nil {
		return nil, fmt.Errorf("storage: open sqlite: %w", err)
	}

	// Serialize SQLite access through one persistent connection to avoid SQLITE_BUSY
	// and keep per-connection pragmas (busy_timeout, synchronous) active.
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)
	db.SetConnMaxLifetime(0)

	pragmas := []string{
		"PRAGMA journal_mode=WAL;",
		"PRAGMA busy_timeout=5000;",
		"PRAGMA synchronous=NORMAL;",
	}
	for _, p := range pragmas {
		if _, err := db.Exec(p); err != nil {
			_ = db.Close()
			return nil, fmt.Errorf("storage: apply %s: %w", p, err)
		}
	}

	if _, err := db.Exec(schemaSQL); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("storage: init schema: %w", err)
	}

	return &Store{db: db}, nil
}

// ClearAll deletes all rows from results, returns the number of removed rows,
// and runs a best-effort WAL truncate checkpoint to reclaim disk space.
func (s *Store) ClearAll(ctx context.Context) (int64, error) {
	res, err := s.db.ExecContext(ctx, `DELETE FROM results`)
	if err != nil {
		return 0, fmt.Errorf("storage: clear all: %w", err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return 0, fmt.Errorf("storage: clear all rows affected: %w", err)
	}
	// Best-effort checkpoint so SQLite WAL shrinks after bulk deletes.
	_, _ = s.db.ExecContext(ctx, `PRAGMA wal_checkpoint(TRUNCATE);`)
	s.version.Add(1)
	return affected, nil
}

// Close closes the underlying SQLite connection.
func (s *Store) Close() error {
	if s == nil || s.db == nil {
		return nil
	}
	return s.db.Close()
}

// Upsert inserts or replaces a check result, lowercasing the username.
func (s *Store) Upsert(ctx context.Context, res model.CheckResult, sessionID string) error {
	username := normalizeUsername(res.Username)
	if username == "" {
		return errors.New("storage: empty username")
	}

	isFourChar := 0
	if res.IsFourChar {
		isFourChar = 1
	}

	_, err := s.db.ExecContext(
		ctx,
		upsertResultSQL,
		username,
		string(res.Status),
		res.Details,
		res.HTTPStatus,
		res.ProxyUsed,
		res.LatencyMS,
		isFourChar,
		res.CheckedAt,
		sessionID,
	)
	if err != nil {
		return fmt.Errorf("storage: upsert %q: %w", username, err)
	}
	s.version.Add(1)
	return nil
}

// UpsertWithPrev atomically reads any previous status and upserts res inside a
// single SQLite transaction, incrementing Version() on commit.
func (s *Store) UpsertWithPrev(ctx context.Context, res model.CheckResult, sessionID string) (prevStatus model.Status, existed bool, err error) {
	username := normalizeUsername(res.Username)
	if username == "" {
		return "", false, errors.New("storage: empty username")
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return "", false, fmt.Errorf("storage: upsert_with_prev begin %q: %w", username, err)
	}
	defer func() { _ = tx.Rollback() }()

	var rawPrev string
	scanErr := tx.QueryRowContext(ctx, `SELECT status FROM results WHERE username = ?`, username).Scan(&rawPrev)
	if scanErr == nil {
		existed = true
		prevStatus = model.Status(rawPrev)
	} else if !errors.Is(scanErr, sql.ErrNoRows) {
		return "", false, fmt.Errorf("storage: upsert_with_prev select %q: %w", username, scanErr)
	}

	isFourChar := 0
	if res.IsFourChar {
		isFourChar = 1
	}
	if _, err := tx.ExecContext(
		ctx,
		upsertResultSQL,
		username,
		string(res.Status),
		res.Details,
		res.HTTPStatus,
		res.ProxyUsed,
		res.LatencyMS,
		isFourChar,
		res.CheckedAt,
		sessionID,
	); err != nil {
		return "", false, fmt.Errorf("storage: upsert_with_prev exec %q: %w", username, err)
	}

	if err := tx.Commit(); err != nil {
		return "", false, fmt.Errorf("storage: upsert_with_prev commit %q: %w", username, err)
	}
	s.version.Add(1)
	return prevStatus, existed, nil
}

// GetByUsername returns the stored result for username, or (nil, nil) if not found.
func (s *Store) GetByUsername(ctx context.Context, username string) (*model.CheckResult, error) {
	u := normalizeUsername(username)
	if u == "" {
		return nil, nil
	}

	const q = `
SELECT username, status, details, http_status, proxy_used, latency_ms, is_four_char, checked_at
FROM results
WHERE username = ?
`
	var res model.CheckResult
	var status string
	var isFourChar int
	err := s.db.QueryRowContext(ctx, q, u).Scan(
		&res.Username,
		&status,
		&res.Details,
		&res.HTTPStatus,
		&res.ProxyUsed,
		&res.LatencyMS,
		&isFourChar,
		&res.CheckedAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("storage: get %q: %w", u, err)
	}
	res.Status = model.Status(status)
	res.IsFourChar = isFourChar != 0
	return &res, nil
}

// IsChecked reports whether username already exists in the results table.
func (s *Store) IsChecked(ctx context.Context, username string) (bool, error) {
	u := normalizeUsername(username)
	if u == "" {
		return false, nil
	}

	var exists int
	err := s.db.QueryRowContext(ctx, `SELECT 1 FROM results WHERE username = ? LIMIT 1`, u).Scan(&exists)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("storage: is_checked %q: %w", u, err)
	}
	return true, nil
}

// FilterUnchecked returns the subset of usernames not yet stored in SQLite and the count skipped.
// Large input slices are queried in chunks of 500 placeholders.
func (s *Store) FilterUnchecked(ctx context.Context, usernames []string) ([]string, int, error) {
	if len(usernames) == 0 {
		return []string{}, 0, nil
	}

	normalized := make([]string, 0, len(usernames))
	unique := make([]string, 0, len(usernames))
	seenInput := make(map[string]struct{}, len(usernames))
	for _, raw := range usernames {
		u := normalizeUsername(raw)
		if u == "" {
			continue
		}
		normalized = append(normalized, u)
		if _, ok := seenInput[u]; !ok {
			seenInput[u] = struct{}{}
			unique = append(unique, u)
		}
	}

	if len(unique) == 0 {
		return []string{}, 0, nil
	}

	existing := make(map[string]struct{}, len(unique))
	for start := 0; start < len(unique); start += filterChunkSize {
		end := start + filterChunkSize
		if end > len(unique) {
			end = len(unique)
		}
		chunk := unique[start:end]

		placeholders := strings.Repeat("?,", len(chunk))
		placeholders = placeholders[:len(placeholders)-1]
		args := make([]any, len(chunk))
		for i, u := range chunk {
			args[i] = u
		}

		query := `SELECT username FROM results WHERE username IN (` + placeholders + `)`
		rows, err := s.db.QueryContext(ctx, query, args...)
		if err != nil {
			return nil, 0, fmt.Errorf("storage: filter unchecked: %w", err)
		}
		for rows.Next() {
			var found string
			if err := rows.Scan(&found); err != nil {
				_ = rows.Close()
				return nil, 0, fmt.Errorf("storage: filter unchecked scan: %w", err)
			}
			existing[found] = struct{}{}
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			return nil, 0, fmt.Errorf("storage: filter unchecked rows: %w", err)
		}
		_ = rows.Close()
	}

	unchecked := make([]string, 0, len(normalized))
	skipped := 0
	for _, u := range normalized {
		if _, found := existing[u]; found {
			skipped++
			continue
		}
		unchecked = append(unchecked, u)
	}
	return unchecked, skipped, nil
}

// UpsertBatch inserts or replaces multiple check results in a single SQLite
// transaction (intended for bulk invalid rows and similar batch writes).
func (s *Store) UpsertBatch(ctx context.Context, results []model.CheckResult) error {
	if len(results) == 0 {
		return nil
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("storage: upsert batch begin: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	stmt, err := tx.PrepareContext(ctx, upsertResultSQL)
	if err != nil {
		return fmt.Errorf("storage: upsert batch prepare: %w", err)
	}
	defer func() { _ = stmt.Close() }()

	for _, res := range results {
		username := normalizeUsername(res.Username)
		if username == "" {
			return errors.New("storage: empty username")
		}
		isFourChar := 0
		if res.IsFourChar {
			isFourChar = 1
		}
		if _, err := stmt.ExecContext(
			ctx,
			username,
			string(res.Status),
			res.Details,
			res.HTTPStatus,
			res.ProxyUsed,
			res.LatencyMS,
			isFourChar,
			res.CheckedAt,
			"",
		); err != nil {
			return fmt.Errorf("storage: upsert batch %q: %w", username, err)
		}
	}

	if err := tx.Commit(); err != nil {
		return fmt.Errorf("storage: upsert batch commit: %w", err)
	}
	s.version.Add(1)
	return nil
}

// GetCheckedSet loads all stored lowercase usernames in a single SQL query for
// O(1) duplicate/skip lookups during username generation.
func (s *Store) GetCheckedSet(ctx context.Context) (map[string]struct{}, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT username FROM results`)
	if err != nil {
		return nil, fmt.Errorf("storage: get checked set: %w", err)
	}
	defer func() { _ = rows.Close() }()

	set := make(map[string]struct{})
	for rows.Next() {
		var u string
		if err := rows.Scan(&u); err != nil {
			return nil, fmt.Errorf("storage: get checked set scan: %w", err)
		}
		set[u] = struct{}{}
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("storage: get checked set rows: %w", err)
	}
	return set, nil
}

// GetUsernamesByStatuses returns all usernames matching any of the provided
// statuses, ordered by checked_at DESC, username ASC.
func (s *Store) GetUsernamesByStatuses(ctx context.Context, statuses []model.Status) ([]string, error) {
	if len(statuses) == 0 {
		return []string{}, nil
	}

	unique := make([]string, 0, len(statuses))
	seen := make(map[string]struct{}, len(statuses))
	for _, st := range statuses {
		norm := strings.ToUpper(strings.TrimSpace(string(st)))
		if norm == "" {
			continue
		}
		if _, ok := seen[norm]; ok {
			continue
		}
		seen[norm] = struct{}{}
		unique = append(unique, norm)
	}
	if len(unique) == 0 {
		return []string{}, nil
	}

	placeholders := strings.Repeat("?,", len(unique))
	placeholders = placeholders[:len(placeholders)-1]
	args := make([]any, len(unique))
	for i, st := range unique {
		args[i] = st
	}

	q := `SELECT username FROM results WHERE status IN (` + placeholders + `) ORDER BY checked_at DESC, username ASC`
	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, fmt.Errorf("storage: get usernames by statuses: %w", err)
	}
	defer func() { _ = rows.Close() }()

	out := make([]string, 0)
	for rows.Next() {
		var u string
		if err := rows.Scan(&u); err != nil {
			return nil, fmt.Errorf("storage: get usernames by statuses scan: %w", err)
		}
		out = append(out, u)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("storage: get usernames by statuses rows: %w", err)
	}
	return out, nil
}

// Query returns paginated results filtered by optional status and username substring,
// along with the total matching count. SQL LIKE wildcards (% and _) are escaped literally.
func (s *Store) Query(ctx context.Context, statusFilter, searchQuery string, limit, offset int) ([]model.CheckResult, int, error) {
	return s.QuerySorted(ctx, statusFilter, searchQuery, "checked_at", "desc", limit, offset)
}

// QuerySorted returns paginated, filtered results ordered by a strict allowlisted
// sort column ("username", "status", "latency", "checked_at") and direction ("asc", "desc").
func (s *Store) QuerySorted(ctx context.Context, statusFilter, searchQuery, sortBy, sortDir string, limit, offset int) ([]model.CheckResult, int, error) {
	if limit <= 0 {
		limit = 500
	}
	if offset < 0 {
		offset = 0
	}

	var conds []string
	var args []any

	sf := strings.ToUpper(strings.TrimSpace(statusFilter))
	if sf != "" && sf != "ALL" {
		conds = append(conds, "status = ?")
		args = append(args, sf)
	}

	sq := strings.ToLower(strings.TrimSpace(searchQuery))
	if sq != "" {
		conds = append(conds, `username LIKE ? ESCAPE '\'`)
		args = append(args, "%"+escapeLike(sq)+"%")
	}

	whereClause := ""
	if len(conds) > 0 {
		whereClause = " WHERE " + strings.Join(conds, " AND ")
	}

	var total int
	countQuery := "SELECT COUNT(*) FROM results" + whereClause
	if err := s.db.QueryRowContext(ctx, countQuery, args...).Scan(&total); err != nil {
		return nil, 0, fmt.Errorf("storage: query count: %w", err)
	}

	orderClause := buildOrderClause(sortBy, sortDir)
	selectQuery := `
SELECT username, status, details, http_status, proxy_used, latency_ms, is_four_char, checked_at
FROM results` + whereClause + `
ORDER BY ` + orderClause + `
LIMIT ? OFFSET ?`
	selectArgs := append(append([]any{}, args...), limit, offset)

	items, err := s.queryResults(ctx, selectQuery, selectArgs...)
	if err != nil {
		return nil, 0, fmt.Errorf("storage: query rows: %w", err)
	}
	return items, total, nil
}

func buildOrderClause(sortBy, sortDir string) string {
	dir := "DESC"
	if strings.EqualFold(strings.TrimSpace(sortDir), "asc") {
		dir = "ASC"
	}

	switch strings.ToLower(strings.TrimSpace(sortBy)) {
	case "username":
		return "username " + dir
	case "status":
		return "status " + dir + ", username ASC"
	case "latency", "latency_ms":
		return "latency_ms " + dir + ", username ASC"
	case "checked_at":
		return "checked_at " + dir + ", username ASC"
	default:
		return "checked_at DESC, username ASC"
	}
}

// GetAll returns all stored results ordered by checked_at DESC, username ASC.
func (s *Store) GetAll(ctx context.Context) ([]model.CheckResult, error) {
	const q = `
SELECT username, status, details, http_status, proxy_used, latency_ms, is_four_char, checked_at
FROM results
ORDER BY checked_at DESC, username ASC`
	items, err := s.queryResults(ctx, q)
	if err != nil {
		return nil, fmt.Errorf("storage: get all: %w", err)
	}
	return items, nil
}

// GetSessionResults returns all results belonging to sessionID ordered by checked_at DESC, username ASC.
func (s *Store) GetSessionResults(ctx context.Context, sessionID string) ([]model.CheckResult, error) {
	const q = `
SELECT username, status, details, http_status, proxy_used, latency_ms, is_four_char, checked_at
FROM results
WHERE session_id = ?
ORDER BY checked_at DESC, username ASC`
	items, err := s.queryResults(ctx, q, sessionID)
	if err != nil {
		return nil, fmt.Errorf("storage: get session %q: %w", sessionID, err)
	}
	return items, nil
}

// CountByStatus counts stored rows grouped by status. When sessionID is empty, all rows are counted.
func (s *Store) CountByStatus(ctx context.Context, sessionID string) (map[model.Status]int, error) {
	var (
		rows *sql.Rows
		err  error
	)
	if sessionID == "" {
		rows, err = s.db.QueryContext(ctx, `SELECT status, COUNT(*) FROM results GROUP BY status`)
	} else {
		rows, err = s.db.QueryContext(ctx, `SELECT status, COUNT(*) FROM results WHERE session_id = ? GROUP BY status`, sessionID)
	}
	if err != nil {
		return nil, fmt.Errorf("storage: count by status: %w", err)
	}
	defer func() { _ = rows.Close() }()

	counts := make(map[model.Status]int)
	for rows.Next() {
		var status string
		var count int
		if err := rows.Scan(&status, &count); err != nil {
			return nil, fmt.Errorf("storage: count by status scan: %w", err)
		}
		counts[model.Status(status)] = count
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("storage: count by status rows: %w", err)
	}
	return counts, nil
}

func (s *Store) queryResults(ctx context.Context, query string, args ...any) ([]model.CheckResult, error) {
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()

	items := make([]model.CheckResult, 0)
	for rows.Next() {
		var res model.CheckResult
		var status string
		var isFourChar int
		if err := rows.Scan(
			&res.Username,
			&status,
			&res.Details,
			&res.HTTPStatus,
			&res.ProxyUsed,
			&res.LatencyMS,
			&isFourChar,
			&res.CheckedAt,
		); err != nil {
			return nil, err
		}
		res.Status = model.Status(status)
		res.IsFourChar = isFourChar != 0
		items = append(items, res)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return items, nil
}

func normalizeUsername(u string) string {
	return strings.ToLower(strings.TrimSpace(u))
}

func escapeLike(s string) string {
	r := strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`)
	return r.Replace(s)
}
