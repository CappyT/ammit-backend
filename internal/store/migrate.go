package store

import (
	"database/sql"
	"fmt"
	"strings"
	"time"
)

// Schema evolution: ordered, versioned migrations applied transactionally at
// startup and recorded in schema_migrations. Append-only — never edit an
// applied migration; add a new version. `common` runs on both dialects; use
// `sqlite`/`postgres` for dialect-specific DDL when they must diverge.
type migration struct {
	version  int
	common   string
	sqlite   string
	postgres string
}

var migrations = []migration{
	{version: 1, common: `
CREATE TABLE reports (
  artist_key TEXT NOT NULL,
  name TEXT,
  action TEXT NOT NULL,
  install_id TEXT NOT NULL,
  ip_bucket TEXT NOT NULL,
  evidence TEXT,
  ext_version TEXT,
  created_at BIGINT NOT NULL,
  UNIQUE(artist_key, install_id, action)
);
CREATE INDEX idx_reports_install ON reports(install_id, created_at);
CREATE INDEX idx_reports_ip ON reports(ip_bucket, created_at);
CREATE INDEX idx_reports_artist ON reports(artist_key);
CREATE TABLE artists (
  artist_key TEXT PRIMARY KEY,
  name TEXT,
  status TEXT NOT NULL DEFAULT 'queued',
  needs_review TEXT,
  first_seen BIGINT,
  promoted_at BIGINT
);
CREATE TABLE kv (k TEXT PRIMARY KEY, v TEXT);
`},
}

func (s *Store) migrate() error {
	if _, err := s.DB.Exec(`CREATE TABLE IF NOT EXISTS schema_migrations (version INTEGER PRIMARY KEY, applied_at BIGINT NOT NULL)`); err != nil {
		return fmt.Errorf("migrations table: %w", err)
	}
	var current sql.NullInt64
	if err := s.DB.QueryRow(`SELECT MAX(version) FROM schema_migrations`).Scan(&current); err != nil {
		return err
	}
	// Baseline: a database created before the migration machinery (the Node
	// prototype / early Go builds) already has the v1 tables — record v1 as
	// applied instead of failing on CREATE TABLE.
	if !current.Valid {
		if _, err := s.DB.Exec(`SELECT 1 FROM reports LIMIT 1`); err == nil {
			if _, err := s.DB.Exec(s.Q(`INSERT INTO schema_migrations (version, applied_at) VALUES (?, ?)`), 1, time.Now().UnixMilli()); err != nil {
				return err
			}
			current = sql.NullInt64{Int64: 1, Valid: true}
		}
	}
	for _, m := range migrations {
		if current.Valid && m.version <= int(current.Int64) {
			continue
		}
		ddl := m.common
		if s.pg && m.postgres != "" {
			ddl = m.postgres
		}
		if !s.pg && m.sqlite != "" {
			ddl = m.sqlite
		}
		tx, err := s.DB.Begin()
		if err != nil {
			return err
		}
		for _, stmt := range strings.Split(ddl, ";") {
			if strings.TrimSpace(stmt) == "" {
				continue
			}
			if _, err := tx.Exec(stmt); err != nil {
				_ = tx.Rollback()
				return fmt.Errorf("migration %d: %w", m.version, err)
			}
		}
		if _, err := tx.Exec(s.Q(`INSERT INTO schema_migrations (version, applied_at) VALUES (?, ?)`), m.version, time.Now().UnixMilli()); err != nil {
			_ = tx.Rollback()
			return fmt.Errorf("migration %d: record: %w", m.version, err)
		}
		if err := tx.Commit(); err != nil {
			return err
		}
	}
	return nil
}

// ImportFromSQLite copies all data from an existing SQLite database into this
// (postgres) store — the automatic one-shot upgrade path. It is idempotent by
// refusing to touch a non-empty target.
func (s *Store) ImportFromSQLite(path string) error {
	if !s.pg {
		return fmt.Errorf("import target must be postgres")
	}
	var have int
	if err := s.DB.QueryRow(`SELECT (SELECT COUNT(*) FROM reports) + (SELECT COUNT(*) FROM artists) + (SELECT COUNT(*) FROM kv)`).Scan(&have); err != nil {
		return err
	}
	if have > 0 {
		fmt.Printf("[migrate] target not empty (%d rows) — skipping sqlite import\n", have)
		return nil
	}

	src, err := sql.Open("sqlite", path)
	if err != nil {
		return err
	}
	defer src.Close()

	tx, err := s.DB.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck // no-op after Commit

	copied := map[string]int{}
	rows, err := src.Query(`SELECT artist_key, name, action, install_id, ip_bucket, evidence, ext_version, created_at FROM reports`)
	if err != nil {
		return fmt.Errorf("source reports: %w", err)
	}
	for rows.Next() {
		var key, action, install, bucket string
		var name, evidence, ext *string
		var created int64
		if err := rows.Scan(&key, &name, &action, &install, &bucket, &evidence, &ext, &created); err != nil {
			rows.Close()
			return err
		}
		if _, err := tx.Exec(s.Q(`INSERT INTO reports (artist_key, name, action, install_id, ip_bucket, evidence, ext_version, created_at)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT (artist_key, install_id, action) DO NOTHING`),
			key, name, action, install, bucket, evidence, ext, created); err != nil {
			rows.Close()
			return err
		}
		copied["reports"]++
	}
	rows.Close()

	rows, err = src.Query(`SELECT artist_key, name, status, needs_review, first_seen, promoted_at FROM artists`)
	if err != nil {
		return fmt.Errorf("source artists: %w", err)
	}
	for rows.Next() {
		var key, status string
		var name, review *string
		var first, promoted *int64
		if err := rows.Scan(&key, &name, &status, &review, &first, &promoted); err != nil {
			rows.Close()
			return err
		}
		if _, err := tx.Exec(s.Q(`INSERT INTO artists (artist_key, name, status, needs_review, first_seen, promoted_at)
			VALUES (?, ?, ?, ?, ?, ?) ON CONFLICT (artist_key) DO NOTHING`),
			key, name, status, review, first, promoted); err != nil {
			rows.Close()
			return err
		}
		copied["artists"]++
	}
	rows.Close()

	rows, err = src.Query(`SELECT k, v FROM kv`)
	if err != nil {
		return fmt.Errorf("source kv: %w", err)
	}
	for rows.Next() {
		var k, v string
		if err := rows.Scan(&k, &v); err != nil {
			rows.Close()
			return err
		}
		if _, err := tx.Exec(s.Q(`INSERT INTO kv (k, v) VALUES (?, ?) ON CONFLICT (k) DO NOTHING`), k, v); err != nil {
			rows.Close()
			return err
		}
		copied["kv"]++
	}
	rows.Close()

	if err := tx.Commit(); err != nil {
		return err
	}
	fmt.Printf("[migrate] imported from %s: %d reports, %d artists, %d kv\n",
		path, copied["reports"], copied["artists"], copied["kv"])
	return nil
}
