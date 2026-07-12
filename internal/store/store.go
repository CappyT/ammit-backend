// Package store is a thin persistence layer over database/sql, portable
// between SQLite (modernc, CGO-free) and PostgreSQL (pgx stdlib). All queries
// are written with `?` placeholders and rebound to `$n` for postgres; the
// schema sticks to the common dialect (TEXT/BIGINT, ON CONFLICT).
package store

import (
	"database/sql"
	"fmt"
	"strings"

	_ "github.com/jackc/pgx/v5/stdlib"
	_ "modernc.org/sqlite"
)

type Store struct {
	DB *sql.DB
	pg bool
}

func Open(driver, dsn string) (*Store, error) {
	var s *Store
	switch driver {
	case "sqlite":
		db, err := sql.Open("sqlite", dsn)
		if err != nil {
			return nil, err
		}
		// modernc sqlite: serialize access; avoids SQLITE_BUSY under concurrency.
		db.SetMaxOpenConns(1)
		if _, err := db.Exec(`PRAGMA journal_mode = WAL`); err != nil {
			return nil, err
		}
		s = &Store{DB: db}
	case "postgres":
		db, err := sql.Open("pgx", dsn)
		if err != nil {
			return nil, err
		}
		s = &Store{DB: db, pg: true}
	default:
		return nil, fmt.Errorf("unknown DB_DRIVER %q (sqlite|postgres)", driver)
	}
	if err := s.DB.Ping(); err != nil {
		return nil, err
	}
	if err := s.migrate(); err != nil {
		return nil, err
	}
	return s, nil
}

// Q rebinds `?` placeholders to `$1..$n` when running on postgres.
func (s *Store) Q(query string) string {
	if !s.pg {
		return query
	}
	var b strings.Builder
	n := 0
	for _, r := range query {
		if r == '?' {
			n++
			fmt.Fprintf(&b, "$%d", n)
		} else {
			b.WriteRune(r)
		}
	}
	return b.String()
}

func (s *Store) Exec(query string, args ...any) (sql.Result, error) {
	return s.DB.Exec(s.Q(query), args...)
}

func (s *Store) QueryRow(query string, args ...any) *sql.Row {
	return s.DB.QueryRow(s.Q(query), args...)
}

func (s *Store) Query(query string, args ...any) (*sql.Rows, error) {
	return s.DB.Query(s.Q(query), args...)
}

// --- kv helpers ---

func (s *Store) KVGet(k string) (string, bool) {
	var v string
	err := s.QueryRow(`SELECT v FROM kv WHERE k = ?`, k).Scan(&v)
	return v, err == nil
}

func (s *Store) KVSet(k, v string) error {
	_, err := s.Exec(
		`INSERT INTO kv (k, v) VALUES (?, ?) ON CONFLICT (k) DO UPDATE SET v = excluded.v`, k, v)
	return err
}
