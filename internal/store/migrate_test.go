package store

import (
	"os"
	"path/filepath"
	"testing"
)

func TestMigrationsFreshAndBaseline(t *testing.T) {
	// Fresh database: migrations run, version recorded.
	st, err := Open("sqlite", filepath.Join(t.TempDir(), "fresh.db"))
	if err != nil {
		t.Fatal(err)
	}
	var v int
	if err := st.QueryRow(`SELECT MAX(version) FROM schema_migrations`).Scan(&v); err != nil || v != 1 {
		t.Fatalf("version=%d err=%v, want 1", v, err)
	}
	// Re-open (already migrated): must be a no-op, not a failure.
	if _, err := Open("sqlite", st.dsnForTest()); err != nil {
		t.Fatalf("reopen: %v", err)
	}
}

// dsnForTest lets the test re-open the same file; sqlite keeps the path in a
// pragma-visible database list.
func (s *Store) dsnForTest() string {
	var name, file string
	var seq int
	_ = s.DB.QueryRow(`SELECT seq, name, file FROM pragma_database_list LIMIT 1`).Scan(&seq, &name, &file)
	return file
}

func TestImportSQLiteToPostgres(t *testing.T) {
	dsn := os.Getenv("TEST_PG_DSN")
	if dsn == "" {
		t.Skip("TEST_PG_DSN not set")
	}

	// Source sqlite with a few rows.
	src, err := Open("sqlite", filepath.Join(t.TempDir(), "src.db"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := src.Exec(`INSERT INTO reports (artist_key, name, action, install_id, ip_bucket, evidence, ext_version, created_at)
		VALUES ('yt:UCx', 'X', 'report', 'i1', 'b1', NULL, 't', 1)`); err != nil {
		t.Fatal(err)
	}
	if _, err := src.Exec(`INSERT INTO artists (artist_key, name, status, first_seen) VALUES ('yt:UCx', 'X', 'community', 1)`); err != nil {
		t.Fatal(err)
	}
	if err := src.KVSet("etag", `"abc"`); err != nil {
		t.Fatal(err)
	}

	dst, err := Open("postgres", dsn)
	if err != nil {
		t.Fatal(err)
	}
	for _, tbl := range []string{"reports", "artists", "kv"} {
		if _, err := dst.DB.Exec("TRUNCATE " + tbl); err != nil {
			t.Fatal(err)
		}
	}

	if err := dst.ImportFromSQLite(src.dsnForTest()); err != nil {
		t.Fatal(err)
	}
	var reports, artists int
	dst.QueryRow(`SELECT COUNT(*) FROM reports`).Scan(&reports)
	dst.QueryRow(`SELECT COUNT(*) FROM artists`).Scan(&artists)
	etag, ok := dst.KVGet("etag")
	if reports != 1 || artists != 1 || !ok || etag != `"abc"` {
		t.Fatalf("import mismatch: reports=%d artists=%d etag=%q ok=%v", reports, artists, etag, ok)
	}

	// Second run: target non-empty → skipped, no duplicates, no error.
	if err := dst.ImportFromSQLite(src.dsnForTest()); err != nil {
		t.Fatal(err)
	}
	dst.QueryRow(`SELECT COUNT(*) FROM reports`).Scan(&reports)
	if reports != 1 {
		t.Fatalf("idempotency broken: reports=%d", reports)
	}
}
