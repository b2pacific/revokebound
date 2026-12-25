package db_test

import (
	"context"
	"sync"
	"testing"
	"testing/fstest"

	"github.com/b2pacific/revokebound/internal/db"
	"github.com/b2pacific/revokebound/internal/pgtest"
)

func TestOpenAppliesMigrationsOnce(t *testing.T) {
	dsn := pgtest.NewDatabase(t)
	migrations := fstest.MapFS{
		"001_a.sql": {Data: []byte("CREATE TABLE a (id int); INSERT INTO a VALUES (1);")},
		"002_b.sql": {Data: []byte("INSERT INTO a VALUES (2);")},
	}
	// Instances starting together must not apply a migration twice.
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			pool, err := db.Open(context.Background(), dsn, migrations)
			if err != nil {
				t.Errorf("Open: %v", err)
				return
			}
			pool.Close()
		})
	}
	wg.Wait()

	pool, err := db.Open(context.Background(), dsn, migrations)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	var n int
	if err := pool.QueryRow(context.Background(), "SELECT count(*) FROM a").Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 2 {
		t.Errorf("rows = %d, want 2", n)
	}
}

func TestOpenRollsBackAFailedMigration(t *testing.T) {
	dsn := pgtest.NewDatabase(t)
	good := fstest.MapFS{"001_a.sql": {Data: []byte("CREATE TABLE a (id int)")}}
	bad := fstest.MapFS{"001_a.sql": good["001_a.sql"], "002_b.sql": {Data: []byte("NOT SQL")}}
	if _, err := db.Open(context.Background(), dsn, bad); err == nil {
		t.Fatal("Open succeeded with a broken migration")
	}
	pool, err := db.Open(context.Background(), dsn, good)
	if err != nil {
		t.Fatalf("Open after a failure: %v", err)
	}
	pool.Close()
}
