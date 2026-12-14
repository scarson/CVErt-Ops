// ABOUTME: Lifecycle tests of the corpus template: first use, failure, interruption, sealing, cleanup.
// ABOUTME: Most build a private template with a fake seed; the rest use the binary's shared corpus.
package testutil

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/scarson/cvert-ops/internal/store"
)

// newTestTemplate returns a corpus template with its own random name, the given
// seed, and a validation that accepts anything, on the shared cluster. Its
// database is dropped when the test ends.
func newTestTemplate(t *testing.T, seed func(context.Context, *store.Store) error) (*corpusTemplate, *cluster) {
	t.Helper()
	c := sharedCluster(t)
	suffix := make([]byte, 8)
	if _, err := rand.Read(suffix); err != nil {
		t.Fatalf("template name: %v", err)
	}
	name := "corpus_test_" + hex.EncodeToString(suffix)
	t.Cleanup(func() {
		if err := dropTemplate(context.Background(), c.admin, name); err != nil {
			t.Errorf("drop template %s: %v", name, err)
		}
	})
	return &corpusTemplate{
		name:     name,
		seed:     seed,
		validate: func(context.Context, *store.Store) error { return nil },
	}, c
}

// createMarker creates a one-row table, so a clone can show it holds the seed.
func createMarker(ctx context.Context, s *store.Store) error {
	if _, err := s.DB().ExecContext(ctx, "CREATE TABLE corpus_marker (x int)"); err != nil {
		return err
	}
	_, err := s.DB().ExecContext(ctx, "INSERT INTO corpus_marker VALUES (1)")
	return err
}

func databaseExists(t *testing.T, c *cluster, name string) bool {
	t.Helper()
	var exists bool
	if err := c.admin.QueryRowContext(context.Background(),
		"SELECT EXISTS (SELECT 1 FROM pg_database WHERE datname = $1)", name,
	).Scan(&exists); err != nil {
		t.Fatalf("look up database %q: %v", name, err)
	}
	return exists
}

// assertHandlesClosed checks that a seed's store handles were closed: the
// *sql.DB reports itself closed, and the pool refuses to hand out a connection.
func assertHandlesClosed(t *testing.T, db *sql.DB, pool *pgxpool.Pool) {
	t.Helper()
	ctx := context.Background()
	if db == nil || pool == nil {
		t.Fatal("the seed did not record its store handles")
	}
	if err := db.PingContext(ctx); err == nil || err.Error() != "sql: database is closed" {
		t.Errorf("Ping on the seeding *sql.DB = %v, want sql: database is closed", err)
	}
	conn, err := pool.Acquire(ctx)
	if err == nil {
		conn.Release()
		t.Fatal("the seeding pool handed out a connection after preparation; want it closed")
	}
	// puddle.ErrClosedPool, which pgxpool returns unwrapped. It is compared by text
	// because puddle is only an indirect dependency of this module.
	if err.Error() != "closed pool" {
		t.Errorf("Acquire on the seeding pool = %v, want closed pool", err)
	}
}

func TestCorpusTemplate_ConcurrentFirstUseSeedsOnceAndClones(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	var seeds atomic.Int32
	ct, _ := newTestTemplate(t, func(ctx context.Context, s *store.Store) error {
		seeds.Add(1)
		return createMarker(ctx, s)
	})

	// The clones are parallel subtests of one group, so the testing package starts
	// them together when the group's function returns, and the group returns only
	// when all have finished. Each writes only its own slot.
	var names [8]string
	t.Run("group", func(t *testing.T) {
		for i := range names {
			t.Run(fmt.Sprintf("clone%d", i), func(t *testing.T) {
				t.Parallel()
				db := cloneFromTemplate(t, ct)
				var markers int
				if err := db.DB().QueryRowContext(ctx,
					"SELECT current_database(), (SELECT count(*) FROM corpus_marker)",
				).Scan(&names[i], &markers); err != nil {
					t.Fatalf("read clone: %v", err)
				}
				if markers != 1 {
					t.Errorf("clone %s holds %d marker rows, want the seed's 1", names[i], markers)
				}
			})
		}
	})

	if n := seeds.Load(); n != 1 {
		t.Errorf("seed ran %d times for eight concurrent first callers, want 1", n)
	}
	seen := map[string]bool{}
	for _, name := range names {
		if name == "" || seen[name] {
			t.Errorf("clone names %v: want eight distinct databases", names)
			break
		}
		seen[name] = true
	}
	// The template is still usable after the first clones' cleanups dropped them.
	db := cloneFromTemplate(t, ct)
	var markers int
	if err := db.DB().QueryRowContext(ctx, "SELECT count(*) FROM corpus_marker").Scan(&markers); err != nil || markers != 1 {
		t.Errorf("ninth clone: %d marker rows (err %v), want 1", markers, err)
	}
}

func TestCorpusTemplate_FailedSeedFailsEveryCallerAndLeavesNothing(t *testing.T) {
	t.Parallel()
	errStep := errors.New("preparation step failed")
	cases := []struct {
		name         string
		failSeed     bool
		failValidate bool
	}{
		{name: "seed fails", failSeed: true},
		{name: "validation fails", failValidate: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			ctx := context.Background()
			var seeds atomic.Int32
			ct, c := newTestTemplate(t, func(ctx context.Context, s *store.Store) error {
				seeds.Add(1)
				if err := createMarker(ctx, s); err != nil {
					return err
				}
				if tc.failSeed {
					return errStep
				}
				return nil
			})
			if tc.failValidate {
				ct.validate = func(context.Context, *store.Store) error { return errStep }
			}

			var errs [8]error
			var wg sync.WaitGroup
			for i := range errs {
				wg.Go(func() { errs[i] = ct.prepare(ctx, c) })
			}
			wg.Wait()
			for i, err := range errs {
				if !errors.Is(err, errStep) {
					t.Errorf("concurrent prepare %d = %v, want %v", i, err, errStep)
				}
			}
			if err := ct.prepare(ctx, c); !errors.Is(err, errStep) {
				t.Errorf("later prepare = %v, want the cached %v", err, errStep)
			}
			if n := seeds.Load(); n != 1 {
				t.Errorf("seed ran %d times, want 1", n)
			}
			if databaseExists(t, c, ct.name) {
				t.Errorf("template %s exists after a failed preparation, want it dropped", ct.name)
			}
		})
	}
}

func TestCorpusTemplate_InterruptedPrepareLeavesNothing(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	type seedPanic struct{}
	var seeds atomic.Int32
	var keptDB *sql.DB
	var keptPool *pgxpool.Pool
	ct, c := newTestTemplate(t, func(_ context.Context, s *store.Store) error {
		seeds.Add(1)
		keptDB, keptPool = s.DB(), s.Pool()
		panic(seedPanic{})
	})

	recovered := func() (r any) {
		defer func() { r = recover() }()
		_ = ct.prepare(ctx, c)
		return nil
	}()

	if recovered != (seedPanic{}) {
		t.Fatalf("prepare recovered %v, want the seed's panic", recovered)
	}
	if err := ct.prepare(ctx, c); !errors.Is(err, errPrepareInterrupted) {
		t.Errorf("prepare after the panic = %v, want %v", err, errPrepareInterrupted)
	}
	if n := seeds.Load(); n != 1 {
		t.Errorf("seed ran %d times, want 1", n)
	}
	assertHandlesClosed(t, keptDB, keptPool)
	if databaseExists(t, c, ct.name) {
		t.Errorf("template %s exists after an interrupted preparation, want it dropped", ct.name)
	}
}

func TestCorpusTemplate_ClosesSeedingHandles(t *testing.T) {
	t.Parallel()
	for _, fail := range []bool{false, true} {
		t.Run(fmt.Sprintf("seed fails %v", fail), func(t *testing.T) {
			t.Parallel()
			errSeed := errors.New("seed failed")
			var keptDB *sql.DB
			var keptPool *pgxpool.Pool
			ct, c := newTestTemplate(t, func(_ context.Context, s *store.Store) error {
				keptDB, keptPool = s.DB(), s.Pool()
				if fail {
					return errSeed
				}
				return nil
			})

			err := ct.prepare(context.Background(), c)

			if fail != (err != nil) {
				t.Fatalf("prepare = %v with a seed that fails=%v", err, fail)
			}
			assertHandlesClosed(t, keptDB, keptPool)
		})
	}
}

func TestCorpusTemplate_IsSealed(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	ct, c := newTestTemplate(t, createMarker)
	if err := ct.prepare(ctx, c); err != nil {
		t.Fatalf("prepare: %v", err)
	}

	var allowConn, isTemplate bool
	if err := c.admin.QueryRowContext(ctx,
		"SELECT datallowconn, datistemplate FROM pg_database WHERE datname = $1", ct.name,
	).Scan(&allowConn, &isTemplate); err != nil {
		t.Fatalf("read template flags: %v", err)
	}
	if allowConn || !isTemplate {
		t.Errorf("template datallowconn=%v datistemplate=%v, want false, true", allowConn, isTemplate)
	}

	// The seeding pool sends its terminate messages before prepare returns, but
	// each server process exits on its own schedule. Wait for them as CREATE
	// DATABASE does (up to 5 s) rather than sampling once.
	var sessions int
	for deadline := time.Now().Add(5 * time.Second); ; {
		if err := c.admin.QueryRowContext(ctx,
			"SELECT count(*) FROM pg_stat_activity WHERE datname = $1", ct.name,
		).Scan(&sessions); err != nil {
			t.Fatalf("count template sessions: %v", err)
		}
		if sessions == 0 || time.Now().After(deadline) {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if sessions != 0 {
		t.Errorf("template has %d sessions after preparation, want 0", sessions)
	}

	u := c.url
	u.Path = "/" + ct.name
	conn, err := pgx.Connect(ctx, u.String())
	if err == nil {
		_ = conn.Close(ctx)
		t.Fatal("connected to the sealed template; want the connection refused")
	}
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) || pgErr.Code != "55000" {
		t.Errorf("connect to the sealed template = %v, want SQLSTATE 55000 (database not accepting connections)", err)
	}
}

func TestValidateGoldenCorpus_RejectsPartialFeed(t *testing.T) {
	t.Parallel()
	if testing.Short() {
		t.Skip("requires testcontainer")
	}
	ctx := context.Background()
	db := NewCorpusDB(t)
	if err := validateGoldenCorpus(ctx, db.Store); err != nil {
		t.Fatalf("validateGoldenCorpus on an intact clone: %v", err)
	}

	res, err := db.DB().ExecContext(ctx,
		"DELETE FROM cve_sources WHERE ctid = (SELECT ctid FROM cve_sources WHERE source_name = 'redhat' LIMIT 1)")
	if err != nil {
		t.Fatalf("delete a Red Hat advisory: %v", err)
	}
	if n, err := res.RowsAffected(); err != nil || n != 1 {
		t.Fatalf("deleted %d Red Hat advisories (err %v), want 1", n, err)
	}

	err = validateGoldenCorpus(ctx, db.Store)
	if err == nil || !strings.Contains(err.Error(), "redhat") {
		t.Errorf("validateGoldenCorpus with one Red Hat advisory missing = %v, want an error naming redhat", err)
	}
}

func TestNewCorpusDB_DropsDatabaseAtCleanup(t *testing.T) {
	t.Parallel()
	if testing.Short() {
		t.Skip("requires testcontainer")
	}
	ctx := context.Background()
	probe := NewCorpusDB(t) // prepares the shared template if no test has yet

	var name string
	t.Run("owner", func(t *testing.T) {
		start := time.Now()
		db := NewCorpusDB(t)
		t.Logf("warm NewCorpusDB clone: %s", time.Since(start))
		if err := db.DB().QueryRowContext(ctx, "SELECT current_database()").Scan(&name); err != nil {
			t.Fatalf("read database name: %v", err)
		}
	})

	var exists bool
	if err := probe.DB().QueryRowContext(ctx,
		"SELECT EXISTS (SELECT 1 FROM pg_database WHERE datname = $1)", name,
	).Scan(&exists); err != nil {
		t.Fatalf("look up database %q: %v", name, err)
	}
	if exists {
		t.Errorf("database %q still exists after its test finished; want it dropped", name)
	}
}

func TestNewCorpusDB_ClonesAdvanceSequencesIndependently(t *testing.T) {
	t.Parallel()
	if testing.Short() {
		t.Skip("requires testcontainer")
	}
	ctx := context.Background()
	a := NewCorpusDB(t)
	b := NewCorpusDB(t)

	var a1, a2, b1 int64
	if err := a.DB().QueryRowContext(ctx, "SELECT nextval('alert_event_feed_seq')").Scan(&a1); err != nil {
		t.Fatalf("nextval in a: %v", err)
	}
	if err := a.DB().QueryRowContext(ctx, "SELECT nextval('alert_event_feed_seq')").Scan(&a2); err != nil {
		t.Fatalf("second nextval in a: %v", err)
	}
	if err := b.DB().QueryRowContext(ctx, "SELECT nextval('alert_event_feed_seq')").Scan(&b1); err != nil {
		t.Fatalf("nextval in b: %v", err)
	}
	if a2 <= a1 {
		t.Errorf("a's sequence went %d then %d, want it to advance", a1, a2)
	}
	if b1 != a1 {
		t.Errorf("b's first value %d differs from a's %d: the clones share or leak sequence state", b1, a1)
	}
}
