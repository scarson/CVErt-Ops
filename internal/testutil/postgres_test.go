// ABOUTME: Tests for NewTestDB: per-test databases cloned from one migrated template per test binary.
// ABOUTME: Covers isolation, shared cluster, migration state, cleanup, start failure, and the testutil.Run precondition.
package testutil

import (
	"context"
	"database/sql"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/moby/moby/client"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/wait"
)

func TestNewTestDB_IsolatedDatabasesShareOneCluster(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	a := NewTestDB(t)
	b := NewTestDB(t)

	var sysA, sysB int64
	var nameA, nameB string
	if err := a.DB().QueryRowContext(ctx,
		"SELECT system_identifier, current_database() FROM pg_control_system()",
	).Scan(&sysA, &nameA); err != nil {
		t.Fatalf("read cluster identity (a): %v", err)
	}
	if err := b.DB().QueryRowContext(ctx,
		"SELECT system_identifier, current_database() FROM pg_control_system()",
	).Scan(&sysB, &nameB); err != nil {
		t.Fatalf("read cluster identity (b): %v", err)
	}
	if sysA != sysB {
		t.Errorf("NewTestDB calls used different clusters (%d, %d); want one container per test binary", sysA, sysB)
	}
	if nameA == nameB {
		t.Fatalf("NewTestDB calls share database %q; want one database per test", nameA)
	}

	if _, err := a.CreateOrg(ctx, "visible-only-in-a"); err != nil {
		t.Fatalf("CreateOrg: %v", err)
	}
	var orgsInB int
	if err := b.DB().QueryRowContext(ctx, "SELECT count(*) FROM organizations").Scan(&orgsInB); err != nil {
		t.Fatalf("count orgs in b: %v", err)
	}
	if orgsInB != 0 {
		t.Errorf("database b sees %d orgs written to database a; want 0", orgsInB)
	}

	// Both databases carry the fully migrated schema.
	for name, db := range map[string]*TestDB{"a": a, "b": b} {
		var version int64
		var dirty bool
		if err := db.DB().QueryRowContext(ctx,
			"SELECT version, dirty FROM schema_migrations",
		).Scan(&version, &dirty); err != nil {
			t.Fatalf("read schema_migrations (%s): %v", name, err)
		}
		if dirty || version == 0 {
			t.Errorf("database %s schema_migrations = (%d, dirty=%v); want latest clean version", name, version, dirty)
		}
	}
}

// TestNewTestDB_NoAutovacuum checks that nothing vacuums or analyzes a table unless a test does.
// Tests that read a query plan depend on it: a vacuum in the middle of the corpus seeding frees
// the space of deleted rows, so rows seeded after it lie in another order, and on such small
// tables that alone can change how the planner reads them.
func TestNewTestDB_NoAutovacuum(t *testing.T) {
	t.Parallel()
	var setting string
	if err := NewTestDB(t).DB().QueryRowContext(context.Background(), "SHOW autovacuum").Scan(&setting); err != nil {
		t.Fatalf("read autovacuum: %v", err)
	}
	if setting != "off" {
		t.Errorf("autovacuum = %s, want off", setting)
	}
}

func TestNewTestDB_DropsDatabaseAtCleanup(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	var name string
	t.Run("owner", func(t *testing.T) {
		db := NewTestDB(t)
		if err := db.DB().QueryRowContext(ctx, "SELECT current_database()").Scan(&name); err != nil {
			t.Fatalf("read database name: %v", err)
		}
	})

	probe := NewTestDB(t)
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

// TestNewTestDB_ClosesStoreHandlesAtCleanup verifies both stores' *sql.DB
// handles are closed when their test ends. Closing the pools alone does not
// close them, and each keeps a connection-opener goroutine until it is closed.
func TestNewTestDB_ClosesStoreHandlesAtCleanup(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	var handles = map[string]*sql.DB{}
	started := false
	ran := t.Run("owner", func(t *testing.T) {
		started = true
		db := NewTestDB(t)
		handles["superuser"], handles["app-role"] = db.DB(), db.AppStore.DB()
		for role, h := range handles {
			if err := h.PingContext(ctx); err != nil {
				t.Fatalf("ping %s handle during the test: %v", role, err)
			}
		}
	})
	if !started {
		return // a -run filter excluded the owner subtest; there is nothing to check
	}
	if !ran || handles["superuser"] == nil || handles["app-role"] == nil {
		t.Fatal("the owner subtest did not run to the end; nothing to check")
	}

	for _, role := range []string{"superuser", "app-role"} {
		if err := handles[role].PingContext(ctx); err == nil || err.Error() != "sql: database is closed" {
			t.Errorf("ping %s handle after its test = %v, want sql: database is closed", role, err)
		}
	}
}

// TestStartCluster_RemovesContainerThatFailsToStart verifies a container that
// was created but never became ready is terminated, not left on the daemon.
func TestStartCluster_RemovesContainerThatFailsToStart(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	marker := uuid.NewString()

	c, err := startCluster(ctx,
		testcontainers.WithLabels(map[string]string{"cvert-ops.test.case": marker}),
		testcontainers.WithWaitStrategy(wait.ForLog("a line postgres never prints").WithStartupTimeout(5*time.Second)),
	)
	if err == nil {
		c.close()
		t.Fatal("startCluster succeeded although the container never became ready")
	}

	cli, err := testcontainers.NewDockerClientWithOpts(ctx)
	if err != nil {
		t.Fatalf("docker client: %v", err)
	}
	defer cli.Close() //nolint:errcheck
	list, err := cli.ContainerList(ctx, client.ContainerListOptions{
		All:     true,
		Filters: make(client.Filters).Add("label", "cvert-ops.test.case="+marker),
	})
	if err != nil {
		t.Fatalf("list containers: %v", err)
	}
	if len(list.Items) != 0 {
		t.Errorf("container that failed to start is still present: %s", list.Items[0].ID)
		_, _ = cli.ContainerRemove(ctx, list.Items[0].ID, client.ContainerRemoveOptions{Force: true})
	}
}

// TestCheckRunner_RequiresRun verifies NewTestDB refuses to start a container
// in a test binary whose TestMain does not call Run, because nothing would
// terminate that container.
func TestCheckRunner_RequiresRun(t *testing.T) {
	prev := runActive.Load()
	runActive.Store(false)
	t.Cleanup(func() { runActive.Store(prev) })

	err := checkRunner()
	if err == nil {
		t.Fatal("checkRunner() = nil without testutil.Run; want an error")
	}
	if !strings.Contains(err.Error(), "testutil.Run") {
		t.Errorf("checkRunner() error %q does not tell the reader to call testutil.Run", err)
	}

	runActive.Store(true)
	if err := checkRunner(); err != nil {
		t.Errorf("checkRunner() under testutil.Run = %v; want nil", err)
	}
}
