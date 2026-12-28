// ABOUTME: Test helper that gives each test its own database holding the golden corpus.
// ABOUTME: The corpus is seeded once per test binary into a template that NewCorpusDB clones.
package testutil

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"sort"
	"sync"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/scarson/cvert-ops/internal/store"
)

// corpusDBName is the sealed template every NewCorpusDB database is cloned from.
const corpusDBName = "cvert_ops_corpus"

// corpusTemplate prepares one corpus template database on a cluster, once. Tests
// build their own, with another name and seed, to exercise first use and failure
// without touching the binary's shared template. Always used through a pointer
// (it holds a sync.Once).
type corpusTemplate struct {
	name     string
	seed     func(ctx context.Context, s *store.Store) error
	validate func(ctx context.Context, s *store.Store) error
	once     sync.Once
	err      error
}

// sharedCorpus is the binary's corpus template, prepared by the first NewCorpusDB.
var sharedCorpus = &corpusTemplate{name: corpusDBName, seed: seedGoldenCorpus, validate: validateGoldenCorpus}

// NewCorpusDB returns a TestDB backed by a new database cloned from the binary's
// corpus template: the migrated schema plus the corpus SeedCorpus produces, and
// nothing else. The first call in a binary prepares the template; concurrent first
// callers wait for it. Clock-written columns (date_modified_canonical, ingested_at,
// first-seen dates) hold the time the template was prepared and are never
// refreshed. The database and pools are cleaned up via t.Cleanup.
func NewCorpusDB(t *testing.T) *TestDB {
	t.Helper()
	return cloneFromTemplate(t, sharedCorpus)
}

// cloneFromTemplate prepares ct on the shared cluster and clones it.
func cloneFromTemplate(t *testing.T, ct *corpusTemplate) *TestDB {
	t.Helper()
	c := sharedCluster(t)
	if err := ct.prepare(context.Background(), c); err != nil {
		t.Fatalf("prepare corpus template %s: %v", ct.name, err)
	}
	return cloneDB(t, c, ct.name)
}

// errPrepareInterrupted is the result left behind if build panics: the Once is
// done either way, and no caller may then see a usable template.
var errPrepareInterrupted = errors.New("corpus template preparation did not finish")

// prepare builds the template on the first call and returns that build's result
// on every call.
func (ct *corpusTemplate) prepare(ctx context.Context, c *cluster) error {
	ct.once.Do(func() {
		ct.err = errPrepareInterrupted
		ct.err = ct.build(ctx, c)
	})
	return ct.err
}

// build creates the template from the migrated template, seeds and validates it
// with every seeding handle closed afterwards, then seals it so it accepts no
// connections and can only be cloned. Once CREATE DATABASE has succeeded, any
// failure, panic included, drops the database. If CREATE DATABASE itself returns
// an error, nothing is dropped: the error may mean the name already exists. A
// database left behind by a connection lost after the server created it goes with
// the container, and the cached error keeps it from being used.
func (ct *corpusTemplate) build(ctx context.Context, c *cluster) (err error) {
	name := pgx.Identifier{ct.name}.Sanitize()
	if _, err = c.admin.ExecContext(ctx, fmt.Sprintf("CREATE DATABASE %s TEMPLATE %s",
		name, pgx.Identifier{templateDBName}.Sanitize())); err != nil {
		return fmt.Errorf("create template database: %w", err)
	}
	published := false
	defer func() {
		if published {
			return
		}
		// A fresh context, so the drop runs even when ctx is what failed.
		if dropErr := dropTemplate(context.Background(), c.admin, ct.name); dropErr != nil {
			err = errors.Join(err, fmt.Errorf("drop unfinished template: %w", dropErr))
		}
	}()

	dbURL := c.url
	dbURL.Path = "/" + ct.name
	if err = ct.seedTemplate(ctx, dbURL); err != nil {
		return err
	}

	if _, err = c.admin.ExecContext(ctx, fmt.Sprintf(
		"ALTER DATABASE %s WITH ALLOW_CONNECTIONS false IS_TEMPLATE true", name)); err != nil {
		return fmt.Errorf("seal template: %w", err)
	}
	published = true
	return nil
}

// seedTemplate runs the seed and the validation through a superuser store on the
// template, and closes the store's handles on every exit, panic included.
func (ct *corpusTemplate) seedTemplate(ctx context.Context, dbURL url.URL) (err error) {
	pool, err := openPool(ctx, dbURL)
	if err != nil {
		return fmt.Errorf("open seeding pool: %w", err)
	}
	s := store.New(pool)
	defer func() {
		if closeErr := s.DB().Close(); closeErr != nil {
			err = errors.Join(err, fmt.Errorf("close seeding database handle: %w", closeErr))
		}
		pool.Close()
	}()

	if err := ct.seed(ctx, s); err != nil {
		return fmt.Errorf("seed: %w", err)
	}
	if err := ct.validate(ctx, s); err != nil {
		return fmt.Errorf("validate: %w", err)
	}
	return nil
}

// dropTemplate drops the named database if it exists. PostgreSQL refuses to drop
// a database marked as a template, even with FORCE, so the mark is cleared first.
func dropTemplate(ctx context.Context, admin *sql.DB, name string) error {
	var isTemplate bool
	err := admin.QueryRowContext(ctx, "SELECT datistemplate FROM pg_database WHERE datname = $1", name).Scan(&isTemplate)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("look up database %s: %w", name, err)
	}
	ident := pgx.Identifier{name}.Sanitize()
	if isTemplate {
		if _, err := admin.ExecContext(ctx, fmt.Sprintf("ALTER DATABASE %s WITH IS_TEMPLATE false", ident)); err != nil {
			return fmt.Errorf("unmark template %s: %w", name, err)
		}
	}
	if _, err := admin.ExecContext(ctx, fmt.Sprintf("DROP DATABASE IF EXISTS %s WITH (FORCE)", ident)); err != nil {
		return fmt.Errorf("drop database %s: %w", name, err)
	}
	return nil
}

// seedGoldenCorpus seeds the shared template with the corpus SeedCorpus produces.
func seedGoldenCorpus(ctx context.Context, s *store.Store) error {
	_, err := seedCorpus(ctx, s, corpusFeeds, func(string, ...any) {})
	return err
}

// The golden corpus's size, checked before the shared template is published.
// TestSeedCorpus pins the same numbers for a direct seed; the two are kept apart
// on purpose, one being the corpus's own check and this one guarding publication.
const (
	goldenCVECount        = 71
	goldenEPSSScoredCount = 21
)

var goldenAdvisoriesBySource = map[string]int{
	"nvd": 29, "mitre": 39, "ghsa": 12, "osv": 68, "kev": 10, "msrc": 3, "redhat": 5,
}

// validateGoldenCorpus checks that s holds the whole golden corpus: the CVE and
// EPSS-score counts, and the advisory count of every source, with no source
// missing or extra. A feed that lost some of its records still yields patches,
// so the per-feed checks of the seed alone do not catch it.
func validateGoldenCorpus(ctx context.Context, s *store.Store) error {
	var cves, scored int
	if err := s.DB().QueryRowContext(ctx,
		"SELECT count(*), count(*) FILTER (WHERE epss_score IS NOT NULL) FROM cves",
	).Scan(&cves, &scored); err != nil {
		return fmt.Errorf("count CVEs: %w", err)
	}
	if cves != goldenCVECount {
		return fmt.Errorf("corpus holds %d CVEs, want %d", cves, goldenCVECount)
	}
	if scored != goldenEPSSScoredCount {
		return fmt.Errorf("corpus has %d CVEs with an EPSS score, want %d", scored, goldenEPSSScoredCount)
	}

	rows, err := s.DB().QueryContext(ctx, "SELECT source_name, count(*) FROM cve_sources GROUP BY source_name")
	if err != nil {
		return fmt.Errorf("count advisories: %w", err)
	}
	defer rows.Close() //nolint:errcheck // rows.Err is checked after the loop
	got := map[string]int{}
	for rows.Next() {
		var source string
		var n int
		if err := rows.Scan(&source, &n); err != nil {
			return fmt.Errorf("scan advisory count: %w", err)
		}
		got[source] = n
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("read advisory counts: %w", err)
	}

	sources := make([]string, 0, len(got)+len(goldenAdvisoriesBySource))
	for source := range goldenAdvisoriesBySource {
		sources = append(sources, source)
	}
	for source := range got {
		if _, ok := goldenAdvisoriesBySource[source]; !ok {
			sources = append(sources, source)
		}
	}
	sort.Strings(sources)
	for _, source := range sources {
		if got[source] != goldenAdvisoriesBySource[source] {
			return fmt.Errorf("corpus holds %d advisories from %s, want %d", got[source], source, goldenAdvisoriesBySource[source])
		}
	}
	return nil
}
