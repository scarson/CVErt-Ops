// ABOUTME: Tests the Docker Compose stacks: which settings reach the app, required secrets, and published ports.
// ABOUTME: Rendering needs only the docker CLI; the app-role script test runs a real Postgres container.
package docker_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/testcontainers/testcontainers-go"
	tcpostgres "github.com/testcontainers/testcontainers-go/modules/postgres"
	"go.yaml.in/yaml/v4"

	"github.com/scarson/cvert-ops/internal/config"
	"github.com/scarson/cvert-ops/internal/testutil"
)

const (
	baseFile       = "compose.yml"
	productionFile = "compose.prod.yml"
	// developmentAppPassword is the value .env.example gives APP_DB_PASSWORD.
	developmentAppPassword = "cvert_ops_app_dev" //nolint:gosec // G101: the public .env.example value this test keeps out of production
)

// settingsWithheldFromApp lists config settings deliberately absent from the
// app service, each with the reason.
var settingsWithheldFromApp = map[string]string{
	"DATABASE_URL_MIGRATE": "holds the superuser credential, which only the migrate service uses",
}

// settingsReadOutsideConfig lists settings the binary reads with os.Getenv
// rather than through config.Config.
var settingsReadOutsideConfig = []string{"GITHUB_GHSA_TOKEN"}

// configSettings returns every environment variable config.Config reads.
func configSettings(t *testing.T) []string {
	t.Helper()
	typ := reflect.TypeFor[config.Config]()
	settings := make([]string, 0, typ.NumField())
	for field := range typ.Fields() {
		name, _, _ := strings.Cut(field.Tag.Get("env"), ",")
		if name == "" {
			t.Fatalf("config.Config.%s has no env tag", field.Name)
		}
		settings = append(settings, name)
	}
	return settings
}

// declaredAppEnvironment returns the keys the compose file sets on the app service.
func declaredAppEnvironment(t *testing.T, file string) map[string]any {
	t.Helper()
	data, err := os.ReadFile(file) //nolint:gosec // G304: fixed file names in this directory
	if err != nil {
		t.Fatalf("read %s: %v", file, err)
	}
	var doc struct {
		Services struct {
			App struct {
				Environment map[string]any `yaml:"environment"`
			} `yaml:"app"`
		} `yaml:"services"`
	}
	if err := yaml.Unmarshal(data, &doc); err != nil {
		t.Fatalf("parse %s: %v", file, err)
	}
	return doc.Services.App.Environment
}

// TestProductionAppReceivesEverySetting fails when a new setting is added to
// config.Config without a route into the production app container.
func TestProductionAppReceivesEverySetting(t *testing.T) {
	t.Parallel()
	declared := declaredAppEnvironment(t, baseFile)
	maps.Copy(declared, declaredAppEnvironment(t, productionFile))

	settings := append(configSettings(t), settingsReadOutsideConfig...)
	for _, setting := range settings {
		if _, withheld := settingsWithheldFromApp[setting]; withheld {
			continue
		}
		if _, ok := declared[setting]; !ok {
			t.Errorf("%s is read by the binary but not set on the app service in %s", setting, productionFile)
		}
	}
	for setting, reason := range settingsWithheldFromApp {
		if !slices.Contains(settings, setting) {
			t.Errorf("%s is listed as withheld (%s) but the binary does not read it", setting, reason)
		}
		if _, ok := declared[setting]; ok {
			t.Errorf("%s must not reach the app service: %s", setting, reason)
		}
	}
}

type renderedService struct {
	Environment map[string]*string `json:"environment"`
	Ports       []struct {
		Target    int    `json:"target"`
		Published string `json:"published"`
	} `json:"ports"`
	Networks map[string]any `json:"networks"`
	// ShmSize and Deploy.Resources.Limits.Memory are rendered as byte counts in strings.
	ShmSize         string `json:"shm_size"`
	StopGracePeriod string `json:"stop_grace_period"`
	Deploy          struct {
		Resources struct {
			Limits struct {
				Memory string `json:"memory"`
			} `json:"limits"`
		} `json:"resources"`
	} `json:"deploy"`
}

type renderedStack struct {
	Services map[string]renderedService `json:"services"`
}

// renderCompose runs `docker compose config` with only envFile for settings,
// so values in the caller's shell cannot change the outcome. It returns the
// rendered JSON, or the command's stderr in the error.
func renderCompose(t *testing.T, envFile string, files ...string) (string, error) {
	t.Helper()
	args := []string{"compose"}
	for _, f := range files {
		args = append(args, "-f", f)
	}
	args = append(args, "--profile", "app", "--env-file", envFile, "config", "--format", "json")
	cmd := exec.CommandContext(t.Context(), "docker", args...) //nolint:gosec // G204: fixed arguments
	cmd.Env = dockerClientEnvironment()
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return "", fmt.Errorf("%w: %s", err, stderr.String())
	}
	return stdout.String(), nil
}

// dockerClientEnvironment keeps only what the docker CLI needs to find its
// plugins and configuration.
func dockerClientEnvironment() []string {
	keep := []string{
		"PATH", "HOME", "USERPROFILE", "SYSTEMROOT", "TEMP", "TMP",
		"APPDATA", "LOCALAPPDATA", "PROGRAMDATA", "PROGRAMFILES", "DOCKER_CONFIG", "DOCKER_HOST",
	}
	var env []string
	for _, kv := range os.Environ() {
		name, _, _ := strings.Cut(kv, "=")
		if slices.Contains(keep, strings.ToUpper(name)) {
			env = append(env, kv)
		}
	}
	return env
}

func writeEnvFile(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "stack.env")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil { //nolint:gosec // G703: path is t.TempDir() joined with a constant file name
		t.Fatalf("write env file: %v", err)
	}
	return path
}

func parseRender(t *testing.T, rendered string) renderedStack {
	t.Helper()
	var stack renderedStack
	if err := json.Unmarshal([]byte(rendered), &stack); err != nil {
		t.Fatalf("parse rendered stack: %v", err)
	}
	return stack
}

// testEncryptionKey has the form `openssl rand -hex 32` gives: 64 hex characters.
const testEncryptionKey = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"

const requiredWithoutAppPassword = "POSTGRES_PASSWORD=test-superuser-password\n" +
	"JWT_SECRET=0123456789012345678901234567890123456789\n" +
	"SSO_ENCRYPTION_KEY=" + testEncryptionKey + "\n"

// TestComposeRefusesToRenderWithoutEncryptionKey matches serve and worker, which
// refuse to start without SSO_ENCRYPTION_KEY: Compose stops before any container
// starts and says how to make a key.
func TestComposeRefusesToRenderWithoutEncryptionKey(t *testing.T) {
	t.Parallel()
	withoutKey := "POSTGRES_PASSWORD=test-superuser-password\n" +
		"APP_DB_PASSWORD=test-app-password\n" +
		"JWT_SECRET=0123456789012345678901234567890123456789\n"
	for name, files := range map[string][]string{
		"development": {baseFile},
		"production":  {baseFile, productionFile},
	} {
		for variant, envContent := range map[string]string{
			"unset": withoutKey,
			"empty": withoutKey + "SSO_ENCRYPTION_KEY=\n",
		} {
			t.Run(name+" "+variant, func(t *testing.T) {
				t.Parallel()
				_, err := renderCompose(t, writeEnvFile(t, envContent), files...)
				if err == nil {
					t.Fatal("render succeeded without SSO_ENCRYPTION_KEY")
				}
				for _, want := range []string{"SSO_ENCRYPTION_KEY", "openssl rand -hex 32"} {
					if !strings.Contains(err.Error(), want) {
						t.Errorf("error does not contain %q: %v", want, err)
					}
				}
			})
		}
	}
}

// TestComposeCarriesBothEncryptionKeys checks that the current and previous
// encryption keys both reach the app in the development and production stacks,
// which the key change procedure of rotate-encryption-key needs.
func TestComposeCarriesBothEncryptionKeys(t *testing.T) {
	t.Parallel()
	const previousKey = "1f1e1d1c1b1a191817161514131211100f0e0d0c0b0a09080706050403020100"
	envContent := requiredWithoutAppPassword +
		"APP_DB_PASSWORD=test-app-password\n" +
		"SSO_ENCRYPTION_KEY_PREVIOUS=" + previousKey + "\n"
	for name, files := range map[string][]string{
		"development": {baseFile},
		"production":  {baseFile, productionFile},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			rendered, err := renderCompose(t, writeEnvFile(t, envContent), files...)
			if err != nil {
				t.Fatalf("render: %v", err)
			}
			app := parseRender(t, rendered).Services["app"]
			for key, want := range map[string]string{
				"SSO_ENCRYPTION_KEY":          testEncryptionKey,
				"SSO_ENCRYPTION_KEY_PREVIOUS": previousKey,
			} {
				if got := app.Environment[key]; got == nil || *got != want {
					t.Errorf("app %s = %v, want %q", key, got, want)
				}
			}
		})
	}
}

// TestComposeGivesAppTimeToShutDown checks that Docker waits longer for the app to stop
// than serve takes at most: SHUTDOWN_TIMEOUT_SECONDS, 10 seconds for work requests left
// running, 10 seconds for security events, 3 seconds for syslog and 3 seconds for database
// connections. Docker's default is 10 seconds, after which it kills the container.
func TestComposeGivesAppTimeToShutDown(t *testing.T) {
	t.Parallel()
	const afterShutdownTimeout = 26 * time.Second
	envContent := requiredWithoutAppPassword + "APP_DB_PASSWORD=test-app-password\n"
	for name, files := range map[string][]string{
		"development": {baseFile},
		"production":  {baseFile, productionFile},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			rendered, err := renderCompose(t, writeEnvFile(t, envContent), files...)
			if err != nil {
				t.Fatalf("render: %v", err)
			}
			app := parseRender(t, rendered).Services["app"]
			grace, err := time.ParseDuration(app.StopGracePeriod)
			if err != nil {
				t.Fatalf("app stop_grace_period %q: %v", app.StopGracePeriod, err)
			}
			setting := app.Environment["SHUTDOWN_TIMEOUT_SECONDS"]
			if setting == nil {
				t.Fatal("app has no SHUTDOWN_TIMEOUT_SECONDS")
			}
			timeout, err := time.ParseDuration(*setting + "s")
			if err != nil {
				t.Fatalf("SHUTDOWN_TIMEOUT_SECONDS %q: %v", *setting, err)
			}
			if least := timeout + afterShutdownTimeout; grace <= least {
				t.Errorf("stop_grace_period = %v, want more than %v", grace, least)
			}
		})
	}
}

// TestComposeCarriesSwitches checks that settings from .env that turn a feature off
// reach the app in the development and production stacks, so an operator can turn
// device-bound sessions and the check of SSO email domains off in either.
func TestComposeCarriesSwitches(t *testing.T) {
	t.Parallel()
	envContent := requiredWithoutAppPassword +
		"APP_DB_PASSWORD=test-app-password\n" +
		"DBSC_ENABLED=false\n" +
		"SSO_DOMAIN_VERIFICATION=false\n"
	for name, files := range map[string][]string{
		"development": {baseFile},
		"production":  {baseFile, productionFile},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			rendered, err := renderCompose(t, writeEnvFile(t, envContent), files...)
			if err != nil {
				t.Fatalf("render: %v", err)
			}
			for _, name := range []string{"DBSC_ENABLED", "SSO_DOMAIN_VERIFICATION"} {
				if got := parseRender(t, rendered).Services["app"].Environment[name]; got == nil || *got != "false" {
					t.Errorf("app %s = %v, want %q", name, got, "false")
				}
			}
		})
	}
}

func TestComposeRefusesToRenderWithoutAppPassword(t *testing.T) {
	t.Parallel()
	for name, files := range map[string][]string{
		"development": {baseFile},
		"production":  {baseFile, productionFile},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			_, err := renderCompose(t, writeEnvFile(t, requiredWithoutAppPassword), files...)
			if err == nil {
				t.Fatal("render succeeded without APP_DB_PASSWORD")
			}
			if !strings.Contains(err.Error(), "APP_DB_PASSWORD") {
				t.Errorf("error does not name the missing variable: %v", err)
			}
		})
	}
}

func TestProductionRenderCarriesOperatorSettings(t *testing.T) {
	t.Parallel()
	envFile := writeEnvFile(t, requiredWithoutAppPassword+
		"APP_DB_PASSWORD=test-app-password\n"+
		"WEBHOOK_PRIVATE_HOSTS=ntfy.example.test\n"+
		"SSO_PRIVATE_HOSTS=idp.example.test\n"+
		"TRUSTED_PROXIES=172.16.0.0/12\n"+
		"SMTP_HOST=smtp.example.test\n"+
		"SMTP_PORT=587\n"+
		"GITHUB_GHSA_TOKEN=test-github-token\n")
	rendered, err := renderCompose(t, envFile, baseFile, productionFile)
	if err != nil {
		t.Fatalf("render: %v", err)
	}
	if strings.Contains(rendered, developmentAppPassword) {
		t.Error("production render contains the development app password")
	}

	app := parseRender(t, rendered).Services["app"]
	for key, want := range map[string]string{ //nolint:gosec // G101: placeholder values for this render only
		"WEBHOOK_PRIVATE_HOSTS": "ntfy.example.test",
		"SSO_PRIVATE_HOSTS":     "idp.example.test",
		"TRUSTED_PROXIES":       "172.16.0.0/12",
		"SMTP_HOST":             "smtp.example.test",
		"SMTP_PORT":             "587",
		"GITHUB_GHSA_TOKEN":     "test-github-token",
		"SSO_ENCRYPTION_KEY":    testEncryptionKey,
	} {
		if got := app.Environment[key]; got == nil || *got != want {
			t.Errorf("app %s = %v, want %q", key, got, want)
		}
	}
	databaseURL := app.Environment["DATABASE_URL"]
	if databaseURL == nil || !strings.Contains(*databaseURL, "cvert_ops_app:test-app-password@") {
		t.Errorf("app DATABASE_URL does not use the app role and password: %v", databaseURL)
	}
	if got := app.Environment["GEMINI_API_KEY"]; got != nil {
		t.Errorf("unset GEMINI_API_KEY reached the app as %q; unset settings must fall back to the app's default", *got)
	}
	if _, ok := app.Environment["POSTGRES_PASSWORD"]; ok {
		t.Error("the Postgres superuser password reached the app service")
	}
}

// TestProductionCaddyReceivesHSTSMaxAge checks that HSTS_MAX_AGE reaches the
// Caddy container, and that Caddy gets 0 when it is not set, so the Caddyfile
// never builds Strict-Transport-Security with an empty max-age.
func TestProductionCaddyReceivesHSTSMaxAge(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name    string
		setting string
		want    string
	}{
		{"set", "HSTS_MAX_AGE=31536000\n", "31536000"},
		{"omitted", "", "0"},
		{"empty", "HSTS_MAX_AGE=\n", "0"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			envFile := writeEnvFile(t, requiredWithoutAppPassword+"APP_DB_PASSWORD=test-app-password\n"+tc.setting)
			rendered, err := renderCompose(t, envFile, baseFile, productionFile)
			if err != nil {
				t.Fatalf("render: %v", err)
			}
			got := parseRender(t, rendered).Services["caddy"].Environment["HSTS_MAX_AGE"]
			switch {
			case got == nil:
				t.Errorf("caddy has no HSTS_MAX_AGE, want %q", tc.want)
			case *got != tc.want:
				t.Errorf("caddy HSTS_MAX_AGE = %q, want %q", *got, tc.want)
			}
		})
	}
}

func TestProductionPublishesOnlyCaddy(t *testing.T) {
	t.Parallel()
	envFile := writeEnvFile(t, requiredWithoutAppPassword+"APP_DB_PASSWORD=test-app-password\n")
	rendered, err := renderCompose(t, envFile, baseFile, productionFile)
	if err != nil {
		t.Fatalf("render: %v", err)
	}
	stack := parseRender(t, rendered)

	for name, service := range stack.Services {
		if name == "caddy" {
			continue
		}
		if len(service.Ports) != 0 {
			t.Errorf("%s publishes host ports %+v; only caddy may", name, service.Ports)
		}
	}
	if got := len(stack.Services["caddy"].Ports); got != 2 {
		t.Errorf("caddy publishes %d ports, want 2", got)
	}
	if _, ok := stack.Services["mailpit"]; ok {
		t.Error("mailpit runs in the production stack")
	}
	if networks := slices.Collect(maps.Keys(stack.Services["postgres"].Networks)); !slices.Equal(networks, []string{"cvert-data-net"}) {
		t.Errorf("postgres networks = %v, want only cvert-data-net", networks)
	}
}

// postgresSharedMemory is the /dev/shm size the Postgres service must get.
// PostgreSQL keeps the shared state of a parallel query there (a parallel
// hash's table, a parallel bitmap scan's bitmap); Docker's default of 64 MB
// made large parallel hashes fail with "could not resize shared memory
// segment ... No space left on device" on a 2.6 M-CVE corpus.
const postgresSharedMemory = 256 << 20

func TestPostgresGetsSharedMemoryForParallelQueries(t *testing.T) {
	t.Parallel()
	envFile := writeEnvFile(t, requiredWithoutAppPassword+"APP_DB_PASSWORD=test-app-password\n")
	for name, files := range map[string][]string{
		"development": {baseFile},
		"production":  {baseFile, productionFile},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			rendered, err := renderCompose(t, envFile, files...)
			if err != nil {
				t.Fatalf("render: %v", err)
			}
			postgres := parseRender(t, rendered).Services["postgres"]
			shm, err := strconv.ParseInt(postgres.ShmSize, 10, 64)
			if err != nil {
				t.Fatalf("postgres shm_size %q is not a byte count: %v", postgres.ShmSize, err)
			}
			if shm != postgresSharedMemory {
				t.Errorf("postgres shm_size = %d bytes, want %d", shm, postgresSharedMemory)
			}
			// /dev/shm pages count against the container's memory limit, so
			// the limit must leave room for them beside shared_buffers.
			if limit := postgres.Deploy.Resources.Limits.Memory; limit != "" {
				memory, err := strconv.ParseInt(limit, 10, 64)
				if err != nil {
					t.Fatalf("postgres memory limit %q is not a byte count: %v", limit, err)
				}
				if shm > memory/2 {
					t.Errorf("postgres shm_size %d is more than half its memory limit %d", shm, memory)
				}
			}
		})
	}
}

// TestDevelopmentStackRendersFromEnvExample keeps the documented first run
// working: copy .env.example, set JWT_SECRET and SSO_ENCRYPTION_KEY, start.
func TestDevelopmentStackRendersFromEnvExample(t *testing.T) {
	t.Parallel()
	example, err := os.ReadFile("../.env.example")
	if err != nil {
		t.Fatalf("read .env.example: %v", err)
	}
	envFile := writeEnvFile(t, string(example)+
		"\nJWT_SECRET=0123456789012345678901234567890123456789\n"+
		"SSO_ENCRYPTION_KEY="+testEncryptionKey+"\n")
	rendered, err := renderCompose(t, envFile, baseFile)
	if err != nil {
		t.Fatalf("render: %v", err)
	}
	stack := parseRender(t, rendered)
	for _, name := range []string{"postgres", "mailpit", "app"} {
		if len(stack.Services[name].Ports) == 0 {
			t.Errorf("%s publishes no host ports in the development stack", name)
		}
	}
	if smtp := stack.Services["app"].Environment["SMTP_HOST"]; smtp == nil || *smtp != "mailpit" {
		t.Errorf("development SMTP_HOST = %v, want mailpit", smtp)
	}
}

// TestEnvExampleDatabaseURLsMatchTheDevelopmentDatabase keeps the binary run outside
// Compose working from a copy of .env.example: the app connects as the restricted role
// that init-app-role.sh creates, so RLS applies to it, and migrations as the role that
// owns the schema. Each URL's password, database and port must be the ones the
// development stack is started with.
func TestEnvExampleDatabaseURLsMatchTheDevelopmentDatabase(t *testing.T) {
	t.Parallel()
	example, err := os.ReadFile("../.env.example")
	if err != nil {
		t.Fatalf("read .env.example: %v", err)
	}
	settings := make(map[string]string)
	for line := range strings.Lines(string(example)) {
		if name, value, ok := strings.Cut(strings.TrimSpace(line), "="); ok && !strings.HasPrefix(name, "#") {
			settings[name] = value
		}
	}
	for name, want := range map[string]struct{ user, password string }{
		"DATABASE_URL":         {"cvert_ops_app", settings["APP_DB_PASSWORD"]},
		"DATABASE_URL_MIGRATE": {settings["POSTGRES_USER"], settings["POSTGRES_PASSWORD"]},
	} {
		cfg, err := pgx.ParseConfig(settings[name])
		if err != nil {
			t.Errorf("parse %s: %v", name, err)
			continue
		}
		if cfg.User != want.user || cfg.Password != want.password || want.password == "" {
			t.Errorf("%s connects as %q with password %q, want %q with %q", name, cfg.User, cfg.Password, want.user, want.password)
		}
		if port := strconv.Itoa(int(cfg.Port)); cfg.Database != settings["POSTGRES_DB"] || port != settings["POSTGRES_PORT"] {
			t.Errorf("%s names database %q on port %s, want %q on %s", name, cfg.Database, port, settings["POSTGRES_DB"], settings["POSTGRES_PORT"])
		}
	}
}

// TestNoComposeFileHoldsAnAppPassword keeps credentials in .env, where
// production replaces them.
func TestNoComposeFileHoldsAnAppPassword(t *testing.T) {
	t.Parallel()
	for _, file := range []string{baseFile, productionFile, "init-app-role.sh"} {
		data, err := os.ReadFile(file) //nolint:gosec // G304: fixed file names in this directory
		if err != nil {
			t.Fatalf("read %s: %v", file, err)
		}
		if bytes.Contains(data, []byte(developmentAppPassword)) {
			t.Errorf("%s contains the development app password", file)
		}
	}
}

// TestContainerScriptsUseLFLineEndings guards the scripts mounted into
// containers: a CRLF shebang line stops the container from starting.
func TestContainerScriptsUseLFLineEndings(t *testing.T) {
	t.Parallel()
	err := filepath.WalkDir(".", func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || filepath.Ext(path) != ".sh" {
			return err
		}
		data, err := os.ReadFile(path) //nolint:gosec // G304: paths come from walking this directory
		if err != nil {
			return err
		}
		if bytes.Contains(data, []byte("\r")) {
			t.Errorf("%s has CRLF line endings", path)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk: %v", err)
	}
}

// startInitializedPostgres runs Postgres with init-app-role.sh in its init
// directory, against a database named differently from the production default.
func startInitializedPostgres(ctx context.Context, env map[string]string) (*tcpostgres.PostgresContainer, error) {
	owner, err := testutil.OwnerOption()
	if err != nil {
		return nil, err
	}
	return tcpostgres.Run(ctx, "postgres:18-alpine",
		tcpostgres.WithDatabase("stack_db"),
		tcpostgres.WithUsername("stack_admin"),
		tcpostgres.WithPassword("stack-admin-password"),
		tcpostgres.WithInitScripts("init-app-role.sh"),
		tcpostgres.BasicWaitStrategies(),
		testcontainers.WithEnv(env),
		owner,
	)
}

func TestAppRoleScriptCreatesRestrictedRoleWithConfiguredPassword(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	// Quotes, a dollar sign and a backslash would break unquoted SQL or shell expansion.
	const password = `pa'ss"wo$rd\1` //nolint:gosec // G101: password of a throwaway test container
	ctr, err := startInitializedPostgres(ctx, map[string]string{"APP_DB_PASSWORD": password})
	if ctr != nil {
		t.Cleanup(func() {
			if termErr := ctr.Terminate(context.Background()); termErr != nil {
				t.Errorf("terminate: %v", termErr)
			}
		})
	}
	if err != nil {
		t.Fatalf("start postgres: %v", err)
	}
	connStr, err := ctr.ConnectionString(ctx, "sslmode=disable")
	if err != nil {
		t.Fatalf("connection string: %v", err)
	}
	connectAs := func(user, pw string) (*pgx.Conn, error) {
		cfg, err := pgx.ParseConfig(connStr)
		if err != nil {
			t.Fatalf("parse connection string: %v", err)
		}
		cfg.User, cfg.Password = user, pw
		return pgx.ConnectConfig(ctx, cfg)
	}

	wrong, err := connectAs("cvert_ops_app", developmentAppPassword)
	if err == nil {
		_ = wrong.Close(ctx)
		t.Error("the app role accepted the development password")
	}

	admin, err := connectAs("stack_admin", "stack-admin-password")
	if err != nil {
		t.Fatalf("connect as admin: %v", err)
	}
	t.Cleanup(func() { _ = admin.Close(context.Background()) })
	if _, err := admin.Exec(ctx, "CREATE TABLE created_by_migration (id bigserial PRIMARY KEY)"); err != nil {
		t.Fatalf("create table: %v", err)
	}

	app, err := connectAs("cvert_ops_app", password)
	if err != nil {
		t.Fatalf("connect as cvert_ops_app with the configured password: %v", err)
	}
	t.Cleanup(func() { _ = app.Close(context.Background()) })

	var super, bypassRLS, createDB, createRole bool
	if err := app.QueryRow(ctx, `SELECT rolsuper, rolbypassrls, rolcreatedb, rolcreaterole
		FROM pg_roles WHERE rolname = current_user`).Scan(&super, &bypassRLS, &createDB, &createRole); err != nil {
		t.Fatalf("read role attributes: %v", err)
	}
	if super || bypassRLS || createDB || createRole {
		t.Errorf("role attributes: super=%v bypassrls=%v createdb=%v createrole=%v, want all false",
			super, bypassRLS, createDB, createRole)
	}
	if _, err := app.Exec(ctx, "INSERT INTO created_by_migration DEFAULT VALUES"); err != nil {
		t.Errorf("default privileges do not cover tables and sequences a migration creates: %v", err)
	}
}

func TestAppRoleScriptFailsInitializationWithoutPassword(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	ctr, err := startInitializedPostgres(ctx, nil)
	if ctr == nil {
		t.Fatalf("container was not created: %v", err)
	}
	t.Cleanup(func() {
		if termErr := ctr.Terminate(context.Background()); termErr != nil {
			t.Errorf("terminate: %v", termErr)
		}
	})
	if err == nil {
		t.Fatal("Postgres finished initializing without APP_DB_PASSWORD")
	}
	logs, err := ctr.Logs(ctx)
	if err != nil {
		t.Fatalf("read container logs: %v", err)
	}
	defer logs.Close() //nolint:errcheck
	output, err := io.ReadAll(logs)
	if err != nil {
		t.Fatalf("read container logs: %v", err)
	}
	if !bytes.Contains(output, []byte("APP_DB_PASSWORD must be set")) {
		t.Errorf("initialization did not stop on the script's check; container logs:\n%s", output)
	}
}

var (
	docsComposeCommand = regexp.MustCompile(`(docker compose|\$COMPOSE)( .*)`)
	docsComposeExecApp = regexp.MustCompile(` exec( -T)? app (\S+)`)
)

// docsComposeCommands returns the Compose commands in the code blocks of docs/deployment,
// each on one line, by the file and command.
func docsComposeCommands(t *testing.T) map[string]string {
	t.Helper()
	docs := os.DirFS("../docs/deployment")
	commands := map[string]string{}
	err := fs.WalkDir(docs, ".", func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(path, ".md") {
			return err
		}
		text, err := fs.ReadFile(docs, path)
		if err != nil {
			return err
		}
		inCode := false
		// A Windows checkout can end lines with CRLF; the join below looks for a backslash and LF.
		lines := strings.ReplaceAll(string(text), "\r\n", "\n")
		for line := range strings.Lines(strings.ReplaceAll(lines, "\\\n", " ")) {
			line = strings.TrimSpace(line)
			if strings.HasPrefix(line, "```") {
				inCode = !inCode
				continue
			}
			if m := docsComposeCommand.FindString(line); inCode && m != "" && !strings.HasPrefix(line, "#") {
				commands[path+": "+m] = m
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("read docs/deployment: %v", err)
	}
	return commands
}

// TestDocsComposeCommands holds the documented Compose commands to what this stack needs.
// The Compose files are not in the repository root and refuse to load without the settings
// in .env. A build or pull leaves out the app unless its profile is named. The app's image
// has no shell and no tools, only the two binaries.
func TestDocsComposeCommands(t *testing.T) {
	t.Parallel()
	commands := docsComposeCommands(t)
	if len(commands) < 20 {
		t.Fatalf("found %d Compose commands in docs/deployment, want at least 20", len(commands))
	}
	for name, command := range commands {
		if strings.HasPrefix(command, "docker compose") {
			for _, option := range []string{"-f docker/compose.yml", "--env-file .env"} {
				if !strings.Contains(command, " "+option+" ") && !strings.Contains(command, " "+option+`"`) {
					t.Errorf("%s: %s is missing", name, option)
				}
			}
			words := strings.Fields(command)
			if (slices.Contains(words, "build") || slices.Contains(words, "pull")) && !strings.Contains(command, " --profile app ") {
				t.Errorf("%s: without --profile app this leaves out the app", name)
			}
		}
		if m := docsComposeExecApp.FindStringSubmatch(command); m != nil && m[2] != "/cvert-ops" && m[2] != "/cvert" {
			t.Errorf("%s: the app's image has no %s", name, m[2])
		}
	}
}
