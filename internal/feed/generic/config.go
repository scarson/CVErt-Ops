// ABOUTME: YAML configuration format and validation for config-driven generic feed adapters.
// ABOUTME: Parsed from files in CVERTOPS_FEEDS_DIR; validated at startup and by validate-feeds CLI.
package generic

import (
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	"github.com/scarson/cvert-ops/internal/ingest"
	"github.com/scarson/cvert-ops/internal/merge"
	"go.yaml.in/yaml/v4"
)

// Config defines the YAML configuration for a single generic feed.
type Config struct {
	// Preset names an embedded vendor preset this config starts from; the
	// file's own fields override the preset's.
	Preset string `yaml:"preset"`
	// Title is a display name for the feed, such as a vendor's advisory list.
	Title      string           `yaml:"title"`
	Name       string           `yaml:"name"`
	URL        string           `yaml:"url"`
	Schedule   string           `yaml:"schedule"`
	Auth       AuthConfig       `yaml:"auth"`
	Format     string           `yaml:"format"`     // "json" or "csaf"
	RateLimit  float64          `yaml:"rate_limit"` // requests/second, default 1
	Timeout    string           `yaml:"timeout"`    // duration string, default "30s"
	Pagination PaginationConfig `yaml:"pagination"`
	Mapping    MappingConfig    `yaml:"mapping"`
	CSAF       CSAFConfig       `yaml:"csaf"`
}

// CSAF index kinds: how a csaf-format feed finds its documents.
const (
	// csafIndexDocument: the feed URL is one CSAF document.
	csafIndexDocument = "document"
	// csafIndexChangesCSV: the feed URL is a CSAF directory's changes.csv.
	csafIndexChangesCSV = "changes_csv"
	// csafIndexROLIE: the feed URL is a ROLIE JSON feed.
	csafIndexROLIE = "rolie"
	// csafIndexRSS: the feed URL is an RSS 2.0 file whose items link to documents.
	csafIndexRSS = "rss"
)

// Page limits for CSAF index feeds: defaults and the largest values allowed.
const (
	defaultCSAFDocumentsPerPage = 100
	defaultCSAFPatchesPerPage   = 500
	maxCSAFDocumentsPerPage     = 1000
	maxCSAFPatchesPerPage       = 5000
)

// CSAFConfig describes how a csaf-format feed lists its documents and how much
// of them one page takes.
type CSAFConfig struct {
	Index          string `yaml:"index"`           // document | changes_csv | rolie | rss
	LinkElement    string `yaml:"link_element"`    // rss: element holding a document URL
	LinkNamespace  string `yaml:"link_namespace"`  // rss: XML namespace of link_element, empty for none
	DocumentPrefix string `yaml:"document_prefix"` // URL prefix every document must start with
	// DocumentsPerPage caps the documents one page visits.
	DocumentsPerPage int `yaml:"documents_per_page"`
	// PatchesPerPage caps the patches one page returns; a larger document is
	// split across pages.
	PatchesPerPage int `yaml:"patches_per_page"`
}

// AuthConfig describes how to authenticate requests to the feed URL.
type AuthConfig struct {
	Type           string `yaml:"type"`             // none | bearer | basic | header
	TokenEnv       string `yaml:"token_env"`        // env var for bearer token
	UsernameEnv    string `yaml:"username_env"`     // env var for basic auth username
	PasswordEnv    string `yaml:"password_env"`     // env var for basic auth password
	HeaderName     string `yaml:"header_name"`      // custom header name
	HeaderValueEnv string `yaml:"header_value_env"` // env var for custom header value
}

// PaginationConfig describes how to paginate through feed results.
type PaginationConfig struct {
	Type        string `yaml:"type"`         // none | offset | cursor | link-header
	PageParam   string `yaml:"page_param"`   // offset: query param for page number
	SizeParam   string `yaml:"size_param"`   // offset: query param for page size
	PageSize    int    `yaml:"page_size"`    // offset: items per page
	CursorParam string `yaml:"cursor_param"` // cursor: query param for cursor value
	CursorPath  string `yaml:"cursor_path"`  // cursor: gjson path to next cursor in response
}

// MappingConfig describes how to extract CVE data from the feed response.
type MappingConfig struct {
	Root   string            `yaml:"root"`   // gjson path to the array of records
	Fields map[string]string `yaml:"fields"` // canonical field name → gjson path
}

// ParseConfig parses a YAML byte slice into a Config, applying defaults. A
// config with a preset key starts from that embedded preset instead of the
// defaults, so it sets only the fields it changes.
func ParseConfig(data []byte) (*Config, error) {
	return parseConfig(data, Preset)
}

// parseConfig parses a config, resolving a preset key with lookup. lookup is
// nil for the embedded presets themselves, which cannot name a preset.
func parseConfig(data []byte, lookup func(string) (Config, bool)) (*Config, error) {
	var probe struct {
		Preset string `yaml:"preset"`
	}
	if err := yaml.Unmarshal(data, &probe); err != nil {
		return nil, fmt.Errorf("parse yaml: %w", err)
	}
	if probe.Preset != "" {
		if lookup == nil {
			return nil, fmt.Errorf("a preset cannot name another preset")
		}
		p, ok := lookup(probe.Preset)
		if !ok {
			return nil, fmt.Errorf("unknown preset %q", probe.Preset)
		}
		cfg := &p
		if err := yaml.Unmarshal(data, cfg); err != nil {
			return nil, fmt.Errorf("parse yaml: %w", err)
		}
		return cfg, nil
	}

	cfg := &Config{
		RateLimit:  1,
		Timeout:    "30s",
		Auth:       AuthConfig{Type: "none"},
		Pagination: PaginationConfig{Type: "none"},
		CSAF: CSAFConfig{
			Index:            csafIndexDocument,
			DocumentsPerPage: defaultCSAFDocumentsPerPage,
			PatchesPerPage:   defaultCSAFPatchesPerPage,
		},
	}
	if err := yaml.Unmarshal(data, cfg); err != nil {
		return nil, fmt.Errorf("parse yaml: %w", err)
	}
	return cfg, nil
}

// Validate checks that all required fields are present and values are valid.
// Returns an error describing all validation failures.
func (c *Config) Validate() error {
	var errs []string

	if c.Name == "" {
		errs = append(errs, "name is required")
	}
	if c.URL == "" {
		errs = append(errs, "url is required")
	}

	// Format validation.
	switch c.Format {
	case "json", "csaf":
		// ok
	case "":
		errs = append(errs, "format is required (json or csaf)")
	default:
		errs = append(errs, fmt.Sprintf("format must be json or csaf, got %q", c.Format))
	}

	// Mapping validation — required for json, not for csaf.
	if c.Format != "csaf" {
		if c.Mapping.Root == "" {
			errs = append(errs, "mapping.root is required for json format")
		}
		if c.Mapping.Fields == nil || c.Mapping.Fields["cve_id"] == "" {
			errs = append(errs, "mapping.fields.cve_id is required for json format")
		}
	}

	// Reserved name check.
	if c.Name != "" && ingest.IsReservedSourceName(c.Name) {
		errs = append(errs, fmt.Sprintf("name %q is reserved (built-in feed name)", c.Name))
	}

	// The name is the source name of every record, in the same index row as its CVE ID.
	if len(c.Name) > merge.MaxSourceNameBytes {
		errs = append(errs, fmt.Sprintf("name must be at most %d bytes", merge.MaxSourceNameBytes))
	}

	// Cron schedule validation (if provided).
	if c.Schedule != "" {
		if err := validateCron(c.Schedule); err != nil {
			errs = append(errs, fmt.Sprintf("schedule: %v", err))
		}
	}

	// Auth type validation.
	switch c.Auth.Type {
	case "none", "bearer", "basic", "header", "":
		// ok
	default:
		errs = append(errs, fmt.Sprintf("auth.type must be none, bearer, basic, or header, got %q", c.Auth.Type))
	}

	// Pagination type validation.
	switch c.Pagination.Type {
	case "none", "offset", "cursor", "link-header", "":
		// ok
	default:
		errs = append(errs, fmt.Sprintf("pagination.type must be none, offset, cursor, or link-header, got %q", c.Pagination.Type))
	}

	// Dependent field validation for pagination types.
	switch c.Pagination.Type {
	case "cursor":
		if c.Pagination.CursorParam == "" {
			errs = append(errs, "pagination.cursor_param is required when type is cursor")
		}
		if c.Pagination.CursorPath == "" {
			errs = append(errs, "pagination.cursor_path is required when type is cursor")
		}
	case "offset":
		if c.Pagination.PageParam == "" {
			errs = append(errs, "pagination.page_param is required when type is offset")
		}
	}

	errs = append(errs, c.validateCSAF()...)

	if len(errs) > 0 {
		return fmt.Errorf("config validation: %s", strings.Join(errs, "; "))
	}
	return nil
}

// csafIndex returns the feed's CSAF index kind; an unset kind is a single document.
func (c *Config) csafIndex() string {
	if c.CSAF.Index == "" {
		return csafIndexDocument
	}
	return c.CSAF.Index
}

// validateCSAF checks the csaf options and returns one message per problem.
func (c *Config) validateCSAF() []string {
	var errs []string
	if c.Format != "csaf" {
		if c.CSAF != (CSAFConfig{}) && c.CSAF != (CSAFConfig{
			Index: csafIndexDocument, DocumentsPerPage: defaultCSAFDocumentsPerPage, PatchesPerPage: defaultCSAFPatchesPerPage,
		}) {
			errs = append(errs, "csaf options apply to csaf format only")
		}
		return errs
	}

	if c.Pagination.Type != "" && c.Pagination.Type != "none" {
		errs = append(errs, "pagination applies to json format only")
	}

	index := c.csafIndex()
	switch index {
	case csafIndexDocument, csafIndexChangesCSV, csafIndexROLIE, csafIndexRSS:
	default:
		errs = append(errs, fmt.Sprintf("csaf.index must be document, changes_csv, rolie, or rss, got %q", c.CSAF.Index))
		return errs
	}

	if index == csafIndexRSS {
		if c.CSAF.LinkElement == "" {
			errs = append(errs, "csaf.link_element is required when csaf.index is rss")
		}
	} else if c.CSAF.LinkElement != "" || c.CSAF.LinkNamespace != "" {
		errs = append(errs, "csaf.link_element and csaf.link_namespace apply to csaf.index rss only")
	}

	if c.CSAF.DocumentsPerPage < 0 || c.CSAF.DocumentsPerPage > maxCSAFDocumentsPerPage {
		errs = append(errs, fmt.Sprintf("csaf.documents_per_page must be between 1 and %d", maxCSAFDocumentsPerPage))
	}
	if c.CSAF.PatchesPerPage < 0 || c.CSAF.PatchesPerPage > maxCSAFPatchesPerPage {
		errs = append(errs, fmt.Sprintf("csaf.patches_per_page must be between 1 and %d", maxCSAFPatchesPerPage))
	}

	if index == csafIndexDocument || c.URL == "" {
		return errs
	}
	// Documents listed by an index must be https on the index's origin, so the
	// index itself must be https.
	base, err := url.Parse(c.URL)
	if err != nil || base.Scheme != "https" || base.Host == "" {
		errs = append(errs, "url must be an https URL when csaf.index lists documents")
		return errs
	}
	if c.CSAF.DocumentPrefix != "" {
		prefix, err := url.Parse(c.CSAF.DocumentPrefix)
		if err != nil || prefix.Scheme != "https" || prefix.Host != base.Host || prefix.User != nil {
			errs = append(errs, "csaf.document_prefix must be an https URL on the feed URL's host")
		}
	}
	return errs
}

// validateCron performs basic validation of a 5-field cron expression.
// Accepts standard 5-field cron: minute hour day-of-month month day-of-week.
func validateCron(expr string) error {
	fields := strings.Fields(expr)
	if len(fields) != 5 {
		return fmt.Errorf("expected 5 fields, got %d", len(fields))
	}
	// Basic check: each field contains only valid cron characters.
	for i, field := range fields {
		for _, ch := range field {
			if (ch < '0' || ch > '9') && ch != '*' && ch != '/' && ch != '-' && ch != ',' {
				return fmt.Errorf("field %d contains invalid character %q", i+1, string(ch))
			}
		}
	}
	return nil
}

// LoadDir scans a directory for *.yaml and *.yml files, parses and validates
// each one. Returns valid configs and accumulated errors separately. Invalid
// configs produce errors but do not prevent valid ones from loading.
func LoadDir(dir string) ([]Config, []error) {
	files, errs := loadDirFiles(dir)
	configs := make([]Config, 0, len(files))
	for _, f := range files {
		configs = append(configs, f.cfg)
	}
	return configs, errs
}

// feedFile is a valid config read from a feeds directory, with its file name.
type feedFile struct {
	name string
	cfg  Config
}

// loadDirFiles is LoadDir keeping each config's file name.
func loadDirFiles(dir string) ([]feedFile, []error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, []error{fmt.Errorf("read feeds directory %q: %w", dir, err)}
	}

	var configs []feedFile
	var errs []error

	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		name := entry.Name()
		ext := strings.ToLower(filepath.Ext(name))
		if ext != ".yaml" && ext != ".yml" {
			continue
		}

		path := filepath.Join(dir, name)
		data, err := os.ReadFile(path)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", name, err))
			continue
		}

		cfg, err := ParseConfig(data)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", name, err))
			continue
		}

		if err := cfg.Validate(); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", name, err))
			continue
		}

		configs = append(configs, feedFile{name: name, cfg: *cfg})
	}

	return configs, errs
}

// Loader wraps a feeds directory path and provides Rescan for SIGHUP integration.
type Loader struct {
	dir string
}

// NewLoader creates a Loader for the given feeds directory.
func NewLoader(dir string) *Loader {
	return &Loader{dir: dir}
}

// Rescan re-reads and re-validates all feed configs from the directory.
// Supports live reload via SIGHUP without process restart.
func (l *Loader) Rescan() ([]Config, []error) {
	return LoadDir(l.dir)
}
