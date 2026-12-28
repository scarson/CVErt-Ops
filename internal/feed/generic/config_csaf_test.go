// ABOUTME: Tests for the CSAF index options of a generic feed config: parsing, defaults and validation.
// ABOUTME: Covers index kinds, RSS link options, document prefixes and page limits.
package generic

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func validCSAFIndexConfig() *Config {
	return &Config{
		Name: "vendor", URL: "https://vendor.test/.well-known/csaf/changes.csv", Format: "csaf",
		Schedule: "0 */6 * * *",
		CSAF:     CSAFConfig{Index: "changes_csv"},
	}
}

func TestParseConfig_CSAFDefaults(t *testing.T) {
	t.Parallel()
	cfg, err := ParseConfig([]byte("name: x\nurl: https://vendor.test/doc.json\nformat: csaf\n"))
	require.NoError(t, err)
	assert.Equal(t, "document", cfg.CSAF.Index)
	assert.Equal(t, 100, cfg.CSAF.DocumentsPerPage)
	assert.Equal(t, 500, cfg.CSAF.PatchesPerPage)
}

func TestParseConfig_CSAFOptions(t *testing.T) {
	t.Parallel()
	cfg, err := ParseConfig([]byte(`
name: fortinet
url: https://filestore.fortinet.com/fortiguard/rss/ir.xml
format: csaf
csaf:
  index: rss
  link_element: link
  link_namespace: https://fortiguard.fortinet.com/rss/ns/csaf
  document_prefix: https://filestore.fortinet.com/fortiguard/psirt/
  documents_per_page: 10
  patches_per_page: 50
`))
	require.NoError(t, err)
	assert.Equal(t, CSAFConfig{
		Index: "rss", LinkElement: "link", LinkNamespace: "https://fortiguard.fortinet.com/rss/ns/csaf",
		DocumentPrefix: "https://filestore.fortinet.com/fortiguard/psirt/", DocumentsPerPage: 10, PatchesPerPage: 50,
	}, cfg.CSAF)
	require.NoError(t, cfg.Validate())
}

func TestValidateConfig_CSAFIndexKinds(t *testing.T) {
	t.Parallel()
	for _, kind := range []string{"document", "changes_csv", "rolie", "rss"} {
		cfg := validCSAFIndexConfig()
		cfg.CSAF.Index = kind
		if kind == csafIndexRSS {
			cfg.CSAF.LinkElement = "link"
		}
		assert.NoError(t, cfg.Validate(), kind)
	}
	cfg := validCSAFIndexConfig()
	cfg.CSAF.Index = "atom"
	assert.ErrorContains(t, cfg.Validate(), "csaf.index")
}

func TestValidateConfig_CSAFIndexRejections(t *testing.T) {
	t.Parallel()
	cases := map[string]struct {
		mutate func(*Config)
		want   string
	}{
		"index on json feed": {func(c *Config) {
			c.Format = "json"
			c.Mapping = MappingConfig{Root: "items", Fields: map[string]string{"cve_id": "cve"}}
		}, "csaf options apply to csaf format only"},
		"http index url":            {func(c *Config) { c.URL = "http://vendor.test/changes.csv" }, "https"},
		"pagination on csaf":        {func(c *Config) { c.Pagination = PaginationConfig{Type: "link-header"} }, "pagination applies to json format only"},
		"link element on csv index": {func(c *Config) { c.CSAF.LinkElement = "link" }, "link_element"},
		"prefix on other host":      {func(c *Config) { c.CSAF.DocumentPrefix = "https://other.test/csaf/" }, "document_prefix"},
		"prefix over http":          {func(c *Config) { c.CSAF.DocumentPrefix = "http://vendor.test/csaf/" }, "document_prefix"},
		"negative documents":        {func(c *Config) { c.CSAF.DocumentsPerPage = -1 }, "documents_per_page"},
		"too many documents":        {func(c *Config) { c.CSAF.DocumentsPerPage = 1001 }, "documents_per_page"},
		"too many patches":          {func(c *Config) { c.CSAF.PatchesPerPage = 5001 }, "patches_per_page"},
	}
	for name, tc := range cases {
		cfg := validCSAFIndexConfig()
		tc.mutate(cfg)
		assert.ErrorContains(t, cfg.Validate(), tc.want, name)
	}
}

func TestValidateConfig_RSSIndexNeedsLinkElement(t *testing.T) {
	t.Parallel()
	cfg := validCSAFIndexConfig()
	cfg.CSAF.Index = "rss"
	assert.ErrorContains(t, cfg.Validate(), "csaf.link_element is required")
	cfg.CSAF.LinkElement = "link"
	assert.NoError(t, cfg.Validate())
}
