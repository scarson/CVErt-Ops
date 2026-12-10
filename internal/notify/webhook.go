// ABOUTME: Outbound webhook delivery: HMAC signing, safeurl client, response body discard.
// ABOUTME: Send is a pure function; the http.Client is injected (constructed once at worker startup).
package notify

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"maps"
	"math"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/scarson/cvert-ops/internal/store"
)

// WebhookConfig holds the delivery-time view of a notification_channels row for a webhook channel.
type WebhookConfig struct {
	URL                    string
	SigningSecret          string
	SigningSecretSecondary string            // non-empty during rotation grace period
	CustomHeaders          map[string]string // applied after denylist filtering
	Format                 string            // WebhookFormatJSON or WebhookFormatSlack; ChannelWebhookConfig never leaves it empty
}

// ChannelWebhookConfig builds the WebhookConfig for a webhook channel from its stored
// config JSON ({"url": ..., "custom_headers": {...}, "format": ...}), decoded by ParseWebhookSettings,
// and its signing secrets. Delivery and the channel test endpoint both use it so a test
// sends exactly what a delivery would. Config the parser or CheckWebhookSettings
// refuses is returned as an error. A config with no format is given WebhookFormatJSON.
func ChannelWebhookConfig(ch *store.NotificationChannelForDeliveryRow) (WebhookConfig, error) {
	settings, err := ParseWebhookSettings(ch.Config)
	if err != nil {
		return WebhookConfig{}, err
	}
	if err := CheckWebhookSettings(settings); err != nil {
		return WebhookConfig{}, err
	}
	format := settings.Format
	if format == "" {
		format = WebhookFormatJSON
	}
	return WebhookConfig{
		URL:                    settings.URL,
		SigningSecret:          ch.SigningSecret.String,
		SigningSecretSecondary: ch.SigningSecretSecondary.String,
		CustomHeaders:          settings.CustomHeaders,
		Format:                 format,
	}, nil
}

// ReservedHeaderNames returns the custom header names a channel may not set,
// in lowercase and sorted.
func ReservedHeaderNames() []string {
	names := slices.Collect(maps.Keys(deniedHeaders))
	slices.Sort(names)
	return names
}

// deniedHeaders are custom header keys that callers must not override.
var deniedHeaders = map[string]bool{
	"host":                           true,
	"content-type":                   true,
	"content-length":                 true,
	"transfer-encoding":              true,
	"connection":                     true,
	"upgrade":                        true,
	"keep-alive":                     true,
	"proxy-connection":               true,
	"te":                             true,
	"trailer":                        true,
	"x-cvert-timestamp":              true,
	"x-cvertops-signature":           true,
	"x-cvertops-signature-secondary": true,
}

// Send posts payload to the webhook URL, signs with HMAC-SHA256, and discards the response body.
// The caller constructs client once at startup (safeurl-wrapped, redirect-disabled, 10s timeout).
func Send(ctx context.Context, client *http.Client, cfg WebhookConfig, payload []byte) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, cfg.URL, bytes.NewReader(payload))
	if err != nil {
		return fmt.Errorf("build webhook request: %w", redactErrorURL(err))
	}
	req.Header.Set("Content-Type", "application/json")

	// Apply custom headers, skipping denied keys. ChannelWebhookConfig already
	// refuses them; this also covers a WebhookConfig built another way.
	for k, v := range cfg.CustomHeaders {
		if !deniedHeaders[strings.ToLower(k)] {
			req.Header.Set(k, v)
		}
	}

	// HMAC-SHA256 over "timestamp.body" with primary signing secret.
	// When no secret is configured, omit signature headers entirely.
	if cfg.SigningSecret != "" {
		ts := strconv.FormatInt(time.Now().Unix(), 10)
		mac := hmac.New(sha256.New, []byte(cfg.SigningSecret))
		mac.Write([]byte(ts + "." + string(payload)))
		req.Header.Set("X-CVErt-Timestamp", ts)
		req.Header.Set("X-CVErtOps-Signature", "sha256="+hex.EncodeToString(mac.Sum(nil)))
		// If a secondary secret is set (rotation grace period), emit an additional signature.
		// Recipients can verify against either secret during the transition window.
		if cfg.SigningSecretSecondary != "" {
			mac2 := hmac.New(sha256.New, []byte(cfg.SigningSecretSecondary))
			mac2.Write([]byte(ts + "." + string(payload)))
			req.Header.Set("X-CVErtOps-Signature-Secondary", "sha256="+hex.EncodeToString(mac2.Sum(nil)))
		}
	}

	resp, err := client.Do(req) //nolint:gosec // G107: SSRF is enforced architecturally by the safeurl-wrapped client injected at startup
	if err != nil {
		return fmt.Errorf("webhook POST: %w", redactErrorURL(err))
	}
	defer resp.Body.Close() //nolint:errcheck
	// Discard response body to allow connection reuse; cap at 4 KiB.
	io.Copy(io.Discard, io.LimitReader(resp.Body, 4096)) //nolint:errcheck,gosec // G104: discard errors are irrelevant for io.Discard writes

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		statusErr := &StatusError{StatusCode: resp.StatusCode}
		if resp.StatusCode == http.StatusTooManyRequests {
			statusErr.RetryAfter = parseRetryAfter(resp.Header.Get("Retry-After"), time.Now())
		}
		return statusErr
	}
	return nil
}

// RedactedValue stands in for a secret value that is not shown at all.
const RedactedValue = "[REDACTED]"

// RedactURL returns a URL reduced to its scheme and host, with "***" for the path. The
// path, query and user info of a webhook URL can hold its credential: the path of a
// Slack incoming-webhook URL is its secret. A URL that does not parse gives RedactedValue.
func RedactURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return RedactedValue
	}
	return u.Scheme + "://" + u.Host + "/***"
}

// redactErrorURL reduces the URL that a *url.Error in err names with RedactURL, and
// returns err. The error text reaches last_error and the logs, and the webhook URL can
// be a credential.
func redactErrorURL(err error) error {
	var urlErr *url.Error
	if errors.As(err, &urlErr) {
		urlErr.URL = RedactURL(urlErr.URL)
	}
	return err
}

// maxRetryAfter is the longest Retry-After a delivery waits for. A 429 asking for
// longer fails the delivery instead of leaving it pending, where replay and admin
// retry, which act on failed deliveries, cannot reach it.
const maxRetryAfter = time.Hour

// retryAfterCapSeconds is the longest wait parseRetryAfter records; a longer one is
// recorded as this. Any such wait is far beyond maxRetryAfter, so the cap changes no
// outcome; it keeps the value within int32 seconds and the time.Duration from overflowing.
const retryAfterCapSeconds = math.MaxInt32

// parseRetryAfter returns the wait a Retry-After header value asks for (RFC 9110
// §10.2.3): delta-seconds, or an HTTP-date taken relative to now. A value that is
// empty, does not parse, or names a time already passed gives 0. A wait longer than
// retryAfterCapSeconds is cut to it.
func parseRetryAfter(value string, now time.Time) time.Duration {
	value = strings.TrimSpace(value)
	if value == "" {
		return 0
	}
	if strings.Trim(value, "0123456789") == "" {
		// All digits, so the only parse error is a value out of range.
		secs, err := strconv.ParseInt(value, 10, 64)
		if err != nil || secs > retryAfterCapSeconds {
			secs = retryAfterCapSeconds
		}
		return time.Duration(secs) * time.Second
	}
	at, err := http.ParseTime(value)
	if err != nil {
		return 0
	}
	wait := at.Sub(now)
	if wait < 0 {
		return 0
	}
	return min(wait, retryAfterCapSeconds*time.Second)
}

// StatusError reports that the webhook receiver answered with a non-2xx status.
// Any other error from Send means the request failed before a response arrived.
type StatusError struct {
	StatusCode int
	// RetryAfter is the wait a 429 answer asked for in its Retry-After header, or 0.
	RetryAfter time.Duration
}

func (e *StatusError) Error() string {
	if e.retryAfterBeyondLimit() {
		return fmt.Sprintf("webhook POST: unexpected status %d; receiver asked to retry after %ds, longer than the %gh limit",
			e.StatusCode, int64(math.Ceil(e.RetryAfter.Seconds())), maxRetryAfter.Hours())
	}
	return fmt.Sprintf("webhook POST: unexpected status %d", e.StatusCode)
}

// retryAfterBeyondLimit reports whether the receiver asked for a wait longer than
// maxRetryAfter, which fails the delivery instead of retrying it.
func (e *StatusError) retryAfterBeyondLimit() bool {
	return e.RetryAfter > maxRetryAfter
}

// ErrCauseWithheld stands in for a delivery error that org members may not read.
var ErrCauseWithheld = errors.New("delivery failed; the cause is recorded for the instance operator")

// ErrorForOrg returns the error org members may read for a failed delivery.
// Only errors known to describe the org's own channel pass through: a
// receiver's answer (*StatusError) and a problem with the channel's stored
// configuration (permanentDeliveryError). Every other error, including dial
// and DNS failures that name resolved addresses, becomes ErrCauseWithheld; when
// it is the failure of one chunk of a chunked delivery, the result still names
// the chunk.
func ErrorForOrg(err error) error {
	if err == nil {
		return nil
	}
	var statusErr *StatusError
	var configErr *permanentDeliveryError
	if errors.As(err, &statusErr) || errors.As(err, &configErr) {
		return err
	}
	var chunkErr *chunkError
	if errors.As(err, &chunkErr) {
		return &chunkError{index: chunkErr.index, total: chunkErr.total, err: ErrCauseWithheld}
	}
	return ErrCauseWithheld
}
