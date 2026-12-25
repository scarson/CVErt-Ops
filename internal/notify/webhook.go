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
	"log/slog"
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
	Format                 string            // one of the WebhookFormat constants; ChannelWebhookConfig never leaves it empty
}

// ChannelWebhookConfig builds the WebhookConfig for a webhook channel from its stored
// config JSON ({"url": ..., "custom_headers": {...}, "format": ...}), decoded by ParseWebhookSettings,
// and its signing secrets, decrypted with the keys from keys on every call. Delivery
// and the channel test endpoint both use it so a test sends exactly what a delivery
// would. Config the parser or CheckWebhookSettings refuses is returned as an error
// that starts "parse webhook config: ". A config with no format is given
// WebhookFormatJSON. A webhook channel in any format is signed: a channel
// with no primary secret gives ErrSigningSecretMissing, and a primary neither key
// decrypts gives ErrSigningSecretUndecryptable, both unwrapped so callers can show
// the text as it is. A secondary neither key decrypts is dropped and the channel
// signs with the primary alone. A decryption failure is logged to log with the
// channel ID, the slot and the cause, never a key or a secret.
func ChannelWebhookConfig(ch *store.NotificationChannelForDeliveryRow, keys EncryptionKeys, log *slog.Logger) (WebhookConfig, error) {
	settings, err := ParseWebhookSettings(ch.Config)
	if err != nil {
		return WebhookConfig{}, fmt.Errorf("parse webhook config: %w", err)
	}
	if err := CheckWebhookSettings(settings); err != nil {
		return WebhookConfig{}, fmt.Errorf("parse webhook config: %w", err)
	}
	format := settings.Format
	if format == "" {
		format = WebhookFormatJSON
	}
	if ch.SigningSecretEnc == nil {
		return WebhookConfig{}, ErrSigningSecretMissing
	}
	current, previous := keys()
	secret, err := decryptSigningSecret(current, previous, ch.ID, ch.SigningSecretEnc)
	if err != nil {
		log.Warn("webhook signing secret cannot be decrypted; channel refused",
			"channel_id", ch.ID, "slot", "primary", "error", err)
		return WebhookConfig{}, ErrSigningSecretUndecryptable
	}
	// The primary decides whether the channel can sign. A secondary no key decrypts
	// is left out: after a key is lost, rotating the secret moves the unreadable
	// primary into the secondary slot, and the channel must sign again.
	var secondary string
	if ch.SigningSecretSecondaryEnc != nil {
		secondary, err = decryptSigningSecret(current, previous, ch.ID, ch.SigningSecretSecondaryEnc)
		if err != nil {
			log.Warn("webhook signing secret cannot be decrypted; signing with the primary alone",
				"channel_id", ch.ID, "slot", "secondary", "error", err)
		}
	}
	return WebhookConfig{
		URL:                    settings.URL,
		SigningSecret:          secret,
		SigningSecretSecondary: secondary,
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
		return fmt.Errorf("build webhook request: %w", redactErrorURL(err, cfg.URL))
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
		return fmt.Errorf("webhook POST: %w", redactErrorURL(err, cfg.URL))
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

// errMalformedRedirectLocation stands in for Go's error for a 3xx answer whose Location
// does not parse.
var errMalformedRedirectLocation = errors.New("receiver answered a redirect with a malformed Location header")

// malformedLocationText is in the text of Go's client error for a 3xx answer whose
// Location does not parse (net/http client.go, Go 1.27); the error quotes the Location.
const malformedLocationText = "failed to parse Location header"

// redactErrorURL reduces the URL that a *url.Error in err names with RedactURL, and
// removes the credential-bearing parts of webhookURL from the text of the error it
// wraps; it returns err. The error text reaches last_error and the logs, and the
// webhook URL can be a credential. The wrapped error can repeat it: Go's client quotes
// a 3xx answer's Location that does not parse, and a receiver can echo the request's
// path there, in forms no scrub of the URL's parts can catch (a relative reference has
// no leading slash). That error is therefore replaced whole by
// errMalformedRedirectLocation. Any other wrapped error is replaced only when its text
// changes, so a timeout or other typed cause is kept otherwise.
func redactErrorURL(err error, webhookURL string) error {
	var urlErr *url.Error
	if !errors.As(err, &urlErr) {
		return err
	}
	urlErr.URL = RedactURL(urlErr.URL)
	if urlErr.Err != nil {
		text := urlErr.Err.Error()
		if strings.Contains(text, malformedLocationText) {
			urlErr.Err = errMalformedRedirectLocation
		} else if redacted := redactURLParts(text, webhookURL); redacted != text {
			urlErr.Err = errors.New(redacted)
		}
	}
	return err
}

// redactURLParts replaces, in text, rawURL whole and without its scheme by the form
// RedactURL gives, and its path (as written and escaped), query and user info by
// "***". A path of "/" is left alone. A URL that does not parse is replaced only whole.
func redactURLParts(text, rawURL string) string {
	if rawURL == "" {
		return text
	}
	masked := RedactURL(rawURL)
	u, err := url.Parse(rawURL)
	if err != nil {
		return strings.ReplaceAll(text, rawURL, masked)
	}
	// strings.Replacer tries the old strings in argument order at each position, so
	// the longer forms are listed first.
	pairs := []string{rawURL, masked}
	if rest, ok := strings.CutPrefix(rawURL, u.Scheme+"://"); ok && u.Scheme != "" {
		pairs = append(pairs, "//"+rest, "//"+u.Host+"/***", rest, u.Host+"/***")
	}
	for _, part := range []string{u.User.String(), u.RawQuery} {
		if part != "" {
			pairs = append(pairs, part, "***")
		}
	}
	for _, path := range []string{u.EscapedPath(), u.Path} {
		if len(path) > 1 {
			pairs = append(pairs, path, "/***")
		}
	}
	return strings.NewReplacer(pairs...).Replace(text)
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
// receiver's answer (*StatusError), a problem with the channel's stored
// configuration (permanentDeliveryError) and an instance with no mail server. Of an email
// that did not reach everyone (*recipientsError) the result names the recipients, which
// the org entered itself, and nothing the mail server answered. Every other error, including dial
// and DNS failures that name resolved addresses, becomes ErrCauseWithheld; when
// it is the failure of one chunk of a chunked delivery, the result still names
// the chunk.
func ErrorForOrg(err error) error {
	if err == nil {
		return nil
	}
	if recipientsErr, ok := errors.AsType[*recipientsError](err); ok {
		if recipientsErr.concernsRecipients() {
			return errors.New(recipientsErr.summary())
		}
		return ErrorForOrg(recipientsErr.err)
	}
	var statusErr *StatusError
	var configErr *permanentDeliveryError
	if errors.As(err, &statusErr) || errors.As(err, &configErr) || errors.Is(err, ErrNoMailServer) {
		return err
	}
	var chunkErr *chunkError
	if errors.As(err, &chunkErr) {
		return &chunkError{index: chunkErr.index, total: chunkErr.total, err: ErrCauseWithheld}
	}
	return ErrCauseWithheld
}
