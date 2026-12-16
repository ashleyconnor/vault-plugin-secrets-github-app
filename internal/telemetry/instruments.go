package telemetry

import (
	"context"
	"strconv"
	"strings"
	"time"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"
)

// Values of the bounded attributes. Keep these sets small and fixed: every
// value is a new series in whatever stores the metrics.
const (
	// Token denial reasons.
	DeniedIssuer               = "issuer"
	DeniedUnknownRole          = "unknown_role"
	DeniedCallerNotAllowed     = "caller_not_allowed"
	DeniedRunClosed            = "run_closed"
	DeniedInstallationNotFound = "installation_not_found"
	DeniedGitHubError          = "github_error"
	DeniedInternalError        = "internal_error"

	// Revocation triggers.
	TriggerLease   = "lease"   // Vault revoked the lease
	TriggerRun     = "run"     // runs/<run_id>/revoke
	TriggerCleanup = "cleanup" // a token minted but not handed out

	// Installation lookup results.
	LookupCacheHit = "cache_hit"
	LookupFound    = "found"
	LookupNotFound = "not_found"
	LookupStale    = "stale" // a cached installation GitHub no longer knows
	LookupError    = "error"

	ResultSuccess = "success"
	ResultFailure = "failure"

	// Rate limit buckets: App JWT calls, or installation token calls.
	BucketApp          = "app"
	BucketInstallation = "installation"
)

// The instruments come from the global MeterProvider, which forwards to
// whatever provider Setup (or a test) installs later.
var (
	meter = otel.Meter(ScopeName)

	tokensIssued       = mustCounter("github_app.tokens.issued", "{token}", "GitHub installation tokens issued.")
	tokensDenied       = mustCounter("github_app.tokens.denied", "{request}", "Token requests refused, by reason.")
	tokensRevoked      = mustCounter("github_app.tokens.revoked", "{token}", "Token deletions at GitHub, by trigger and result.")
	installLookups     = mustCounter("github_app.installation.lookups", "{lookup}", "Installation lookups by account, by result.")
	jwtSignFailures    = mustCounter("github_app.jwt.sign_failures", "{failure}", "App JWTs that could not be signed (unreadable or bad private key).")
	apiDuration        metric.Float64Histogram
	rateLimitRemaining = mustGauge("github_app.ratelimit.remaining", "{request}", "GitHub API requests left in the current rate limit window.")
	rateLimitLimit     = mustGauge("github_app.ratelimit.limit", "{request}", "GitHub API rate limit for the window.")
	rateLimitReset     = mustGauge("github_app.ratelimit.reset", "s", "When the rate limit window resets, as Unix time.")

	relayDeliveries = mustCounter("github_app_relay.deliveries", "{delivery}", "Webhook deliveries received by the relay, by event and result.")
	relayRevokes    = mustCounter("github_app_relay.revokes", "{call}", "Run revoke calls the relay made to Vault, by attempt and result.")
)

func init() {
	var err error
	apiDuration, err = meter.Float64Histogram("github_app.api.request.duration",
		metric.WithUnit("s"),
		metric.WithDescription("GitHub API call latency, by endpoint and HTTP status."),
		metric.WithExplicitBucketBoundaries(0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10, 20))
	if err != nil {
		panic(err)
	}
}

func mustCounter(name, unit, desc string) metric.Int64Counter {
	c, err := meter.Int64Counter(name, metric.WithUnit(unit), metric.WithDescription(desc))
	if err != nil {
		panic(err)
	}
	return c
}

func mustGauge(name, unit, desc string) metric.Int64Gauge {
	g, err := meter.Int64Gauge(name, metric.WithUnit(unit), metric.WithDescription(desc))
	if err != nil {
		panic(err)
	}
	return g
}

type ctxKey int

const (
	mountKey ctxKey = iota
	installationKey
)

// WithMount records the secrets engine mount (such as "github-app") for
// every metric recorded under ctx.
func WithMount(ctx context.Context, mount string) context.Context {
	return context.WithValue(ctx, mountKey, strings.Trim(mount, "/"))
}

// Mount returns the mount WithMount recorded.
func Mount(ctx context.Context) string {
	m, _ := ctx.Value(mountKey).(string)
	return m
}

// WithInstallation records the installation an installation-token call
// belongs to, so its rate limit is attributed to it.
func WithInstallation(ctx context.Context, id int64) context.Context {
	if id == 0 {
		return ctx
	}
	return context.WithValue(ctx, installationKey, id)
}

func installation(ctx context.Context) int64 {
	id, _ := ctx.Value(installationKey).(int64)
	return id
}

func attrs(ctx context.Context, kv ...attribute.KeyValue) metric.MeasurementOption {
	return metric.WithAttributes(append([]attribute.KeyValue{attribute.String(AttrMount, Mount(ctx))}, kv...)...)
}

// TokenIssued counts a token handed out from role.
func TokenIssued(ctx context.Context, role string) {
	tokensIssued.Add(ctx, 1, attrs(ctx, attribute.String(AttrRole, role)))
}

// TokenDenied counts a token request refused for reason (one of Denied*).
// role is empty when the request never reached a role.
func TokenDenied(ctx context.Context, role, reason string) {
	tokensDenied.Add(ctx, 1, attrs(ctx, attribute.String(AttrRole, role), attribute.String(AttrReason, reason)))
}

// TokenRevoked counts one token deletion at GitHub.
func TokenRevoked(ctx context.Context, trigger string, err error) {
	tokensRevoked.Add(ctx, 1, attrs(ctx, attribute.String(AttrTrigger, trigger), attribute.String(AttrResult, result(err))))
}

// InstallationLookup counts an installation lookup (one of Lookup*).
func InstallationLookup(ctx context.Context, res string) {
	installLookups.Add(ctx, 1, attrs(ctx, attribute.String(AttrResult, res)))
}

// JWTSignFailure counts an App JWT that could not be signed.
func JWTSignFailure(ctx context.Context) {
	jwtSignFailures.Add(ctx, 1, attrs(ctx))
}

// APIRequest records one GitHub API call. status is the HTTP status, or 0
// when no response came back, in which case errType says why ("timeout",
// "canceled" or "transport"). Attribute names follow the OpenTelemetry HTTP
// semantic conventions.
func APIRequest(ctx context.Context, endpoint string, status int, errType string, d time.Duration) {
	kv := []attribute.KeyValue{attribute.String(AttrEndpoint, endpoint)}
	if status > 0 {
		kv = append(kv, attribute.Int("http.response.status_code", status))
		if status >= 400 {
			errType = strconv.Itoa(status)
		}
	}
	if errType != "" {
		kv = append(kv, attribute.String("error.type", errType))
	}
	apiDuration.Record(ctx, d.Seconds(), attrs(ctx, kv...))
}

// RateLimit records GitHub's X-RateLimit-* headers from a response. bucket
// is BucketApp or BucketInstallation; an installation bucket is labelled
// with the installation WithInstallation recorded, when there is one.
func RateLimit(ctx context.Context, bucket, resource string, remaining, limit, reset int64) {
	kv := []attribute.KeyValue{attribute.String(AttrBucket, bucket), attribute.String(AttrResource, resource)}
	if id := installation(ctx); id != 0 && bucket == BucketInstallation {
		kv = append(kv, attribute.String(AttrInstallationID, strconv.FormatInt(id, 10)))
	}
	o := attrs(ctx, kv...)
	rateLimitRemaining.Record(ctx, remaining, o)
	rateLimitLimit.Record(ctx, limit, o)
	if reset > 0 {
		rateLimitReset.Record(ctx, reset, o)
	}
}

// RelayDelivery counts a webhook delivery the relay answered. result is a
// short fixed word such as "revoked", "queued" or "bad_signature".
func RelayDelivery(ctx context.Context, event, res string) {
	relayDeliveries.Add(ctx, 1, attrs(ctx, attribute.String(AttrEvent, boundedEvent(event)), attribute.String(AttrResult, res)))
}

// RelayRevoke counts a revoke call the relay made to Vault. attempt is
// "first" or "retry".
func RelayRevoke(ctx context.Context, attempt string, err error) {
	relayRevokes.Add(ctx, 1, attrs(ctx, attribute.String(AttrAttempt, attempt), attribute.String(AttrResult, result(err))))
}

// RegisterRelayRetrying reports how many failed revokes are waiting to be
// retried, read from fn at each collection.
func RegisterRelayRetrying(mount string, fn func() int64) error {
	_, err := meter.Int64ObservableGauge("github_app_relay.retry_queue",
		metric.WithUnit("{run}"),
		metric.WithDescription("Failed run revokes waiting for a background retry."),
		metric.WithInt64Callback(func(_ context.Context, o metric.Int64Observer) error {
			o.Observe(fn(), metric.WithAttributes(attribute.String(AttrMount, strings.Trim(mount, "/"))))
			return nil
		}))
	return err
}

// boundedEvent keeps the event attribute to the few events the relay knows,
// since the header is set by whoever sends the request.
func boundedEvent(e string) string {
	switch e {
	case "workflow_run", "ping":
		return e
	case "":
		return "none"
	}
	return "other"
}

func result(err error) string {
	if err != nil {
		return ResultFailure
	}
	return ResultSuccess
}
