// Package webhookrelay receives GitHub's workflow_run webhook and asks Vault
// to revoke every token issued to a run once it completes. It backstops jobs
// that die before their post-step revokes the lease.
//
// It runs outside Vault because an external Vault plugin never sees the raw
// request body: the plugin gRPC request carries parsed data only, so the
// plugin cannot check GitHub's HMAC (X-Hub-Signature-256), which covers the
// exact bytes sent. The relay checks the HMAC, then calls
// <mount>/runs/<run_id>/revoke with the event's run_attempt and a Vault token
// that should be allowed to do nothing else:
//
//	path "github-app/runs/+/revoke" { capabilities = ["update"] }
//
// GitHub does not redeliver a failed webhook on its own, so the relay retries
// a failed revoke itself, in the background, with backoff.
package webhookrelay

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	vault "github.com/hashicorp/vault/api"

	"github.com/ashleyconnor/vault-plugin-secrets-github-app/internal/github"
	"github.com/ashleyconnor/vault-plugin-secrets-github-app/internal/telemetry"
)

// maxBody caps what is read before the signature is checked. workflow_run
// payloads are tens of KB.
const maxBody = 1 << 20

// Defaults for the Handler's limits.
const (
	defaultMaxInFlight = 32
	defaultMaxRetrying = 256
	defaultDedupeTTL   = 24 * time.Hour
	maxDedupeEntries   = 50000
)

// DefaultRetryBackoff is the wait before each background retry of a failed
// revoke: about 20 minutes in all, well inside a token's hour.
var DefaultRetryBackoff = []time.Duration{10 * time.Second, time.Minute, 4 * time.Minute, 15 * time.Minute}

// Revoker revokes a run's tokens. The production one writes to Vault.
// attempt is the workflow_run's run_attempt: attempts up to it are revoked
// and closed, so a re-run is unaffected. 0 means every attempt.
type Revoker interface {
	RevokeRun(ctx context.Context, runID string, attempt int64) (revoked int, err error)
}

// Queue hands a completed run to something else to revoke, such as an SQS
// queue read by another function. QueueRun must be safe to call more than
// once for the same run: the revoke it leads to is idempotent.
type Queue interface {
	QueueRun(ctx context.Context, runID string, attempt int64, delivery string) error
}

// Handler is the webhook endpoint. The zero value of every limit means its default.
type Handler struct {
	Secret  []byte
	Revoker Revoker
	// Queue, when set, replaces Revoker: a completed run is queued, not
	// revoked here, and nothing is retried in the background. A failed
	// QueueRun is answered 502, so GitHub shows the delivery as failed and it
	// can be redelivered by hand. Use it where the process can't outlive the
	// request, such as AWS Lambda.
	Queue Queue
	Log   *slog.Logger
	// Mount is the secrets engine mount, used only to label metrics.
	Mount string
	// Timeout bounds each Vault call; GitHub gives up on a delivery after 10s.
	Timeout time.Duration
	// MaxInFlight bounds deliveries handled at once; more get 503.
	MaxInFlight int
	// RetryBackoff is the wait before each background retry of a failed revoke.
	RetryBackoff []time.Duration
	// MaxRetrying bounds revokes waiting to be retried; past it a failure is
	// answered 502 so GitHub shows the delivery as failed.
	MaxRetrying int
	// DedupeTTL is how long a handled delivery ID is remembered, so a
	// redelivery or replay is not acted on twice.
	DedupeTTL time.Duration

	once     sync.Once
	inFlight chan struct{}
	retrying chan struct{}
	mu       sync.Mutex
	seen     map[string]time.Time
	wg       sync.WaitGroup
	// after is time.After, replaceable in tests.
	after func(time.Duration) <-chan time.Time
}

func (h *Handler) init() {
	h.once.Do(func() {
		n := h.MaxInFlight
		if n <= 0 {
			n = defaultMaxInFlight
		}
		h.inFlight = make(chan struct{}, n)
		r := h.MaxRetrying
		if r <= 0 {
			r = defaultMaxRetrying
		}
		h.retrying = make(chan struct{}, r)
		if h.RetryBackoff == nil {
			h.RetryBackoff = DefaultRetryBackoff
		}
		if h.DedupeTTL <= 0 {
			h.DedupeTTL = defaultDedupeTTL
		}
		if h.after == nil {
			h.after = time.After
		}
		h.seen = map[string]time.Time{}
		if err := telemetry.RegisterRelayRetrying(h.Mount, func() int64 { return int64(len(h.retrying)) }); err != nil {
			h.log().Warn("could not register the retry queue metric", "error", err)
		}
	})
}

// count records how a delivery was answered.
func (h *Handler) count(ctx context.Context, event, result string) {
	telemetry.RelayDelivery(telemetry.WithMount(ctx, h.Mount), event, result)
}

func (h *Handler) log() *slog.Logger {
	if h.Log != nil {
		return h.Log
	}
	return slog.Default()
}

// Wait blocks until background retries have finished (for tests and shutdown).
func (h *Handler) Wait() { h.wg.Wait() }

func reply(w http.ResponseWriter, status int, v map[string]any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// handled reports whether a delivery ID was already acted on.
func (h *Handler) handled(delivery string) bool {
	if delivery == "" {
		return false
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	t, ok := h.seen[delivery]
	return ok && time.Since(t) < h.DedupeTTL
}

func (h *Handler) markHandled(delivery string) {
	if delivery == "" {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	now := time.Now()
	if len(h.seen) >= maxDedupeEntries {
		for k, t := range h.seen {
			if now.Sub(t) >= h.DedupeTTL {
				delete(h.seen, k)
			}
		}
		if len(h.seen) >= maxDedupeEntries {
			// Still full of live entries: forget them rather than grow.
			// A replayed delivery then costs one idempotent revoke.
			h.seen = map[string]time.Time{}
		}
	}
	h.seen[delivery] = now
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h.init()
	if r.Method != http.MethodPost {
		reply(w, http.StatusMethodNotAllowed, map[string]any{"error": "POST only"})
		return
	}
	ctx := r.Context()
	event := r.Header.Get(github.HeaderEvent)
	select {
	case h.inFlight <- struct{}{}:
		defer func() { <-h.inFlight }()
	default:
		h.count(ctx, event, "busy")
		reply(w, http.StatusServiceUnavailable, map[string]any{"error": "busy"})
		return
	}

	delivery := r.Header.Get(github.HeaderDelivery)
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBody))
	if err != nil {
		var tooBig *http.MaxBytesError
		if errors.As(err, &tooBig) {
			h.count(ctx, event, "too_large")
			reply(w, http.StatusRequestEntityTooLarge, map[string]any{"error": "body too large"})
			return
		}
		h.count(ctx, event, "bad_request")
		reply(w, http.StatusBadRequest, map[string]any{"error": "unreadable body"})
		return
	}
	if err := github.VerifySignature(h.Secret, body, r.Header.Get(github.HeaderSignature)); err != nil {
		h.log().Warn("rejected webhook delivery", "delivery", delivery, "error", err)
		h.count(ctx, event, "bad_signature")
		reply(w, http.StatusForbidden, map[string]any{"error": "bad signature"})
		return
	}

	switch event {
	case "ping":
		h.count(ctx, event, "ignored")
		reply(w, http.StatusOK, map[string]any{"event": event})
		return
	case "workflow_run":
	default:
		h.count(ctx, event, "ignored")
		reply(w, http.StatusAccepted, map[string]any{"event": event, "ignored": true})
		return
	}
	ev, err := github.ParseWorkflowRun(body)
	if err != nil {
		h.count(ctx, event, "bad_request")
		reply(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	if ev.Action != "completed" {
		h.count(ctx, event, "ignored")
		reply(w, http.StatusAccepted, map[string]any{"event": event, "action": ev.Action, "ignored": true})
		return
	}
	if h.handled(delivery) {
		h.count(ctx, event, "duplicate")
		reply(w, http.StatusOK, map[string]any{"delivery": delivery, "duplicate": true})
		return
	}

	runID := strconv.FormatInt(ev.WorkflowRun.ID, 10)
	attempt := ev.WorkflowRun.RunAttempt
	if h.Queue != nil {
		h.queue(r.Context(), w, ev, runID, attempt, delivery)
		return
	}
	n, err := h.revoke(r.Context(), runID, attempt)
	telemetry.RelayRevoke(telemetry.WithMount(ctx, h.Mount), "first", err)
	if err == nil {
		h.count(ctx, event, "revoked")
		h.markHandled(delivery)
		h.log().Info("run revoked", "run_id", runID, "run_attempt", attempt, "repository", ev.Repository.FullName,
			"conclusion", ev.WorkflowRun.Conclusion, "revoked", n, "delivery", delivery)
		reply(w, http.StatusOK, map[string]any{"run_id": runID, "run_attempt": attempt, "revoked": n})
		return
	}

	h.log().Error("run revoke failed", "run_id", runID, "run_attempt", attempt, "delivery", delivery, "error", err)
	select {
	case h.retrying <- struct{}{}:
	default:
		// 502 marks the delivery failed in GitHub, so it can be redelivered by hand.
		h.count(ctx, event, "retry_queue_full")
		reply(w, http.StatusBadGateway, map[string]any{"run_id": runID, "error": "revoke failed and the retry queue is full"})
		return
	}
	// Remember the delivery now, so a redelivery does not start a second retry.
	h.markHandled(delivery)
	h.wg.Add(1)
	go h.retry(runID, attempt, delivery)
	h.count(ctx, event, "retrying")
	reply(w, http.StatusAccepted, map[string]any{"run_id": runID, "run_attempt": attempt, "error": "revoke failed; retrying in the background"})
}

func (h *Handler) queue(ctx context.Context, w http.ResponseWriter, ev *github.WorkflowRunEvent, runID string, attempt int64, delivery string) {
	if h.Timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, h.Timeout)
		defer cancel()
	}
	if err := h.Queue.QueueRun(ctx, runID, attempt, delivery); err != nil {
		h.log().Error("run queue failed", "run_id", runID, "run_attempt", attempt, "delivery", delivery, "error", err)
		h.count(ctx, "workflow_run", "queue_failed")
		reply(w, http.StatusBadGateway, map[string]any{"run_id": runID, "error": "could not queue the revoke"})
		return
	}
	h.markHandled(delivery)
	h.count(ctx, "workflow_run", "queued")
	h.log().Info("run queued for revoke", "run_id", runID, "run_attempt", attempt, "repository", ev.Repository.FullName,
		"conclusion", ev.WorkflowRun.Conclusion, "delivery", delivery)
	reply(w, http.StatusAccepted, map[string]any{"run_id": runID, "run_attempt": attempt, "queued": true})
}

func (h *Handler) revoke(ctx context.Context, runID string, attempt int64) (int, error) {
	if h.Timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, h.Timeout)
		defer cancel()
	}
	return h.Revoker.RevokeRun(ctx, runID, attempt)
}

func (h *Handler) retry(runID string, attempt int64, delivery string) {
	defer h.wg.Done()
	defer func() { <-h.retrying }()
	for i, wait := range h.RetryBackoff {
		<-h.after(wait)
		n, err := h.revoke(context.Background(), runID, attempt)
		telemetry.RelayRevoke(telemetry.WithMount(context.Background(), h.Mount), "retry", err)
		if err == nil {
			h.log().Info("run revoked on retry", "run_id", runID, "run_attempt", attempt, "retry", i+1, "revoked", n, "delivery", delivery)
			return
		}
		h.log().Warn("run revoke retry failed", "run_id", runID, "run_attempt", attempt, "retry", i+1, "error", err)
	}
	// Forget the delivery, so redelivering it from GitHub tries again.
	h.mu.Lock()
	delete(h.seen, delivery)
	h.mu.Unlock()
	h.log().Error("run revoke gave up: redeliver the webhook, or revoke by hand with vault write <mount>/runs/<run_id>/revoke",
		"run_id", runID, "run_attempt", attempt, "delivery", delivery)
}

// VaultRevoker calls <Mount>/runs/<run_id>/revoke.
type VaultRevoker struct {
	Mount  string
	Client *vault.Client
}

func (v *VaultRevoker) RevokeRun(ctx context.Context, runID string, attempt int64) (int, error) {
	var data map[string]any
	if attempt > 0 {
		data = map[string]any{"run_attempt": attempt}
	}
	s, err := v.Client.Logical().WriteWithContext(ctx, strings.Trim(v.Mount, "/")+"/runs/"+runID+"/revoke", data)
	if err != nil || s == nil {
		return 0, err
	}
	switch n := s.Data["revoked"].(type) {
	case json.Number:
		i, _ := n.Int64()
		return int(i), nil
	case float64:
		return int(n), nil
	}
	return 0, nil
}
