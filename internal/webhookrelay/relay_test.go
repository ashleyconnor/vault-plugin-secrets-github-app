package webhookrelay

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ashleyconnor/vault-plugin-secrets-github-app/internal/github"
)

type revokeCall struct {
	run     string
	attempt int64
}

type fakeRevoker struct {
	mu    sync.Mutex
	calls []revokeCall
	// fails is how many calls fail before one succeeds; -1 fails forever.
	fails   int
	block   chan struct{}
	started chan struct{}
}

func (f *fakeRevoker) RevokeRun(_ context.Context, runID string, attempt int64) (int, error) {
	if f.started != nil {
		f.started <- struct{}{}
	}
	if f.block != nil {
		<-f.block
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, revokeCall{runID, attempt})
	if f.fails != 0 {
		if f.fails > 0 {
			f.fails--
		}
		return 0, errors.New("vault down")
	}
	return 2, nil
}

func (f *fakeRevoker) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.calls)
}

// noWait makes background retries run at once.
func noWait(time.Duration) <-chan time.Time {
	c := make(chan time.Time, 1)
	c <- time.Now()
	return c
}

func deliverID(h http.Handler, secret, event, delivery string, body []byte) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, "/webhook", bytes.NewReader(body))
	req.Header.Set(github.HeaderEvent, event)
	if delivery != "" {
		req.Header.Set(github.HeaderDelivery, delivery)
	}
	if secret != "" {
		req.Header.Set(github.HeaderSignature, github.Sign([]byte(secret), body))
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func deliver(h http.Handler, secret, event string, body []byte) *httptest.ResponseRecorder {
	return deliverID(h, secret, event, "", body)
}

func TestRelay(t *testing.T) {
	rev := &fakeRevoker{}
	h := &Handler{Secret: []byte("s3cret"), Revoker: rev}
	completed := []byte(`{"action":"completed","workflow_run":{"id":4242,"run_attempt":2}}`)

	for _, secret := range []string{"wrong", ""} {
		if rec := deliver(h, secret, "workflow_run", completed); rec.Code != http.StatusForbidden {
			t.Errorf("signature %q: HTTP %d, want 403", secret, rec.Code)
		}
	}
	if rev.count() != 0 {
		t.Fatal("an unsigned delivery must not revoke")
	}
	if rec := deliver(h, "s3cret", "ping", []byte(`{}`)); rec.Code != http.StatusOK {
		t.Errorf("ping: HTTP %d", rec.Code)
	}
	if rec := deliver(h, "s3cret", "push", []byte(`{}`)); rec.Code != http.StatusAccepted {
		t.Errorf("other events should be accepted and ignored: HTTP %d", rec.Code)
	}
	if rec := deliver(h, "s3cret", "workflow_run", []byte(`{"action":"requested","workflow_run":{"id":4242}}`)); rec.Code != http.StatusAccepted || rev.count() != 0 {
		t.Errorf("a run that has not completed should be ignored: HTTP %d", rec.Code)
	}
	rec := deliver(h, "s3cret", "workflow_run", completed)
	if rec.Code != http.StatusOK || rev.count() != 1 || rev.calls[0] != (revokeCall{"4242", 2}) {
		t.Fatalf("completed: HTTP %d %s calls=%v", rec.Code, rec.Body, rev.calls)
	}
}

func TestRelayRefusesWithoutSecret(t *testing.T) {
	h := &Handler{Revoker: &fakeRevoker{}}
	if rec := deliver(h, "", "workflow_run", []byte(`{}`)); rec.Code != http.StatusForbidden {
		t.Errorf("no secret configured: HTTP %d, want 403", rec.Code)
	}
}

// GitHub does not redeliver failed webhooks by itself, so the relay retries.
func TestRelayRetriesFailedRevoke(t *testing.T) {
	rev := &fakeRevoker{fails: 2}
	h := &Handler{Secret: []byte("s"), Revoker: rev, RetryBackoff: []time.Duration{1, 1, 1}, after: noWait}
	body := []byte(`{"action":"completed","workflow_run":{"id":7,"run_attempt":1}}`)
	rec := deliverID(h, "s", "workflow_run", "d-1", body)
	if rec.Code != http.StatusAccepted || !strings.Contains(rec.Body.String(), "retrying") {
		t.Fatalf("a failed revoke should be queued for retry: HTTP %d %s", rec.Code, rec.Body)
	}
	h.Wait()
	if rev.count() != 3 {
		t.Fatalf("want 1 try + 2 retries, got %d calls", rev.count())
	}
	// A redelivery while (or after) it is handled is not acted on twice.
	if rec := deliverID(h, "s", "workflow_run", "d-1", body); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "duplicate") {
		t.Fatalf("redelivery: HTTP %d %s", rec.Code, rec.Body)
	}
	if rev.count() != 3 {
		t.Fatal("a duplicate delivery must not revoke again")
	}
}

func TestRelayGivesUpAndForgetsDelivery(t *testing.T) {
	rev := &fakeRevoker{fails: -1}
	h := &Handler{Secret: []byte("s"), Revoker: rev, RetryBackoff: []time.Duration{1}, after: noWait}
	body := []byte(`{"action":"completed","workflow_run":{"id":7,"run_attempt":1}}`)
	deliverID(h, "s", "workflow_run", "d-2", body)
	h.Wait()
	// After giving up, a manual redelivery from GitHub tries again.
	rev.mu.Lock()
	rev.fails = 0
	rev.mu.Unlock()
	if rec := deliverID(h, "s", "workflow_run", "d-2", body); rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), "duplicate") {
		t.Fatalf("redelivery after giving up should revoke: HTTP %d %s", rec.Code, rec.Body)
	}
}

func TestRelayRetryQueueFull(t *testing.T) {
	rev := &fakeRevoker{fails: -1}
	block := make(chan time.Time)
	h := &Handler{Secret: []byte("s"), Revoker: rev, RetryBackoff: []time.Duration{1}, MaxRetrying: 1,
		after: func(time.Duration) <-chan time.Time { return block }}
	body := []byte(`{"action":"completed","workflow_run":{"id":7,"run_attempt":1}}`)
	if rec := deliverID(h, "s", "workflow_run", "a", body); rec.Code != http.StatusAccepted {
		t.Fatalf("first failure should queue: HTTP %d", rec.Code)
	}
	if rec := deliverID(h, "s", "workflow_run", "b", body); rec.Code != http.StatusBadGateway {
		t.Fatalf("with the queue full a failure should be 502: HTTP %d", rec.Code)
	}
	close(block)
	h.Wait()
}

// Unauthenticated callers can make the relay read at most maxBody bytes, and
// only MaxInFlight deliveries are handled at once.
func TestRelayLimits(t *testing.T) {
	h := &Handler{Secret: []byte("s"), Revoker: &fakeRevoker{}}
	big := bytes.Repeat([]byte("a"), maxBody+1)
	if rec := deliver(h, "s", "workflow_run", big); rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized body: HTTP %d, want 413", rec.Code)
	}

	rev := &fakeRevoker{block: make(chan struct{}), started: make(chan struct{}, 1)}
	h2 := &Handler{Secret: []byte("s"), Revoker: rev, MaxInFlight: 1}
	body := []byte(`{"action":"completed","workflow_run":{"id":7,"run_attempt":1}}`)
	done := make(chan int)
	go func() { done <- deliver(h2, "s", "workflow_run", body).Code }()
	<-rev.started // the first delivery holds the only slot
	if rec := deliver(h2, "s", "workflow_run", body); rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("over MaxInFlight: HTTP %d, want 503", rec.Code)
	}
	close(rev.block)
	if code := <-done; code != http.StatusOK {
		t.Fatalf("first delivery: HTTP %d", code)
	}
}

type fakeQueue struct {
	mu    sync.Mutex
	runs  []revokeCall
	fails bool
}

func (q *fakeQueue) QueueRun(_ context.Context, runID string, attempt int64, _ string) error {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.fails {
		return errors.New("queue down")
	}
	q.runs = append(q.runs, revokeCall{runID, attempt})
	return nil
}

func TestRelayQueue(t *testing.T) {
	rev := &fakeRevoker{}
	q := &fakeQueue{fails: true}
	h := &Handler{Secret: []byte("s3cret"), Revoker: rev, Queue: q}
	completed := []byte(`{"action":"completed","workflow_run":{"id":4242,"run_attempt":2}}`)

	if rec := deliver(h, "wrong", "workflow_run", completed); rec.Code != http.StatusForbidden {
		t.Fatalf("bad signature: HTTP %d, want 403", rec.Code)
	}
	// A failed queue is answered 502 and not retried here, so GitHub shows it.
	if rec := deliverID(h, "s3cret", "workflow_run", "d1", completed); rec.Code != http.StatusBadGateway {
		t.Fatalf("queue down: HTTP %d %s, want 502", rec.Code, rec.Body)
	}
	h.Wait()
	q.fails = false
	// The failed delivery was not remembered, so a redelivery is queued.
	rec := deliverID(h, "s3cret", "workflow_run", "d1", completed)
	if rec.Code != http.StatusAccepted || len(q.runs) != 1 || q.runs[0] != (revokeCall{"4242", 2}) {
		t.Fatalf("queued: HTTP %d %s runs=%v", rec.Code, rec.Body, q.runs)
	}
	if rec := deliverID(h, "s3cret", "workflow_run", "d1", completed); rec.Code != http.StatusOK || len(q.runs) != 1 {
		t.Fatalf("duplicate: HTTP %d runs=%v", rec.Code, q.runs)
	}
	if rev.count() != 0 {
		t.Fatal("with a Queue the handler must not revoke itself")
	}
}
