package lambdarelay

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"testing"

	"github.com/aws/aws-lambda-go/events"
	"github.com/aws/aws-sdk-go-v2/service/sqs"

	"github.com/ashleyconnor/vault-plugin-secrets-github-app/internal/github"
	"github.com/ashleyconnor/vault-plugin-secrets-github-app/internal/webhookrelay"
)

type fakeSQS struct {
	sent []Message
	err  error
}

func (f *fakeSQS) SendMessage(_ context.Context, in *sqs.SendMessageInput, _ ...func(*sqs.Options)) (*sqs.SendMessageOutput, error) {
	if f.err != nil {
		return nil, f.err
	}
	var m Message
	if err := json.Unmarshal([]byte(*in.MessageBody), &m); err != nil {
		return nil, err
	}
	f.sent = append(f.sent, m)
	return &sqs.SendMessageOutput{}, nil
}

func urlEvent(secret string, body []byte, b64 bool) events.LambdaFunctionURLRequest {
	ev := events.LambdaFunctionURLRequest{
		RawPath: "/webhook",
		Headers: map[string]string{
			"x-github-event":      "workflow_run",
			"x-github-delivery":   "d1",
			"x-hub-signature-256": github.Sign([]byte(secret), body),
			"content-type":        "application/json",
		},
		Body: string(body),
	}
	ev.RequestContext.HTTP.Method = http.MethodPost
	if b64 {
		ev.Body = base64.StdEncoding.EncodeToString(body)
		ev.IsBase64Encoded = true
	}
	return ev
}

func TestReceiver(t *testing.T) {
	q := &fakeSQS{}
	mux := http.NewServeMux()
	mux.Handle("/webhook", &webhookrelay.Handler{Secret: []byte("s3cret"), Queue: &SQSQueue{Client: q, URL: "https://sqs/q"}})
	fn := Receiver(mux)
	body := []byte(`{"action":"completed","workflow_run":{"id":4242,"run_attempt":2}}`)

	resp, _ := fn(context.Background(), urlEvent("wrong", body, false))
	if resp.StatusCode != http.StatusForbidden || len(q.sent) != 0 {
		t.Fatalf("bad signature: HTTP %d sent=%v", resp.StatusCode, q.sent)
	}
	resp, _ = fn(context.Background(), urlEvent("s3cret", body, true))
	if resp.StatusCode != http.StatusAccepted || len(q.sent) != 1 || q.sent[0] != (Message{"4242", 2, "d1"}) {
		t.Fatalf("queued: HTTP %d %s sent=%v", resp.StatusCode, resp.Body, q.sent)
	}
	if resp.Headers["Content-Type"] != "application/json" {
		t.Errorf("headers = %v", resp.Headers)
	}
	other := urlEvent("s3cret", body, false)
	other.RawPath = "/healthz"
	if resp, _ := fn(context.Background(), other); resp.StatusCode != http.StatusNotFound {
		t.Errorf("other path: HTTP %d, want 404", resp.StatusCode)
	}
}

type fakeRevoker struct {
	fail map[string]bool
	runs []string
}

func (f *fakeRevoker) RevokeRun(_ context.Context, runID string, _ int64) (int, error) {
	f.runs = append(f.runs, runID)
	if f.fail[runID] {
		return 0, errors.New("vault down")
	}
	return 1, nil
}

func TestWorker(t *testing.T) {
	rev := &fakeRevoker{fail: map[string]bool{"2": true}}
	w := &Worker{Revoker: rev}
	resp, err := w.Handle(context.Background(), events.SQSEvent{Records: []events.SQSMessage{
		{MessageId: "m1", Body: `{"run_id":"1","run_attempt":1}`},
		{MessageId: "m2", Body: `{"run_id":"2","run_attempt":1}`},
		{MessageId: "m3", Body: `not json`},
	}})
	if err != nil {
		t.Fatal(err)
	}
	if len(rev.runs) != 2 {
		t.Errorf("revoked %v, want runs 1 and 2", rev.runs)
	}
	if len(resp.BatchItemFailures) != 1 || resp.BatchItemFailures[0].ItemIdentifier != "m2" {
		t.Errorf("failures = %v, want only m2", resp.BatchItemFailures)
	}
}
