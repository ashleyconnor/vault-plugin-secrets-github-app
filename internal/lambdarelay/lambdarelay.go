// Package lambdarelay runs the webhook relay on AWS Lambda as two functions
// joined by an SQS queue:
//
//   - The receiver sits behind a Lambda function URL. It checks the webhook
//     signature with the same webhookrelay.Handler the server uses, and queues
//     each completed run instead of revoking it.
//   - The worker reads the queue and revokes each run in Vault. A failed
//     revoke is left on the queue, so SQS retries it and finally moves it to
//     a dead-letter queue.
//
// The server relay retries in the background after answering GitHub, which a
// Lambda can't do: its process is frozen once it returns. The queue does the
// retrying instead.
package lambdarelay

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"

	"github.com/aws/aws-lambda-go/events"
	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/sqs"

	"github.com/ashleyconnor/vault-plugin-secrets-github-app/internal/webhookrelay"
)

// Message is the queued request to revoke a run.
type Message struct {
	RunID      string `json:"run_id"`
	RunAttempt int64  `json:"run_attempt"`
	Delivery   string `json:"delivery,omitempty"`
}

// SQSSender is the part of the SQS client the queue uses.
type SQSSender interface {
	SendMessage(ctx context.Context, in *sqs.SendMessageInput, opts ...func(*sqs.Options)) (*sqs.SendMessageOutput, error)
}

// SQSQueue is a webhookrelay.Queue that sends each run to an SQS queue.
type SQSQueue struct {
	Client SQSSender
	URL    string
}

func (q *SQSQueue) QueueRun(ctx context.Context, runID string, attempt int64, delivery string) error {
	body, err := json.Marshal(Message{RunID: runID, RunAttempt: attempt, Delivery: delivery})
	if err != nil {
		return err
	}
	_, err = q.Client.SendMessage(ctx, &sqs.SendMessageInput{
		QueueUrl:    aws.String(q.URL),
		MessageBody: aws.String(string(body)),
	})
	return err
}

// Receiver adapts an http.Handler to Lambda function URL events.
func Receiver(h http.Handler) func(context.Context, events.LambdaFunctionURLRequest) (events.LambdaFunctionURLResponse, error) {
	return func(ctx context.Context, ev events.LambdaFunctionURLRequest) (events.LambdaFunctionURLResponse, error) {
		body := []byte(ev.Body)
		if ev.IsBase64Encoded {
			var err error
			if body, err = base64.StdEncoding.DecodeString(ev.Body); err != nil {
				return events.LambdaFunctionURLResponse{StatusCode: http.StatusBadRequest}, nil
			}
		}
		path := ev.RawPath
		if path == "" {
			path = "/"
		}
		req, err := http.NewRequestWithContext(ctx, ev.RequestContext.HTTP.Method, path, bytes.NewReader(body))
		if err != nil {
			return events.LambdaFunctionURLResponse{StatusCode: http.StatusBadRequest}, nil
		}
		for k, v := range ev.Headers {
			req.Header.Set(k, v)
		}
		req.RemoteAddr = ev.RequestContext.HTTP.SourceIP

		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)

		headers := map[string]string{}
		for k := range rec.Header() {
			headers[k] = rec.Header().Get(k)
		}
		return events.LambdaFunctionURLResponse{
			StatusCode: rec.Code,
			Headers:    headers,
			Body:       rec.Body.String(),
		}, nil
	}
}

// Worker revokes the runs the receiver queued.
type Worker struct {
	Revoker webhookrelay.Revoker
	Log     *slog.Logger
}

// Handle revokes each message's run. It reports the messages whose revoke
// failed, so SQS retries only those (the event source mapping must enable
// ReportBatchItemFailures). A message that can't be parsed is dropped.
func (w *Worker) Handle(ctx context.Context, ev events.SQSEvent) (events.SQSEventResponse, error) {
	log := w.Log
	if log == nil {
		log = slog.Default()
	}
	var resp events.SQSEventResponse
	for _, rec := range ev.Records {
		var m Message
		if err := json.Unmarshal([]byte(rec.Body), &m); err != nil || m.RunID == "" {
			log.Error("dropping unreadable message", "message_id", rec.MessageId, "error", fmt.Sprint(err))
			continue
		}
		n, err := w.Revoker.RevokeRun(ctx, m.RunID, m.RunAttempt)
		if err != nil {
			log.Error("run revoke failed; SQS will retry", "run_id", m.RunID, "run_attempt", m.RunAttempt,
				"delivery", m.Delivery, "receive_count", rec.Attributes["ApproximateReceiveCount"], "error", err)
			resp.BatchItemFailures = append(resp.BatchItemFailures, events.SQSBatchItemFailure{ItemIdentifier: rec.MessageId})
			continue
		}
		log.Info("run revoked", "run_id", m.RunID, "run_attempt", m.RunAttempt, "revoked", n, "delivery", m.Delivery)
	}
	return resp, nil
}
