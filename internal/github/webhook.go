package github

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
)

// Webhook header names. The webhook relay (internal/webhookrelay) reads them;
// the plugin never sees webhooks, since an external plugin gets no raw body
// to check the signature against.
const (
	HeaderSignature = "X-Hub-Signature-256"
	HeaderEvent     = "X-GitHub-Event"
	HeaderDelivery  = "X-GitHub-Delivery"
)

// ErrBadSignature means the webhook body was not signed with the shared secret.
var ErrBadSignature = errors.New("webhook signature does not match")

// VerifySignature checks GitHub's X-Hub-Signature-256 header ("sha256=<hex>")
// against an HMAC-SHA256 of the raw body. The comparison is constant time.
func VerifySignature(secret, body []byte, header string) error {
	if len(secret) == 0 {
		return errors.New("no webhook secret configured")
	}
	hexSig, ok := strings.CutPrefix(header, "sha256=")
	if !ok {
		return ErrBadSignature
	}
	got, err := hex.DecodeString(hexSig)
	if err != nil {
		return ErrBadSignature
	}
	mac := hmac.New(sha256.New, secret)
	mac.Write(body)
	if !hmac.Equal(got, mac.Sum(nil)) {
		return ErrBadSignature
	}
	return nil
}

// Sign returns the X-Hub-Signature-256 value GitHub would send for body.
func Sign(secret, body []byte) string {
	mac := hmac.New(sha256.New, secret)
	mac.Write(body)
	return "sha256=" + hex.EncodeToString(mac.Sum(nil))
}

// WorkflowRunEvent is the part of a workflow_run webhook payload the plugin uses.
type WorkflowRunEvent struct {
	Action      string `json:"action"`
	WorkflowRun struct {
		ID         int64  `json:"id"`
		RunAttempt int64  `json:"run_attempt"`
		Status     string `json:"status"`
		Conclusion string `json:"conclusion"`
	} `json:"workflow_run"`
	Repository struct {
		ID       int64  `json:"id"`
		FullName string `json:"full_name"`
	} `json:"repository"`
}

// ParseWorkflowRun decodes a workflow_run payload.
func ParseWorkflowRun(body []byte) (*WorkflowRunEvent, error) {
	ev := &WorkflowRunEvent{}
	if err := json.Unmarshal(body, ev); err != nil {
		return nil, err
	}
	if ev.WorkflowRun.ID == 0 {
		return nil, errors.New("workflow_run payload has no workflow_run.id")
	}
	return ev, nil
}
