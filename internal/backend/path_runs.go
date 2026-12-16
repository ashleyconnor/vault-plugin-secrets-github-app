package backend

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"sort"
	"strings"
	"time"

	"github.com/hashicorp/vault/sdk/framework"
	"github.com/hashicorp/vault/sdk/logical"

	"github.com/ashleyconnor/vault-plugin-secrets-github-app/internal/telemetry"
)

// The run index maps a GitHub Actions run_id to the tokens issued to it:
//
//	run/<run_id>/<sha256(token)[:32]> -> runEntry
//
// Vault assigns a lease ID only after the plugin returns, so the index cannot
// hold lease IDs. It holds what revocation needs instead (the token and base
// URL, as the lease does) and is seal-wrapped. Revoking a run deletes the
// tokens at GitHub directly; when Vault later revokes the leases, GitHub
// answers 401, which the lease revoke treats as success.
//
// Revoking a run also closes it, up to an attempt:
//
//	run-closed/<run_id> -> runClosure
//
// A closed run's Vault tokens can no longer mint (see checkRunOpen). Closure
// is per attempt because a re-run keeps the run_id: when attempt 1 completes,
// attempt 2 must still work, and a late or replayed "attempt 1 completed"
// webhook must not revoke attempt 2's tokens.
type runEntry struct {
	Token   string `json:"token"`
	BaseURL string `json:"base_url"`
	Role    string `json:"role"`
	// InstallationID is the token's installation, for rate limit metrics.
	// 0 for entries written before it was recorded.
	InstallationID int64 `json:"installation_id,omitempty"`
	// Attempt is the caller's run_attempt claim, 0 if it was not mapped.
	Attempt   int64     `json:"attempt,omitempty"`
	IssuedAt  time.Time `json:"issued_at"`
	ExpiresAt time.Time `json:"expires_at"`
}

// runClosure records that a run is closed for every attempt up to Through.
type runClosure struct {
	Through  int64     `json:"through"`
	ClosedAt time.Time `json:"closed_at"`
}

// allAttempts closes a run for good (a revoke that named no attempt).
const allAttempts = math.MaxInt64

// closureRetention is how long a closure is kept. GitHub allows re-runs for
// 30 days, and a closure must outlive any Vault token from the closed
// attempts; JWT logins for Actions are short-lived, so this is generous.
const closureRetention = 35 * 24 * time.Hour

func closureKey(runID string) string { return storageRunClosedPfx + runID }

func getRunClosure(ctx context.Context, s logical.Storage, runID string) (*runClosure, error) {
	entry, err := s.Get(ctx, closureKey(runID))
	if err != nil || entry == nil {
		return nil, err
	}
	c := &runClosure{}
	return c, entry.DecodeJSON(c)
}

// closeRun records that attempts up to through are closed. It never lowers
// an existing closure.
func (b *backend) closeRun(ctx context.Context, s logical.Storage, runID string, through int64) error {
	cur, err := getRunClosure(ctx, s, runID)
	if err != nil {
		return err
	}
	if cur != nil && cur.Through >= through {
		return nil
	}
	entry, err := logical.StorageEntryJSON(closureKey(runID), &runClosure{Through: through, ClosedAt: b.now().UTC()})
	if err != nil {
		return err
	}
	return s.Put(ctx, entry)
}

// checkRunOpen refuses a caller whose run attempt has been closed. A caller
// with no run_attempt claim counts as attempt 0, so any closure covers it.
func (b *backend) checkRunOpen(ctx context.Context, s logical.Storage, c *caller) error {
	cl, err := getRunClosure(ctx, s, c.RunID)
	if err != nil {
		return err
	}
	if cl == nil {
		return nil
	}
	attempt := c.runAttempt()
	if attempt > cl.Through {
		return nil
	}
	if cl.Through == allAttempts {
		return fmt.Errorf("run %s has been revoked and is closed: it can no longer mint tokens", c.RunID)
	}
	if attempt == 0 {
		return fmt.Errorf("run %s has been revoked up to attempt %d, and this caller has no run_attempt claim (add run_attempt to claim_mappings)", c.RunID, cl.Through)
	}
	return fmt.Errorf("run %s attempt %d has been revoked and is closed: it can no longer mint tokens", c.RunID, attempt)
}

const runIDPattern = `(?P<run_id>\d+)`

func runKey(runID, token string) string {
	sum := sha256.Sum256([]byte(token))
	return storageRunPfx + runID + "/" + hex.EncodeToString(sum[:16])
}

func putRunEntry(ctx context.Context, s logical.Storage, runID string, e *runEntry) (string, error) {
	key := runKey(runID, e.Token)
	entry, err := logical.StorageEntryJSON(key, e)
	if err != nil {
		return "", err
	}
	return key, s.Put(ctx, entry)
}

func getRunEntry(ctx context.Context, s logical.Storage, key string) (*runEntry, error) {
	entry, err := s.Get(ctx, key)
	if err != nil || entry == nil {
		return nil, err
	}
	e := &runEntry{}
	return e, entry.DecodeJSON(e)
}

func (b *backend) pathsRun() []*framework.Path {
	runField := map[string]*framework.FieldSchema{
		"run_id": {Type: framework.TypeString, Description: "GitHub Actions run ID."},
	}
	revokeFields := map[string]*framework.FieldSchema{
		"run_id": {Type: framework.TypeString, Description: "GitHub Actions run ID."},
		"run_attempt": {Type: framework.TypeInt, Description: "Revoke and close attempts up to and including this one (the workflow_run event's run_attempt). " +
			"Omit to revoke every attempt and close the run for good."},
	}
	return []*framework.Path{
		{
			Pattern: "runs/?$",
			Operations: map[logical.Operation]framework.OperationHandler{
				logical.ListOperation: &framework.PathOperation{Callback: b.runList},
			},
			HelpSynopsis: "List runs that hold live tokens.",
		},
		{
			Pattern: "runs/" + runIDPattern + "$",
			Fields:  runField,
			Operations: map[logical.Operation]framework.OperationHandler{
				logical.ReadOperation: &framework.PathOperation{Callback: b.runRead},
			},
			HelpSynopsis: "Show the tokens issued to a run (never the token values).",
		},
		{
			Pattern: "runs/" + runIDPattern + "/revoke$",
			Fields:  revokeFields,
			Operations: map[logical.Operation]framework.OperationHandler{
				logical.UpdateOperation: &framework.PathOperation{Callback: b.runRevoke},
			},
			HelpSynopsis: "Delete a run's tokens at GitHub and close the run so it cannot mint more.",
			HelpDescription: `For a job that died before its post-step could revoke its lease, or for an
external workflow_run receiver holding a revoke-only Vault policy. With
run_attempt, only tokens from attempts up to that one are deleted and only
those attempts are closed, so a re-run keeps working. Without it, the whole
run is revoked and closed for good.`,
		},
	}
}

func (b *backend) runList(ctx context.Context, req *logical.Request, _ *framework.FieldData) (*logical.Response, error) {
	keys, err := req.Storage.List(ctx, storageRunPfx)
	if err != nil {
		return nil, err
	}
	runs := make([]string, 0, len(keys))
	for _, k := range keys {
		runs = append(runs, strings.TrimSuffix(k, "/"))
	}
	sort.Strings(runs)
	return logical.ListResponse(runs), nil
}

func (b *backend) runRead(ctx context.Context, req *logical.Request, d *framework.FieldData) (*logical.Response, error) {
	runID := d.Get("run_id").(string)
	keys, err := req.Storage.List(ctx, storageRunPfx+runID+"/")
	if err != nil {
		return nil, err
	}
	closure, err := getRunClosure(ctx, req.Storage, runID)
	if err != nil {
		return nil, err
	}
	if len(keys) == 0 && closure == nil {
		return nil, nil
	}
	tokens := make([]map[string]interface{}, 0, len(keys))
	for _, k := range keys {
		e, err := getRunEntry(ctx, req.Storage, storageRunPfx+runID+"/"+k)
		if err != nil || e == nil {
			continue
		}
		tokens = append(tokens, map[string]interface{}{
			"id":         k,
			"role":       e.Role,
			"attempt":    e.Attempt,
			"issued_at":  formatTime(e.IssuedAt),
			"expires_at": formatTime(e.ExpiresAt),
		})
	}
	data := map[string]interface{}{"run_id": runID, "tokens": tokens}
	if closure != nil {
		through := "all"
		if closure.Through != allAttempts {
			through = fmt.Sprint(closure.Through)
		}
		data["closed_through_attempt"] = through
		data["closed_at"] = formatTime(closure.ClosedAt)
	}
	return &logical.Response{Data: data}, nil
}

func (b *backend) runRevoke(ctx context.Context, req *logical.Request, d *framework.FieldData) (*logical.Response, error) {
	runID := d.Get("run_id").(string)
	through := int64(allAttempts)
	if v, ok := d.GetOk("run_attempt"); ok {
		if n := int64(v.(int)); n > 0 {
			through = n
		}
	}
	n, err := b.revokeRun(ctx, req.Storage, runID, through)
	resp := &logical.Response{Data: map[string]interface{}{"run_id": runID, "revoked": n}}
	if err != nil {
		return resp, err
	}
	return resp, nil
}

// revokeRun closes runID up to attempt through, then deletes at GitHub every
// token indexed under it from those attempts. Entries are removed only once
// GitHub confirms, so a failure can be retried; the error reports every token
// that failed. The run is closed first so that a token minted concurrently
// either shows up in the listing below or is refused by the minter's own
// re-check (see tokenRead).
func (b *backend) revokeRun(ctx context.Context, s logical.Storage, runID string, through int64) (int, error) {
	if err := b.closeRun(ctx, s, runID, through); err != nil {
		return 0, fmt.Errorf("closing run %s: %w", runID, err)
	}
	prefix := storageRunPfx + runID + "/"
	keys, err := s.List(ctx, prefix)
	if err != nil {
		return 0, err
	}
	var errs []error
	revoked := 0
	for _, k := range keys {
		e, err := getRunEntry(ctx, s, prefix+k)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		if e == nil || e.Attempt > through {
			continue
		}
		if b.now().Before(e.ExpiresAt) || e.ExpiresAt.IsZero() {
			err := b.gh.RevokeToken(telemetry.WithInstallation(ctx, e.InstallationID), e.BaseURL, e.Token)
			telemetry.TokenRevoked(ctx, telemetry.TriggerRun, err)
			if err != nil {
				errs = append(errs, fmt.Errorf("token %s: %w", k, err))
				continue
			}
			revoked++
		}
		if err := s.Delete(ctx, prefix+k); err != nil {
			errs = append(errs, err)
		}
	}
	if len(errs) > 0 {
		b.Logger().Warn("run revoke incomplete", "run_id", runID, "revoked", revoked, "failed", len(errs))
	} else {
		b.Logger().Info("run revoked", "run_id", runID, "revoked", revoked)
	}
	return revoked, errors.Join(errs...)
}

// pruneRunIndex drops entries for tokens GitHub has already expired, and run
// closures older than closureRetention. Lease revocation normally removes
// the entries; this catches any it missed.
func (b *backend) pruneRunIndex(ctx context.Context, s logical.Storage) error {
	now := b.now()
	closed, err := s.List(ctx, storageRunClosedPfx)
	if err != nil {
		return err
	}
	for _, id := range closed {
		cl, err := getRunClosure(ctx, s, id)
		if err != nil {
			return err
		}
		if cl != nil && now.Sub(cl.ClosedAt) > closureRetention {
			if err := s.Delete(ctx, closureKey(id)); err != nil {
				return err
			}
		}
	}
	runs, err := s.List(ctx, storageRunPfx)
	if err != nil {
		return err
	}
	for _, run := range runs {
		prefix := storageRunPfx + run
		keys, err := s.List(ctx, prefix)
		if err != nil {
			return err
		}
		for _, k := range keys {
			e, err := getRunEntry(ctx, s, prefix+k)
			if err != nil {
				return err
			}
			if e != nil && !e.ExpiresAt.IsZero() && now.After(e.ExpiresAt) {
				if err := s.Delete(ctx, prefix+k); err != nil {
					return err
				}
			}
		}
	}
	return nil
}
