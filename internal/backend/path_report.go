package backend

import (
	"context"
	"sort"
	"time"

	"github.com/hashicorp/vault/sdk/framework"
	"github.com/hashicorp/vault/sdk/logical"
)

// roleStats records how a role is being used, for stale-role reporting.
//
// Stats are written on the token read path. On a performance standby that
// write returns ErrReadOnly and Vault forwards the request to the active node,
// which token issue needs anyway for the lease and the run index. A failed
// stats write never fails a token request.
type roleStats struct {
	LastUsed    time.Time `json:"last_used,omitempty"`
	IssuedCount int64     `json:"issued_count"`
	LastError   string    `json:"last_error,omitempty"`
	LastErrorAt time.Time `json:"last_error_at,omitempty"`
}

func (s *roleStats) fields() map[string]interface{} {
	return map[string]interface{}{
		"last_used":     formatTime(s.LastUsed),
		"issued_count":  s.IssuedCount,
		"last_error":    s.LastError,
		"last_error_at": formatTime(s.LastErrorAt),
	}
}

func formatTime(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339)
}

func getRoleStats(ctx context.Context, s logical.Storage, name string) (*roleStats, error) {
	st := &roleStats{}
	entry, err := s.Get(ctx, storageStatsPfx+name)
	if err != nil || entry == nil {
		return st, err
	}
	return st, entry.DecodeJSON(st)
}

// recordUse updates a role's stats. errMsg is empty for a successful issue.
func (b *backend) recordUse(ctx context.Context, s logical.Storage, name, errMsg string) {
	st, err := getRoleStats(ctx, s, name)
	if err == nil {
		now := b.now().UTC()
		if errMsg == "" {
			st.LastUsed = now
			st.IssuedCount++
		} else {
			st.LastError = errMsg
			st.LastErrorAt = now
		}
		var entry *logical.StorageEntry
		if entry, err = logical.StorageEntryJSON(storageStatsPfx+name, st); err == nil {
			err = s.Put(ctx, entry)
		}
	}
	if err != nil {
		b.Logger().Debug("could not record role stats", "role", name, "error", err)
	}
}

const defaultStaleAfter = 90 * 24 * time.Hour

func (b *backend) pathRoleReport() *framework.Path {
	return &framework.Path{
		Pattern: "report/roles",
		Fields: map[string]*framework.FieldSchema{
			"stale_after": {Type: framework.TypeDurationSecond, Default: int(defaultStaleAfter.Seconds()),
				Description: "A role with no successful issue in this long is reported as stale. Default 90 days."},
		},
		Operations: map[logical.Operation]framework.OperationHandler{
			logical.ReadOperation: &framework.PathOperation{Callback: b.roleReport},
		},
		HelpSynopsis: "Report each role's last use and last error, flagging stale and failing roles.",
		HelpDescription: `A role is "stale" when it has had no successful issue within stale_after,
and "failing" when its most recent attempt failed. Both are candidates for removal.
Stats start when the role is first used, so a new role reads as stale until then.`,
	}
}

func (b *backend) roleReport(ctx context.Context, req *logical.Request, d *framework.FieldData) (*logical.Response, error) {
	staleAfter := time.Duration(d.Get("stale_after").(int)) * time.Second
	names, err := req.Storage.List(ctx, storageRolePfx)
	if err != nil {
		return nil, err
	}
	sort.Strings(names)
	now := b.now()
	roles := map[string]interface{}{}
	var stale, failing []string
	for _, name := range names {
		st, err := getRoleStats(ctx, req.Storage, name)
		if err != nil {
			return nil, err
		}
		isStale := st.LastUsed.IsZero() || now.Sub(st.LastUsed) > staleAfter
		isFailing := !st.LastErrorAt.IsZero() && st.LastErrorAt.After(st.LastUsed)
		f := st.fields()
		f["stale"] = isStale
		f["failing"] = isFailing
		roles[name] = f
		if isStale {
			stale = append(stale, name)
		}
		if isFailing {
			failing = append(failing, name)
		}
	}
	return &logical.Response{Data: map[string]interface{}{
		"roles":       roles,
		"stale":       emptyIfNil(stale),
		"failing":     emptyIfNil(failing),
		"stale_after": int64(staleAfter.Seconds()),
	}}, nil
}
