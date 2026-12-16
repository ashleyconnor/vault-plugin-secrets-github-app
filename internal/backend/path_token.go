package backend

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/hashicorp/vault/sdk/framework"
	"github.com/hashicorp/vault/sdk/logical"

	"github.com/ashleyconnor/vault-plugin-secrets-github-app/internal/github"
	"github.com/ashleyconnor/vault-plugin-secrets-github-app/internal/telemetry"
)

func (b *backend) pathToken() *framework.Path {
	return &framework.Path{
		Pattern: "token/" + framework.GenericNameRegex("role"),
		Fields: map[string]*framework.FieldSchema{
			"role": {Type: framework.TypeLowerCaseString, Description: "Role to mint a token for."},
		},
		Operations: map[logical.Operation]framework.OperationHandler{
			logical.ReadOperation: &framework.PathOperation{Callback: b.tokenRead},
		},
		HelpSynopsis: "Mint a GitHub installation token from a role.",
	}
}

func (b *backend) tokenSecret() *framework.Secret {
	return &framework.Secret{
		Type: secretTypeToken,
		Fields: map[string]*framework.FieldSchema{
			"token": {Type: framework.TypeString, Description: "GitHub installation token."},
			"token_sha256": {Type: framework.TypeString,
				Description: "Base64 SHA-256 of the token, as GitHub's audit log records it (hashed_token). Exempt it from audit HMAC with `vault secrets tune -audit-non-hmac-response-keys=token_sha256` to trace GitHub actions back to a Vault lease."},
		},
		Revoke: b.tokenRevoke,
		// Renew is deliberately nil: GitHub tokens cannot be extended.
	}
}

// checkIssuer applies the mount's trusted-issuer allowlist. It runs before
// any role is read. In audit mode it returns a warning instead of an error.
func (b *backend) checkIssuer(cfg *config, c *caller) (warning string, err error) {
	if len(cfg.TrustedIssuers) == 0 {
		return "", nil
	}
	iss := c.claim(claimIssuer)
	var problem string
	switch {
	case !c.hasJWTIdentity() && c.IdentityProblem != "":
		problem = "caller has no trusted JWT identity, so its issuer cannot be checked: " + c.IdentityProblem
	case !c.hasJWTIdentity():
		problem = "caller has no JWT identity, so its issuer cannot be checked"
	case iss == "":
		problem = fmt.Sprintf("caller has no %q claim: add %s=%q to the JWT auth role's claim_mappings", claimIssuer, claimIssuer, claimIssuer)
	case !slices.Contains(cfg.TrustedIssuers, iss):
		problem = fmt.Sprintf("issuer %q is not in trusted_issuers", iss)
	default:
		return "", nil
	}
	if cfg.IssuerMode == issuerModeAudit {
		b.Logger().Warn("issuer allowlist (audit mode) would have refused this caller",
			"reason", problem, "display_name", c.DisplayName, "entity_id", c.EntityID)
		return "issuer allowlist audit: " + problem, nil
	}
	return "", fmt.Errorf("%s", problem)
}

func (b *backend) tokenRead(ctx context.Context, req *logical.Request, d *framework.FieldData) (*logical.Response, error) {
	cfg, err := getConfig(ctx, req.Storage)
	if err != nil {
		return nil, err
	}
	if cfg == nil {
		return nil, errNotConfigured
	}
	c := b.resolveCaller(ctx, req, cfg.TrustedAuthMounts)

	roleName := d.Get("role").(string)
	warning, err := b.checkIssuer(cfg, c)
	if err != nil {
		// The role is not read yet, so it is not named: a caller could
		// otherwise make up role names to grow the metric's series.
		telemetry.TokenDenied(ctx, "", telemetry.DeniedIssuer)
		return logical.ErrorResponse(err.Error()), nil
	}

	r, err := getRole(ctx, req.Storage, roleName)
	if err != nil {
		return nil, err
	}
	if r == nil {
		telemetry.TokenDenied(ctx, "", telemetry.DeniedUnknownRole)
		return logical.ErrorResponse("unknown role %q", roleName), nil
	}

	mintReq, err := r.authorize(c)
	if err != nil {
		telemetry.TokenDenied(ctx, roleName, telemetry.DeniedCallerNotAllowed)
		b.recordUse(ctx, req.Storage, roleName, err.Error())
		return logical.ErrorResponse(err.Error()), nil
	}

	// A run that has been revoked (its job finished, or an operator pulled
	// it) stays closed: its Vault token may still be valid, and must not be
	// able to mint new GitHub tokens that nobody will revoke again.
	if c.RunID != "" {
		if err := b.checkRunOpen(ctx, req.Storage, c); err != nil {
			telemetry.TokenDenied(ctx, roleName, telemetry.DeniedRunClosed)
			b.recordUse(ctx, req.Storage, roleName, err.Error())
			return logical.ErrorResponse(err.Error()), nil
		}
	}

	var account int64
	if r.InstallationLookup {
		if account, err = r.lookupAccount(c); err != nil {
			telemetry.TokenDenied(ctx, roleName, telemetry.DeniedCallerNotAllowed)
			b.recordUse(ctx, req.Storage, roleName, err.Error())
			return logical.ErrorResponse(err.Error()), nil
		}
	}
	tok, err := b.mintFor(ctx, cfg, r, account, mintReq)
	if err != nil {
		reason := telemetry.DeniedGitHubError
		if errors.Is(err, github.ErrInstallationNotFound) {
			reason = telemetry.DeniedInstallationNotFound
		}
		telemetry.TokenDenied(ctx, roleName, reason)
		b.recordUse(ctx, req.Storage, roleName, err.Error())
		return nil, err
	}

	// Index the token under its run before handing it out, so a run-level
	// revoke can always find it. If the index cannot be written the token is
	// deleted again: fail closed rather than issue something unrevocable by run.
	var indexKey string
	if c.RunID != "" {
		indexKey, err = putRunEntry(ctx, req.Storage, c.RunID, &runEntry{
			Token:          tok.Token,
			BaseURL:        cfg.BaseURL,
			Role:           roleName,
			InstallationID: tok.InstallationID,
			Attempt:        c.runAttempt(),
			IssuedAt:       b.now().UTC(),
			ExpiresAt:      tok.ExpiresAt,
		})
		if err != nil {
			telemetry.TokenDenied(ctx, roleName, telemetry.DeniedInternalError)
			if rerr := b.revokeCleanup(ctx, cfg.BaseURL, tok); rerr != nil {
				b.Logger().Error("could not index token and could not delete it either", "error", rerr)
			}
			return nil, fmt.Errorf("indexing token for run %s: %w", c.RunID, err)
		}
		// Check again now the token is indexed. A run revoke closes the run
		// before it lists the index, so either it sees this entry, or this
		// check sees the closure: a token minted while the run is being
		// revoked cannot slip through.
		if cerr := b.checkRunOpen(ctx, req.Storage, c); cerr != nil {
			telemetry.TokenDenied(ctx, roleName, telemetry.DeniedRunClosed)
			if rerr := b.revokeCleanup(ctx, cfg.BaseURL, tok); rerr != nil {
				b.Logger().Error("run closed while minting and the token could not be deleted; the run index still holds it", "run_id", c.RunID, "error", rerr)
				return nil, fmt.Errorf("run %s was closed while minting and the token could not be deleted: %w", c.RunID, rerr)
			}
			_ = req.Storage.Delete(ctx, indexKey)
			return logical.ErrorResponse(cerr.Error()), nil
		}
	}
	b.recordUse(ctx, req.Storage, roleName, "")
	telemetry.TokenIssued(ctx, roleName)

	ttl := r.TTL
	if ttl == 0 {
		ttl = min(b.System().DefaultLeaseTTL(), github.MaxTokenTTL)
	}
	if remaining := tok.ExpiresAt.Sub(b.now()); !tok.ExpiresAt.IsZero() && remaining < ttl {
		ttl = remaining
	}
	if ttl < time.Second {
		ttl = time.Second
	}

	repoIDs := emptyIfNil(mintReq.RepositoryIDs)
	// InternalData is stored with the lease and is what revocation uses later.
	resp := b.Secret(secretTypeToken).Response(map[string]interface{}{
		"token":          tok.Token,
		"token_sha256":   tokenSHA256(tok.Token),
		"expires_at":     tok.ExpiresAt.UTC().Format(time.RFC3339),
		"permissions":    tok.Permissions,
		"repository_ids": repoIDs,
		"run_id":         c.RunID,
	}, map[string]interface{}{
		"token":     tok.Token,
		"base_url":  cfg.BaseURL,
		"role":      roleName,
		"caller":    c.DisplayName,
		"entity_id": c.EntityID,
		"run_id":    c.RunID,
		"index_key": indexKey,
		// For rate limit metrics on the revoke call.
		"installation_id": tok.InstallationID,
	})
	resp.Secret.TTL = ttl
	resp.Secret.MaxTTL = ttl
	resp.Secret.Renewable = false
	if warning != "" {
		resp.AddWarning(warning)
	}
	return resp, nil
}

// revokeCleanup deletes a token that was minted but will not be handed out.
func (b *backend) revokeCleanup(ctx context.Context, baseURL string, tok *github.InstallationToken) error {
	err := b.gh.RevokeToken(telemetry.WithInstallation(ctx, tok.InstallationID), baseURL, tok.Token)
	telemetry.TokenRevoked(ctx, telemetry.TriggerCleanup, err)
	return err
}

// internalInt reads a number from lease InternalData, which comes back from
// storage as a json.Number or float64.
func internalInt(v any) int64 {
	switch n := v.(type) {
	case int64:
		return n
	case float64:
		return int64(n)
	case json.Number:
		i, _ := n.Int64()
		return i
	}
	return 0
}

// tokenSHA256 is the token hash GitHub's audit log shows as hashed_token:
// standard base64 of the raw SHA-256 digest.
func tokenSHA256(token string) string {
	sum := sha256.Sum256([]byte(token))
	return base64.StdEncoding.EncodeToString(sum[:])
}

// tokenRevoke deletes the installation token at GitHub. A failure is returned
// so Vault keeps retrying the revocation rather than forgetting the lease.
// A token already deleted by a run-level revoke answers 401, which counts as
// success.
func (b *backend) tokenRevoke(ctx context.Context, req *logical.Request, _ *framework.FieldData) (*logical.Response, error) {
	token, _ := req.Secret.InternalData["token"].(string)
	baseURL, _ := req.Secret.InternalData["base_url"].(string)
	if token != "" {
		err := b.gh.RevokeToken(telemetry.WithInstallation(ctx, internalInt(req.Secret.InternalData["installation_id"])), baseURL, token)
		telemetry.TokenRevoked(ctx, telemetry.TriggerLease, err)
		if err != nil {
			return nil, err
		}
	}
	if key, _ := req.Secret.InternalData["index_key"].(string); key != "" {
		if err := req.Storage.Delete(ctx, key); err != nil {
			b.Logger().Warn("could not remove run index entry; the periodic sweep will", "error", err)
		}
	}
	return nil, nil
}
