package backend

import (
	"context"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/hashicorp/vault/sdk/logical"
)

// Claim names the plugin reads. They reach the plugin as metadata on the
// caller's entity alias, which Vault's JWT auth fills from the role's
// claim_mappings. Map each claim to a metadata key of the same name, e.g.
//
//	claim_mappings = {
//	  iss = "iss", sub = "sub", repository = "repository",
//	  repository_id = "repository_id", repository_owner_id = "repository_owner_id",
//	  run_id = "run_id", run_attempt = "run_attempt",
//	  ref = "ref", event_name = "event_name", environment = "environment",
//	}
const (
	claimIssuer            = "iss"
	claimSubject           = "sub"
	claimRepository        = "repository"
	claimRepositoryID      = "repository_id"
	claimRepositoryOwnerID = "repository_owner_id"
	claimRunID             = "run_id"
	claimRunAttempt        = "run_attempt"
)

// caller is what the plugin knows about whoever is asking for a token.
type caller struct {
	EntityID    string
	DisplayName string
	// RunID is the GitHub Actions run_id, when the caller logged in through
	// a trusted JWT auth mount with user_claim = run_id. Empty otherwise.
	RunID string
	// Claims is the metadata on the JWT auth alias (from claim_mappings).
	// nil when the caller has no trusted JWT identity, for example a root token.
	Claims map[string]string
	// IdentityProblem says why a caller that has a JWT alias was not given a
	// GitHub identity (untrusted mount, user_claim is not run_id, ...). It is
	// returned to callers of caller-bound roles so they know what to fix.
	IdentityProblem string
}

func (c *caller) claim(name string) string {
	if c == nil || c.Claims == nil {
		return ""
	}
	return c.Claims[name]
}

// hasJWTIdentity reports whether the caller logged in through a trusted JWT
// auth mount.
func (c *caller) hasJWTIdentity() bool { return c != nil && c.Claims != nil }

// noIdentityError explains why a caller-bound role refused a caller.
func (c *caller) noIdentityError() error {
	if c != nil && c.IdentityProblem != "" {
		return fmt.Errorf("this role is bound to GitHub Actions callers, and this caller's identity is not trusted: %s", c.IdentityProblem)
	}
	return fmt.Errorf("this role is bound to GitHub Actions callers; log in through a JWT auth mount listed in the config's trusted_auth_mounts, with user_claim=run_id")
}

// runAttempt is the caller's run_attempt claim, or 0 when it is missing or
// not a number. 0 sorts before every real attempt, so a caller whose attempt
// is unknown is treated as belonging to any closed attempt (fail closed).
func (c *caller) runAttempt() int64 {
	n, err := strconv.ParseInt(c.claim(claimRunAttempt), 10, 64)
	if err != nil || n < 0 {
		return 0
	}
	return n
}

// resolveCaller works out the caller's GitHub identity.
//
// For a JWT-auth token Vault sets DisplayName to "<auth mount path>-<alias
// name>", with slashes in the path turned into dashes, and the alias name is
// the user_claim (run_id). So the run_id is not the DisplayName itself: it is
// the name of the entity alias whose name ends the DisplayName. Reading the
// alias also gives its metadata, which carries the mapped claims.
//
// Only aliases on auth mounts whose accessor is in trustedMounts count. The
// mount, not the iss claim, is what proves who signed the JWT: any jwt or
// oidc mount can copy any value into the alias metadata through its
// claim_mappings, an "iss" claim included.
//
// There is deliberately no fallback that parses DisplayName: another auth
// method's display name could end in digits and be mistaken for a run.
func (b *backend) resolveCaller(_ context.Context, req *logical.Request, trustedMounts []string) *caller {
	c := &caller{EntityID: req.EntityID, DisplayName: req.DisplayName}
	if req.EntityID == "" {
		return c
	}
	ent, err := b.System().EntityInfo(req.EntityID)
	if err != nil {
		b.Logger().Warn("could not read caller entity", "entity_id", req.EntityID, "error", err)
		return c
	}
	alias, untrusted := jwtAlias(ent, req.DisplayName, trustedMounts)
	if alias == nil {
		if untrusted != nil {
			if len(trustedMounts) == 0 {
				c.IdentityProblem = fmt.Sprintf("trusted_auth_mounts is empty; to trust the %s mount, add its accessor %s to the config's trusted_auth_mounts",
					untrusted.MountType, untrusted.MountAccessor)
			} else {
				c.IdentityProblem = fmt.Sprintf("auth mount %s is not in trusted_auth_mounts", untrusted.MountAccessor)
			}
		}
		return c
	}
	// The alias name is the JWT role's user_claim. It must be the run_id:
	// with a claim shared by many logins (repository, sub, actor ...), every
	// login rewrites the same alias's metadata, and an older Vault token
	// would be judged on claims from someone else's later login.
	if !isRunID(alias.Name) {
		c.IdentityProblem = fmt.Sprintf("the JWT auth role's user_claim must be run_id, but the alias name %q is not a run ID", alias.Name)
		return c
	}
	if v, ok := alias.Metadata[claimRunID]; ok && v != alias.Name {
		c.IdentityProblem = fmt.Sprintf("the run_id claim (%q) does not match the alias name (%q); set user_claim=run_id", v, alias.Name)
		return c
	}
	c.RunID = alias.Name
	c.Claims = map[string]string{}
	for k, v := range alias.Metadata {
		c.Claims[k] = v
	}
	return c
}

func isRunID(s string) bool {
	if s == "" || len(s) > 20 {
		return false
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

// jwtAlias picks the JWT-auth alias this token was issued for, among the
// aliases on trusted mounts. When the caller has a matching JWT alias on an
// untrusted mount instead, that alias is returned as untrusted, so the
// caller can be told what to fix.
func jwtAlias(ent *logical.Entity, displayName string, trustedMounts []string) (trusted, untrusted *logical.Alias) {
	if ent == nil {
		return nil, nil
	}
	var only, onlyUntrusted *logical.Alias
	n, nu := 0, 0
	for _, a := range ent.Aliases {
		if a.MountType != "jwt" && a.MountType != "oidc" {
			continue
		}
		matches := displayName != "" && strings.HasSuffix(displayName, "-"+a.Name)
		if !slices.Contains(trustedMounts, a.MountAccessor) {
			if matches {
				untrusted = a
			}
			onlyUntrusted = a
			nu++
			continue
		}
		if matches {
			return a, nil
		}
		only = a
		n++
	}
	if displayName == "" {
		if n == 1 {
			return only, nil
		}
		if n == 0 && nu == 1 {
			return nil, onlyUntrusted
		}
	}
	return nil, untrusted
}
