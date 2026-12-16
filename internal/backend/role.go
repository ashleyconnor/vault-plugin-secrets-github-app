package backend

import (
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	glob "github.com/ryanuber/go-glob"

	"github.com/ashleyconnor/vault-plugin-secrets-github-app/internal/github"
)

// role defines what a token may do. Whoever can read token/<role> gets exactly
// this scope; callers cannot widen it.
type role struct {
	InstallationID int64 `json:"installation_id"`
	// InstallationLookup, instead of InstallationID, finds the installation
	// at mint time on the account with InstallationOwnerID, or for a
	// caller_repository role on the caller's repository owner.
	InstallationLookup   bool              `json:"installation_lookup,omitempty"`
	InstallationOwnerID  int64             `json:"installation_owner_id,omitempty"`
	RepositoryIDs        []int64           `json:"repository_ids"`
	AllowAllRepositories bool              `json:"allow_all_repositories"`
	Permissions          map[string]string `json:"permissions"`
	TTL                  time.Duration     `json:"ttl"`

	// CallerRepository limits each token to the repository in the caller's
	// verified repository_id claim (Octo STS's caller_repository).
	CallerRepository bool `json:"caller_repository,omitempty"`
	// BoundRepositoryOwnerIDs and BoundRepositoryIDs match the caller's
	// immutable numeric claims, so a renamed or transferred repository cannot
	// inherit access the way a name match would let it.
	BoundRepositoryOwnerIDs []int64 `json:"bound_repository_owner_ids,omitempty"`
	BoundRepositoryIDs      []int64 `json:"bound_repository_ids,omitempty"`
	// BoundSubjects are glob patterns ('*' matches anything) for the sub claim.
	BoundSubjects []string `json:"bound_subjects,omitempty"`
	// BoundClaims maps a claim name (as mapped by the JWT auth role's
	// claim_mappings) to the values it may take; '*' in a value is a glob.
	// Every listed claim must match one of its values. Use it to pin a role
	// to trusted triggers (event_name), branches (ref) or an environment, so
	// the restriction travels with the role rather than with whichever login
	// role happens to carry the policy.
	BoundClaims map[string][]string `json:"bound_claims,omitempty"`
}

var validAccess = map[string]bool{"read": true, "write": true, "admin": true}

// maxRepositories is GitHub's limit on repositories per installation token.
const maxRepositories = 500

func (r *role) validate() error {
	if r.InstallationLookup {
		switch {
		case r.InstallationID != 0:
			return fmt.Errorf("set installation_id or installation_lookup=true, not both")
		case r.CallerRepository && r.InstallationOwnerID != 0:
			return fmt.Errorf("a caller_repository role looks up the caller's repository owner; remove installation_owner_id")
		case !r.CallerRepository && r.InstallationOwnerID <= 0:
			return fmt.Errorf("installation_lookup needs installation_owner_id (the account's numeric ID), or caller_repository=true")
		}
	} else {
		if r.InstallationID <= 0 {
			return fmt.Errorf("installation_id is required, or set installation_lookup=true")
		}
		if r.InstallationOwnerID != 0 {
			return fmt.Errorf("installation_owner_id needs installation_lookup=true")
		}
	}
	if len(r.Permissions) == 0 {
		return fmt.Errorf("permissions is required: a role must never inherit all of the installation's permissions")
	}
	for name, level := range r.Permissions {
		if !validAccess[level] {
			return fmt.Errorf("permission %q has invalid level %q (want read, write or admin)", name, level)
		}
	}
	explicit := len(r.RepositoryIDs) > 0
	switch {
	case r.CallerRepository:
		if explicit || r.AllowAllRepositories {
			return fmt.Errorf("caller_repository cannot be combined with repository_ids or allow_all_repositories")
		}
		// Without an owner bound, any repository whose workflow can reach
		// this role would get a token for itself in this installation.
		if len(r.BoundRepositoryOwnerIDs) == 0 {
			return fmt.Errorf("caller_repository requires bound_repository_owner_ids")
		}
	case !explicit && !r.AllowAllRepositories:
		return fmt.Errorf("set repository_ids, set caller_repository=true, or explicitly set allow_all_repositories=true")
	case r.AllowAllRepositories && explicit:
		return fmt.Errorf("allow_all_repositories cannot be combined with repository_ids")
	}
	if len(r.RepositoryIDs) > maxRepositories {
		return fmt.Errorf("GitHub allows at most %d repositories per token", maxRepositories)
	}
	for _, p := range r.BoundSubjects {
		if strings.TrimSpace(p) == "" {
			return fmt.Errorf("bound_subjects cannot contain an empty pattern")
		}
	}
	for name, values := range r.BoundClaims {
		if strings.TrimSpace(name) == "" {
			return fmt.Errorf("bound_claims cannot contain an empty claim name")
		}
		if len(values) == 0 {
			return fmt.Errorf("bound_claims %q needs at least one value", name)
		}
		for _, v := range values {
			if strings.TrimSpace(v) == "" {
				return fmt.Errorf("bound_claims %q cannot contain an empty value", name)
			}
		}
	}
	return nil
}

// lookupAccount returns the account whose installation a lookup role mints
// from. Call it only after authorize has accepted the caller.
func (r *role) lookupAccount(c *caller) (int64, error) {
	if r.CallerRepository {
		return claimInt(c, claimRepositoryOwnerID)
	}
	return r.InstallationOwnerID, nil
}

// bindsCaller reports whether the role checks anything about the caller's
// GitHub identity. Such a role refuses callers without one.
func (r *role) bindsCaller() bool {
	return r.CallerRepository || len(r.BoundRepositoryOwnerIDs) > 0 ||
		len(r.BoundRepositoryIDs) > 0 || len(r.BoundSubjects) > 0 || len(r.BoundClaims) > 0
}

// authorize checks the caller against the role's bindings and returns the
// scope to mint. The error text is returned to the caller, so it says what
// to fix without echoing anything secret.
func (r *role) authorize(c *caller) (github.MintRequest, error) {
	req := github.MintRequest{
		InstallationID:  r.InstallationID,
		RepositoryIDs:   r.RepositoryIDs,
		AllRepositories: r.AllowAllRepositories,
		Permissions:     r.Permissions,
	}
	// Fail closed on scope, whatever validate() let into storage: no
	// repository_ids means every repository in the installation at GitHub, so
	// that needs one of the explicit opt-ins.
	if len(r.RepositoryIDs) == 0 && !r.AllowAllRepositories && !r.CallerRepository {
		return req, fmt.Errorf("role has no repository scope: set repository_ids, caller_repository=true, or allow_all_repositories=true")
	}
	if len(r.Permissions) == 0 {
		return req, fmt.Errorf("role has no permissions")
	}
	if !r.bindsCaller() {
		return req, nil
	}
	if !c.hasJWTIdentity() {
		return req, c.noIdentityError()
	}

	if len(r.BoundRepositoryOwnerIDs) > 0 {
		if err := matchID(c, claimRepositoryOwnerID, r.BoundRepositoryOwnerIDs); err != nil {
			return req, err
		}
	}
	if len(r.BoundRepositoryIDs) > 0 {
		if err := matchID(c, claimRepositoryID, r.BoundRepositoryIDs); err != nil {
			return req, err
		}
	}
	if len(r.BoundSubjects) > 0 {
		if err := matchSubject(c.claim(claimSubject), r.BoundSubjects); err != nil {
			return req, err
		}
	}
	if err := matchClaims(c, r.BoundClaims); err != nil {
		return req, err
	}

	if r.CallerRepository {
		id, err := claimInt(c, claimRepositoryID)
		if err != nil {
			return req, err
		}
		full := c.claim(claimRepository)
		if full == "" {
			return req, missingClaim(claimRepository)
		}
		// Dot-prefixed repositories (.github and friends) hold org-wide
		// settings and workflows; a caller-scoped token must not reach them.
		if _, name, _ := strings.Cut(full, "/"); strings.HasPrefix(name, ".") {
			return req, fmt.Errorf("caller_repository does not issue tokens for dot-prefixed repositories (%s)", full)
		}
		req.RepositoryIDs = []int64{id}
		req.AllRepositories = false
	}
	return req, nil
}

// matchClaims checks bound_claims, in a fixed order so errors are stable.
func matchClaims(c *caller, bound map[string][]string) error {
	names := make([]string, 0, len(bound))
	for name := range bound {
		names = append(names, name)
	}
	slices.Sort(names)
	for _, name := range names {
		v := c.claim(name)
		if v == "" {
			return missingClaim(name)
		}
		ok := false
		for _, want := range bound[name] {
			if want == v || (strings.Contains(want, "*") && glob.Glob(want, v)) {
				ok = true
				break
			}
		}
		if !ok {
			return fmt.Errorf("caller's %s %q is not allowed by this role's bound_claims", name, v)
		}
	}
	return nil
}

func missingClaim(name string) error {
	return fmt.Errorf("caller has no %q claim: add %s=%q to the JWT auth role's claim_mappings", name, name, name)
}

func claimInt(c *caller, name string) (int64, error) {
	v := c.claim(name)
	if v == "" {
		return 0, missingClaim(name)
	}
	n, err := strconv.ParseInt(v, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("claim %q is not numeric: %q", name, v)
	}
	return n, nil
}

func matchID(c *caller, name string, allowed []int64) error {
	n, err := claimInt(c, name)
	if err != nil {
		return err
	}
	if !slices.Contains(allowed, n) {
		return fmt.Errorf("caller's %s %d is not bound to this role", name, n)
	}
	return nil
}

// immutableSub matches the ID-qualified subject format GitHub uses for
// repositories created or renamed after 2026-07-15, or opted in:
// repo:<owner>@<owner_id>/<repo>@<repo_id>:...
var immutableSub = regexp.MustCompile(`^repo:[^/:@]+@\d+/[^/:@]+@\d+:`)

func matchSubject(sub string, patterns []string) error {
	if sub == "" {
		return missingClaim(claimSubject)
	}
	for _, p := range patterns {
		if glob.Glob(p, sub) {
			return nil
		}
	}
	// The common failure is a role written for one subject format and a
	// repository using the other. Name it rather than just saying "no match".
	subImmutable := immutableSub.MatchString(sub)
	patternsImmutable := false
	for _, p := range patterns {
		if strings.Contains(p, "@") {
			patternsImmutable = true
		}
	}
	switch {
	case subImmutable && !patternsImmutable:
		return fmt.Errorf("sub %q uses the immutable owner@id/repo@id format, but bound_subjects only use names; add the ID form to the role", sub)
	case !subImmutable && patternsImmutable:
		return fmt.Errorf("sub %q uses the name-only format, but bound_subjects expect owner@id/repo@id; this repository has not opted in to immutable subject claims", sub)
	}
	return fmt.Errorf("sub %q does not match bound_subjects", sub)
}
