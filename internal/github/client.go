// Package github is the plugin's client for the GitHub REST API: it signs App
// JWTs, mints and revokes installation tokens, and checks App keys.
package github

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"github.com/ashleyconnor/vault-plugin-secrets-github-app/internal/telemetry"
	"github.com/ashleyconnor/vault-plugin-secrets-github-app/internal/version"
)

const (
	// DefaultBaseURL is used when no GHES base URL is configured.
	DefaultBaseURL = "https://api.github.com"
	// MaxTokenTTL is the fixed lifetime of a GitHub installation token. It
	// cannot be shortened at GitHub, so Vault can only shorten the lease.
	MaxTokenTTL = time.Hour
)

// App holds the credentials needed to act as a GitHub App.
type App struct {
	ID            int64
	PrivateKeyPEM string
	BaseURL       string
}

// MintRequest describes the token to create. Permissions must never be empty:
// an empty body would inherit every permission the installation holds. In the
// same way, no repository_ids means every repository the installation can
// reach, so that has to be asked for with AllRepositories.
type MintRequest struct {
	InstallationID  int64
	RepositoryIDs   []int64
	AllRepositories bool
	Permissions     map[string]string
}

// InstallationToken is a minted GitHub installation token.
type InstallationToken struct {
	// InstallationID is the installation the token belongs to.
	InstallationID int64
	Token          string
	ExpiresAt      time.Time
	Permissions    map[string]string
}

// Client is the GitHub surface the backend depends on. It is an interface so
// tests can use a fake and so a KMS-backed signer can be added later.
type Client interface {
	MintToken(ctx context.Context, app App, req MintRequest) (*InstallationToken, error)
	// RevokeToken calls DELETE /installation/token, authenticated by the token itself.
	// A 401 means the token is already invalid and is reported as success.
	RevokeToken(ctx context.Context, baseURL, token string) error
	// VerifyKey proves the app's private key is accepted by GitHub (GET /app).
	VerifyKey(ctx context.Context, app App) error
	// InstallationPermissions returns the permissions an installation has
	// granted the App (GET /app/installations/{id}). A token can never be
	// minted with more than these.
	InstallationPermissions(ctx context.Context, app App, installationID int64) (map[string]string, error)
	// InstallationRepositories lists the repositories the installation can
	// reach. GitHub only offers this to an installation token, so it mints a
	// metadata-only token, pages through GET /installation/repositories, and
	// deletes the token again.
	InstallationRepositories(ctx context.Context, app App, installationID int64) ([]Repository, error)
	// InstallationForAccount finds the App's installation on the account
	// (user or organization) with this ID, through GET /app/installations.
	// ErrInstallationNotFound means there is none.
	InstallationForAccount(ctx context.Context, app App, accountID int64) (int64, error)
}

// Repository is one repository an installation can reach.
type Repository struct {
	ID       int64  `json:"id"`
	Name     string `json:"name"`
	FullName string `json:"full_name"`
}

// maxRepoPages bounds the listing at 10,000 repositories (100 per page).
const maxRepoPages = 100

type httpClient struct {
	http *http.Client
	now  func() time.Time
}

// NewHTTPClient returns a Client that talks to the GitHub REST API.
func NewHTTPClient() Client {
	return &httpClient{http: &http.Client{
		Timeout: 20 * time.Second,
		// Never follow redirects. GitHub's API does not redirect the calls
		// made here, and following one would send the App JWT or a token to
		// wherever the Location header points.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}, now: time.Now}
}

func (c *httpClient) appJWT(ctx context.Context, app App) (string, error) {
	key, err := jwt.ParseRSAPrivateKeyFromPEM([]byte(app.PrivateKeyPEM))
	if err != nil {
		telemetry.JWTSignFailure(ctx)
		return "", fmt.Errorf("parsing private key: %w", err)
	}
	now := c.now()
	claims := jwt.RegisteredClaims{
		Issuer:    strconv.FormatInt(app.ID, 10),
		IssuedAt:  jwt.NewNumericDate(now.Add(-30 * time.Second)), // allow clock drift
		ExpiresAt: jwt.NewNumericDate(now.Add(9 * time.Minute)),   // GitHub max is 10m
	}
	signed, err := jwt.NewWithClaims(jwt.SigningMethodRS256, claims).SignedString(key)
	if err != nil {
		telemetry.JWTSignFailure(ctx)
	}
	return signed, err
}

// Endpoint names for metrics. Each call site names its endpoint, so the
// endpoint attribute never carries IDs from the URL.
const (
	epCreateToken       = "create_installation_token"
	epDeleteToken       = "delete_installation_token"
	epGetApp            = "get_app"
	epGetInstallation   = "get_installation"
	epListInstallations = "list_installations"
	epListRepositories  = "list_installation_repositories"
)

// bucketOf says whose rate limit an endpoint spends: calls signed with the
// App JWT spend the App's, calls made with an installation token spend that
// installation's.
func bucketOf(endpoint string) string {
	switch endpoint {
	case epDeleteToken, epListRepositories:
		return telemetry.BucketInstallation
	}
	return telemetry.BucketApp
}

func (c *httpClient) do(ctx context.Context, endpoint, method, url, bearer string, body any) (status int, out []byte, err error) {
	start := c.now()
	defer func() {
		errType := ""
		if status == 0 && err != nil {
			errType = transportErrorType(ctx, err)
		}
		telemetry.APIRequest(ctx, endpoint, status, errType, c.now().Sub(start))
	}()
	var rdr io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return 0, nil, err
		}
		rdr = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, url, rdr)
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	// GitHub asks for a User-Agent naming the integration, and rejects
	// requests without one.
	req.Header.Set("User-Agent", version.UserAgent())
	req.Header.Set("Authorization", "Bearer "+bearer)
	resp, err := c.http.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	recordRateLimit(ctx, bucketOf(endpoint), resp.Header)
	out, err = io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	return resp.StatusCode, out, err
}

// recordRateLimit reports GitHub's X-RateLimit-* headers, when present.
func recordRateLimit(ctx context.Context, bucket string, h http.Header) {
	remaining, err1 := strconv.ParseInt(h.Get("X-RateLimit-Remaining"), 10, 64)
	limit, err2 := strconv.ParseInt(h.Get("X-RateLimit-Limit"), 10, 64)
	if err1 != nil || err2 != nil {
		return
	}
	reset, _ := strconv.ParseInt(h.Get("X-RateLimit-Reset"), 10, 64)
	resource := h.Get("X-RateLimit-Resource")
	switch resource {
	case "core", "graphql", "search", "integration_manifest", "":
	default:
		resource = "other"
	}
	if resource == "" {
		resource = "core"
	}
	telemetry.RateLimit(ctx, bucket, resource, remaining, limit, reset)
}

// transportErrorType classifies a call that got no HTTP response.
func transportErrorType(ctx context.Context, err error) string {
	var nerr net.Error
	switch {
	case errors.Is(err, context.DeadlineExceeded), errors.As(err, &nerr) && nerr.Timeout():
		return "timeout"
	case errors.Is(err, context.Canceled) || ctx.Err() != nil:
		return "canceled"
	}
	return "transport"
}

func baseOrDefault(u string) string {
	if u == "" {
		return DefaultBaseURL
	}
	return strings.TrimRight(u, "/")
}

func (c *httpClient) MintToken(ctx context.Context, app App, r MintRequest) (*InstallationToken, error) {
	if len(r.Permissions) == 0 {
		return nil, errors.New("refusing to mint a token with no explicit permissions")
	}
	if len(r.RepositoryIDs) == 0 && !r.AllRepositories {
		return nil, errors.New("refusing to mint a token with no repository_ids unless AllRepositories is set")
	}
	jwtStr, err := c.appJWT(ctx, app)
	if err != nil {
		return nil, err
	}
	body := map[string]any{"permissions": r.Permissions}
	if len(r.RepositoryIDs) > 0 {
		body["repository_ids"] = r.RepositoryIDs
	}
	url := fmt.Sprintf("%s/app/installations/%d/access_tokens", baseOrDefault(app.BaseURL), r.InstallationID)
	status, out, err := c.do(ctx, epCreateToken, http.MethodPost, url, jwtStr, body)
	if err != nil {
		return nil, err
	}
	if status != http.StatusCreated {
		err := jwtStatusError(status, fmt.Errorf("github mint failed: HTTP %d: %s", status, errMessage(out)))
		if status == http.StatusNotFound {
			err = fmt.Errorf("%w: %w", ErrInstallationNotFound, err)
		}
		return nil, err
	}
	var parsed struct {
		Token       string            `json:"token"`
		ExpiresAt   time.Time         `json:"expires_at"`
		Permissions map[string]string `json:"permissions"`
	}
	if err := json.Unmarshal(out, &parsed); err != nil || parsed.Token == "" {
		return nil, errors.New("github mint returned an unreadable response")
	}
	return &InstallationToken{InstallationID: r.InstallationID, Token: parsed.Token, ExpiresAt: parsed.ExpiresAt, Permissions: parsed.Permissions}, nil
}

func (c *httpClient) RevokeToken(ctx context.Context, baseURL, token string) error {
	status, out, err := c.do(ctx, epDeleteToken, http.MethodDelete, baseOrDefault(baseURL)+"/installation/token", token, nil)
	if err != nil {
		return err
	}
	switch status {
	case http.StatusNoContent, http.StatusUnauthorized: // 401: already revoked or expired
		return nil
	default:
		return fmt.Errorf("github revoke failed: HTTP %d: %s", status, errMessage(out))
	}
}

func (c *httpClient) VerifyKey(ctx context.Context, app App) error {
	jwtStr, err := c.appJWT(ctx, app)
	if err != nil {
		return err
	}
	status, out, err := c.do(ctx, epGetApp, http.MethodGet, baseOrDefault(app.BaseURL)+"/app", jwtStr, nil)
	if err != nil {
		return err
	}
	if status != http.StatusOK {
		return jwtStatusError(status, fmt.Errorf("github rejected the key: HTTP %d: %s", status, errMessage(out)))
	}
	return nil
}

func (c *httpClient) InstallationPermissions(ctx context.Context, app App, installationID int64) (map[string]string, error) {
	jwtStr, err := c.appJWT(ctx, app)
	if err != nil {
		return nil, err
	}
	url := fmt.Sprintf("%s/app/installations/%d", baseOrDefault(app.BaseURL), installationID)
	status, out, err := c.do(ctx, epGetInstallation, http.MethodGet, url, jwtStr, nil)
	if err != nil {
		return nil, err
	}
	switch status {
	case http.StatusOK:
	case http.StatusNotFound:
		return nil, fmt.Errorf("%w: installation %d", ErrInstallationNotFound, installationID)
	default:
		return nil, jwtStatusError(status, fmt.Errorf("github installation lookup failed: HTTP %d: %s", status, errMessage(out)))
	}
	var parsed struct {
		Permissions map[string]string `json:"permissions"`
	}
	if err := json.Unmarshal(out, &parsed); err != nil {
		return nil, errors.New("github installation lookup returned an unreadable response")
	}
	return parsed.Permissions, nil
}

func (c *httpClient) InstallationRepositories(ctx context.Context, app App, installationID int64) (repos []Repository, err error) {
	ctx = telemetry.WithInstallation(ctx, installationID)
	tok, err := c.MintToken(ctx, app, MintRequest{InstallationID: installationID, AllRepositories: true, Permissions: map[string]string{"metadata": "read"}})
	if err != nil {
		return nil, err
	}
	defer func() {
		// A listing token is never handed out, but it is still deleted at once.
		if rerr := c.RevokeToken(context.WithoutCancel(ctx), app.BaseURL, tok.Token); rerr != nil && err == nil {
			err = rerr
		}
	}()
	for page := 1; page <= maxRepoPages; page++ {
		url := fmt.Sprintf("%s/installation/repositories?per_page=100&page=%d", baseOrDefault(app.BaseURL), page)
		status, out, err := c.do(ctx, epListRepositories, http.MethodGet, url, tok.Token, nil)
		if err != nil {
			return nil, err
		}
		if status != http.StatusOK {
			return nil, fmt.Errorf("github repository listing failed: HTTP %d: %s", status, errMessage(out))
		}
		var parsed struct {
			TotalCount   int          `json:"total_count"`
			Repositories []Repository `json:"repositories"`
		}
		if err := json.Unmarshal(out, &parsed); err != nil {
			return nil, errors.New("github repository listing returned an unreadable response")
		}
		repos = append(repos, parsed.Repositories...)
		if len(parsed.Repositories) < 100 || len(repos) >= parsed.TotalCount {
			return repos, nil
		}
	}
	return nil, fmt.Errorf("installation %d has more than %d repositories; not checked", installationID, maxRepoPages*100)
}

// maxInstallationPages bounds GET /app/installations at 10,000 installations.
const maxInstallationPages = 100

func (c *httpClient) InstallationForAccount(ctx context.Context, app App, accountID int64) (int64, error) {
	jwtStr, err := c.appJWT(ctx, app)
	if err != nil {
		return 0, err
	}
	for page := 1; page <= maxInstallationPages; page++ {
		url := fmt.Sprintf("%s/app/installations?per_page=100&page=%d", baseOrDefault(app.BaseURL), page)
		status, out, err := c.do(ctx, epListInstallations, http.MethodGet, url, jwtStr, nil)
		if err != nil {
			return 0, err
		}
		if status != http.StatusOK {
			return 0, jwtStatusError(status, fmt.Errorf("github installation listing failed: HTTP %d: %s", status, errMessage(out)))
		}
		var parsed []struct {
			ID      int64 `json:"id"`
			Account struct {
				ID int64 `json:"id"`
			} `json:"account"`
		}
		if err := json.Unmarshal(out, &parsed); err != nil {
			return 0, errors.New("github installation listing returned an unreadable response")
		}
		for _, inst := range parsed {
			if inst.Account.ID == accountID {
				return inst.ID, nil
			}
		}
		if len(parsed) < 100 {
			break
		}
	}
	return 0, fmt.Errorf("%w on account %d", ErrInstallationNotFound, accountID)
}

// UnknownRepositoryIDs reports which of ids the installation can't reach,
// given its repositories.
func UnknownRepositoryIDs(repos []Repository, ids []int64) []int64 {
	have := make(map[int64]bool, len(repos))
	for _, r := range repos {
		have[r.ID] = true
	}
	var bad []int64
	for _, id := range ids {
		if !have[id] {
			bad = append(bad, id)
		}
	}
	return bad
}

// ErrAppJWTRejected matches an error from a call GitHub answered 401 because it
// did not accept the App JWT, for example because it was signed with a key
// that has been deleted from the App.
var ErrAppJWTRejected = errors.New("GitHub rejected the App JWT")

type appJWTError struct{ error }

func (appJWTError) Is(target error) bool { return target == ErrAppJWTRejected }

// jwtStatusError builds the error for a failed JWT-authenticated call.
func jwtStatusError(status int, err error) error {
	if status == http.StatusUnauthorized {
		return appJWTError{err}
	}
	return err
}

// ErrInstallationNotFound means the App has no installation with that ID.
var ErrInstallationNotFound = errors.New("the GitHub App has no such installation")

var accessRank = map[string]int{"read": 1, "write": 2, "admin": 3}

// MissingPermissions lists, as "name=level (installation has X)", each
// requested permission that the granted set does not cover. Higher levels
// cover lower ones (admin > write > read).
func MissingPermissions(requested, granted map[string]string) []string {
	var missing []string
	for name, want := range requested {
		have, ok := granted[name]
		switch {
		case !ok:
			missing = append(missing, fmt.Sprintf("%s=%s (not granted to the installation)", name, want))
		case accessRank[have] < accessRank[want]:
			missing = append(missing, fmt.Sprintf("%s=%s (installation has %s)", name, want, have))
		}
	}
	sort.Strings(missing)
	return missing
}

// errMessage returns the "message" field of a GitHub JSON error body, cut to
// 200 bytes. Anything else in the body, or a body that is not GitHub-shaped
// JSON, is not repeated: the error reaches Vault callers, and a base_url
// pointed at some other service must not turn into a way to read it.
func errMessage(b []byte) string {
	var parsed struct {
		Message string `json:"message"`
	}
	if err := json.Unmarshal(b, &parsed); err != nil || parsed.Message == "" {
		return "(no GitHub error message)"
	}
	m := parsed.Message
	if len(m) > 200 {
		m = m[:200]
	}
	return m
}

// ValidateBaseURL checks a GitHub (Enterprise Server) API base URL. It must be
// an absolute https URL with a host and nothing after the path, unless
// allowInsecure is set (for tests and local fakes), which also allows http.
func ValidateBaseURL(raw string, allowInsecure bool) error {
	if raw == "" {
		return nil
	}
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("base_url is not a URL: %v", err)
	}
	switch {
	case u.Scheme == "https":
	case u.Scheme == "http" && allowInsecure:
	case u.Scheme == "http":
		return errors.New("base_url must use https (set allow_insecure_base_url=true only for local testing)")
	default:
		return fmt.Errorf("base_url must be an https URL, got scheme %q", u.Scheme)
	}
	if u.Host == "" {
		return errors.New("base_url has no host")
	}
	if u.User != nil {
		return errors.New("base_url must not contain credentials")
	}
	if u.RawQuery != "" || u.Fragment != "" {
		return errors.New("base_url must not have a query or fragment")
	}
	return nil
}
