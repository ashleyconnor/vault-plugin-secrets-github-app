// Package fakegithub is an in-memory stand-in for the parts of the GitHub REST
// API the plugin talks to. It is stateful, so tests can mint a token through
// Vault, revoke the lease, and then check that GitHub was told to delete it.
//
// It checks what GitHub checks: the App JWT must be RS256, signed by a key the
// App holds, with iss = the App ID and a lifetime of at most 10 minutes.
// Installation tokens are random opaque strings, valid for one hour.
package fakegithub

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/hex"
	"encoding/json"
	"net"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

// Token is an installation token the fake has issued.
type Token struct {
	Value          string
	InstallationID int64
	Permissions    map[string]string
	Repositories   []string
	RepositoryIDs  []int64
	IssuedAt       time.Time
	ExpiresAt      time.Time
	Revoked        bool
}

// Server is a fake GitHub API. Create it with New, stop it with Close.
type Server struct {
	AppID int64
	// URL is the base URL on the host, e.g. http://127.0.0.1:54321.
	URL  string
	Port int

	mu         sync.Mutex
	keys       []*rsa.PublicKey
	tokens     map[string]*Token
	order      []string
	failMint   int
	failRevoke int
	now        func() time.Time
	// grants holds per-installation permissions; a nil entry means the App
	// is not installed there. Unlisted installations get DefaultGrants.
	grants map[int64]map[string]string
	// repos holds per-installation repositories. Unlisted installations
	// reach DefaultRepositories.
	repos map[int64][]Repository
	// accounts maps installation IDs to the account they are on, for
	// GET /app/installations. Only installations listed here are returned.
	accounts map[int64]int64
	// userAgents counts the User-Agent headers seen, for tests.
	userAgents map[string]int

	ln  net.Listener
	srv *http.Server
}

// New starts a fake for the given App ID that accepts JWTs signed by keys.
// It listens on 127.0.0.1 on a random port.
func New(appID int64, keys ...*rsa.PublicKey) (*Server, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	s := &Server{
		AppID:      appID,
		keys:       keys,
		tokens:     map[string]*Token{},
		grants:     map[int64]map[string]string{},
		repos:      map[int64][]Repository{},
		userAgents: map[string]int{},
		now:        time.Now,
		ln:         ln,
		Port:       ln.Addr().(*net.TCPAddr).Port,
	}
	s.URL = "http://" + ln.Addr().String()
	mux := http.NewServeMux()
	mux.HandleFunc("GET /app", s.getApp)
	mux.HandleFunc("GET /app/installations", s.listInstallations)
	mux.HandleFunc("GET /app/installations/{id}", s.getInstallation)
	mux.HandleFunc("POST /app/installations/{id}/access_tokens", s.mint)
	mux.HandleFunc("DELETE /installation/token", s.revoke)
	mux.HandleFunc("GET /installation/repositories", s.repositories)
	record := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		s.userAgents[r.Header.Get("User-Agent")]++
		s.mu.Unlock()
		// GitHub sends its rate limit on every API response.
		w.Header().Set("X-RateLimit-Limit", "5000")
		w.Header().Set("X-RateLimit-Remaining", "4999")
		w.Header().Set("X-RateLimit-Reset", strconv.FormatInt(time.Now().Add(time.Hour).Unix(), 10))
		w.Header().Set("X-RateLimit-Resource", "core")
		mux.ServeHTTP(w, r)
	})
	s.srv = &http.Server{Handler: record, ReadHeaderTimeout: 5 * time.Second}
	go func() { _ = s.srv.Serve(ln) }()
	return s, nil
}

// DefaultGrants are the permissions every installation has unless
// SetInstallation says otherwise.
var DefaultGrants = map[string]string{
	"contents": "write", "issues": "write", "pull_requests": "write",
	"deployments": "write", "metadata": "read",
}

// Repository is a repository an installation can reach.
type Repository struct {
	ID   int64
	Name string
}

// DefaultRepositories are what every installation reaches unless
// SetRepositories says otherwise.
var DefaultRepositories = []Repository{{ID: 11, Name: "app"}, {ID: 12, Name: "lib"}, {ID: 13, Name: "other"}}

// SetRepositories sets the repositories installation id can reach.
func (s *Server) SetRepositories(id int64, repos []Repository) {
	s.mu.Lock()
	s.repos[id] = repos
	s.mu.Unlock()
}

func (s *Server) installationRepos(id int64) []Repository {
	if r, ok := s.repos[id]; ok {
		return r
	}
	return DefaultRepositories
}

// SetInstallation sets what installation id has granted the App. nil means
// the App is not installed there (GitHub answers 404).
func (s *Server) SetInstallation(id int64, perms map[string]string) {
	s.mu.Lock()
	s.grants[id] = perms
	s.mu.Unlock()
}

// SetAccount puts installation id on the account with accountID, as listed
// by GET /app/installations.
func (s *Server) SetAccount(id, accountID int64) {
	s.mu.Lock()
	if s.accounts == nil {
		s.accounts = map[int64]int64{}
	}
	s.accounts[id] = accountID
	s.mu.Unlock()
}

func (s *Server) listInstallations(w http.ResponseWriter, r *http.Request) {
	if msg := s.checkAppJWT(r); msg != "" {
		ghError(w, http.StatusUnauthorized, msg)
		return
	}
	out := []map[string]any{}
	if r.URL.Query().Get("page") == "1" {
		s.mu.Lock()
		for id, account := range s.accounts {
			if _, ok := s.installation(id); ok {
				out = append(out, map[string]any{"id": id, "account": map[string]any{"id": account}})
			}
		}
		s.mu.Unlock()
	}
	writeJSON(w, http.StatusOK, out)
}

// UserAgents returns how often each User-Agent header was seen.
func (s *Server) UserAgents() map[string]int {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := map[string]int{}
	for k, v := range s.userAgents {
		out[k] = v
	}
	return out
}

// installation returns the grants for id and whether the App is installed.
// Callers hold s.mu.
func (s *Server) installation(id int64) (map[string]string, bool) {
	g, listed := s.grants[id]
	if !listed {
		return DefaultGrants, true
	}
	return g, g != nil
}

func (s *Server) getInstallation(w http.ResponseWriter, r *http.Request) {
	if msg := s.checkAppJWT(r); msg != "" {
		ghError(w, http.StatusUnauthorized, msg)
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		ghError(w, http.StatusNotFound, "Not Found")
		return
	}
	s.mu.Lock()
	g, ok := s.installation(id)
	s.mu.Unlock()
	if !ok {
		ghError(w, http.StatusNotFound, "Not Found")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"id": id, "app_id": s.AppID, "permissions": g})
}

var accessRank = map[string]int{"read": 1, "write": 2, "admin": 3}

// Close stops the server.
func (s *Server) Close() { _ = s.srv.Close() }

// AddKey makes the App accept JWTs signed by key, like uploading a second key
// in the App settings before a rotation.
func (s *Server) AddKey(key *rsa.PublicKey) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.keys = append(s.keys, key)
}

// FailNextMints makes the next n mint calls return HTTP 500.
func (s *Server) FailNextMints(n int) { s.mu.Lock(); s.failMint = n; s.mu.Unlock() }

// FailNextRevokes makes the next n revoke calls return HTTP 500.
func (s *Server) FailNextRevokes(n int) { s.mu.Lock(); s.failRevoke = n; s.mu.Unlock() }

// Tokens returns copies of every token issued so far, oldest first.
func (s *Server) Tokens() []Token {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]Token, 0, len(s.order))
	for _, v := range s.order {
		out = append(out, *s.tokens[v])
	}
	return out
}

// Token returns the issued token with this value, if any.
func (s *Server) Token(value string) (Token, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	t, ok := s.tokens[value]
	if !ok {
		return Token{}, false
	}
	return *t, true
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func ghError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"message": msg, "documentation_url": "https://docs.github.com/rest"})
}

func bearer(r *http.Request) string {
	h := r.Header.Get("Authorization")
	for _, p := range []string{"Bearer ", "bearer ", "token "} {
		if strings.HasPrefix(h, p) {
			return strings.TrimPrefix(h, p)
		}
	}
	return ""
}

// checkAppJWT validates the App JWT the way GitHub does. It returns a message
// for a 401 response, or "" when the JWT is good.
func (s *Server) checkAppJWT(r *http.Request) string {
	raw := bearer(r)
	if raw == "" {
		return "A JSON web token could not be decoded"
	}
	s.mu.Lock()
	keys := append([]*rsa.PublicKey(nil), s.keys...)
	s.mu.Unlock()
	for _, k := range keys {
		claims := &jwt.RegisteredClaims{}
		tok, err := jwt.ParseWithClaims(raw, claims, func(*jwt.Token) (any, error) { return k, nil },
			jwt.WithValidMethods([]string{"RS256"}), jwt.WithTimeFunc(s.now), jwt.WithIssuedAt(), jwt.WithLeeway(60*time.Second))
		if err != nil || !tok.Valid {
			continue
		}
		if claims.Issuer != strconv.FormatInt(s.AppID, 10) {
			return "'Issuer' claim ('iss') must be an Integer and match the App ID"
		}
		if claims.ExpiresAt == nil || claims.IssuedAt == nil || claims.ExpiresAt.Sub(claims.IssuedAt.Time) > 10*time.Minute+time.Minute {
			return "'Expiration time' claim ('exp') is too far in the future"
		}
		return ""
	}
	return "A JSON web token could not be decoded"
}

func (s *Server) getApp(w http.ResponseWriter, r *http.Request) {
	if msg := s.checkAppJWT(r); msg != "" {
		ghError(w, http.StatusUnauthorized, msg)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"id": s.AppID, "slug": "fake-app", "name": "Fake App"})
}

func (s *Server) mint(w http.ResponseWriter, r *http.Request) {
	if msg := s.checkAppJWT(r); msg != "" {
		ghError(w, http.StatusUnauthorized, msg)
		return
	}
	s.mu.Lock()
	if s.failMint > 0 {
		s.failMint--
		s.mu.Unlock()
		ghError(w, http.StatusInternalServerError, "injected failure")
		return
	}
	s.mu.Unlock()
	inst, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		ghError(w, http.StatusNotFound, "Not Found")
		return
	}
	var body struct {
		Permissions   map[string]string `json:"permissions"`
		Repositories  []string          `json:"repositories"`
		RepositoryIDs []int64           `json:"repository_ids"`
	}
	if r.Body != nil {
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			ghError(w, http.StatusBadRequest, "Problems parsing JSON")
			return
		}
	}
	s.mu.Lock()
	g, installed := s.installation(inst)
	s.mu.Unlock()
	if !installed {
		ghError(w, http.StatusNotFound, "Not Found")
		return
	}
	for name, want := range body.Permissions {
		if accessRank[g[name]] < accessRank[want] {
			ghError(w, http.StatusUnprocessableEntity, "The permissions requested are not granted to this installation.")
			return
		}
	}
	if len(body.Repositories)+len(body.RepositoryIDs) > 500 {
		ghError(w, http.StatusUnprocessableEntity, "Too many repositories")
		return
	}
	buf := make([]byte, 18)
	_, _ = rand.Read(buf)
	now := s.now().UTC().Truncate(time.Second)
	t := &Token{
		Value:          "ghs_" + hex.EncodeToString(buf),
		InstallationID: inst,
		Permissions:    body.Permissions,
		Repositories:   body.Repositories,
		RepositoryIDs:  body.RepositoryIDs,
		IssuedAt:       now,
		ExpiresAt:      now.Add(time.Hour),
	}
	s.mu.Lock()
	s.tokens[t.Value] = t
	s.order = append(s.order, t.Value)
	s.mu.Unlock()
	writeJSON(w, http.StatusCreated, map[string]any{
		"token":                t.Value,
		"expires_at":           t.ExpiresAt.Format(time.RFC3339),
		"permissions":          t.Permissions,
		"repository_selection": map[bool]string{true: "selected", false: "all"}[len(t.Repositories)+len(t.RepositoryIDs) > 0],
	})
}

// liveToken returns the token named by the request's bearer, or nil if it is
// unknown, revoked or expired. GitHub answers 401 in all three cases.
func (s *Server) liveToken(r *http.Request) *Token {
	t, ok := s.tokens[bearer(r)]
	if !ok || t.Revoked || !s.now().Before(t.ExpiresAt) {
		return nil
	}
	return t
}

func (s *Server) revoke(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	if s.failRevoke > 0 {
		s.failRevoke--
		s.mu.Unlock()
		ghError(w, http.StatusInternalServerError, "injected failure")
		return
	}
	t := s.liveToken(r)
	if t == nil {
		s.mu.Unlock()
		ghError(w, http.StatusUnauthorized, "Bad credentials")
		return
	}
	t.Revoked = true
	s.mu.Unlock()
	w.WriteHeader(http.StatusNoContent)
}

// repositories answers GET /installation/repositories, the cheapest call that
// proves whether an installation token still works.
func (s *Server) repositories(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	t := s.liveToken(r)
	s.mu.Unlock()
	if t == nil {
		ghError(w, http.StatusUnauthorized, "Bad credentials")
		return
	}
	// A token minted without a repository list reaches the whole installation.
	s.mu.Lock()
	all := s.installationRepos(t.InstallationID)
	s.mu.Unlock()
	repos := []map[string]any{}
	for _, rp := range all {
		if len(t.Repositories)+len(t.RepositoryIDs) > 0 && !slices.Contains(t.RepositoryIDs, rp.ID) && !slices.Contains(t.Repositories, rp.Name) {
			continue
		}
		repos = append(repos, map[string]any{"id": rp.ID, "name": rp.Name, "full_name": "fake-org/" + rp.Name})
	}
	writeJSON(w, http.StatusOK, map[string]any{"total_count": len(repos), "repositories": repos})
}
