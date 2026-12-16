package github

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/golang-jwt/jwt/v5"
)

func TestHTTPClientMintShape(t *testing.T) {
	var gotPath, gotAuth string
	var gotBody map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath, gotAuth = r.URL.Path, r.Header.Get("Authorization")
		_ = json.NewDecoder(r.Body).Decode(&gotBody)
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"token":"ghs_x","expires_at":"2030-01-01T00:00:00Z","permissions":{"contents":"read"}}`))
	}))
	defer srv.Close()

	key := newKeyPEM(t)
	app := App{ID: 99, PrivateKeyPEM: key, BaseURL: srv.URL}
	tok, err := NewHTTPClient().MintToken(context.Background(), app, MintRequest{
		InstallationID: 5, RepositoryIDs: []int64{1}, Permissions: map[string]string{"contents": "read"}})
	if err != nil || tok.Token != "ghs_x" {
		t.Fatalf("mint failed: %v %+v", err, tok)
	}
	if gotPath != "/app/installations/5/access_tokens" {
		t.Errorf("path = %s", gotPath)
	}
	if gotBody["permissions"] == nil || gotBody["repository_ids"] == nil {
		t.Errorf("scope missing from request body: %v", gotBody)
	}
	// The bearer must be an RS256 JWT issued by the app that verifies against the key.
	raw := strings.TrimPrefix(gotAuth, "Bearer ")
	pub, _ := jwt.ParseRSAPrivateKeyFromPEM([]byte(key))
	parsed, err := jwt.Parse(raw, func(*jwt.Token) (any, error) { return &pub.PublicKey, nil }, jwt.WithValidMethods([]string{"RS256"}))
	if err != nil || !parsed.Valid {
		t.Fatalf("app JWT invalid: %v", err)
	}
	if iss, _ := parsed.Claims.GetIssuer(); iss != "99" {
		t.Errorf("iss = %q", iss)
	}
}

func TestHTTPClientRefusesEmptyPermissions(t *testing.T) {
	_, err := NewHTTPClient().MintToken(context.Background(), App{ID: 1, PrivateKeyPEM: newKeyPEM(t)}, MintRequest{InstallationID: 1})
	if err == nil {
		t.Fatal("a mint with no permissions would inherit everything and must be refused")
	}
}

func newKeyPEM(t *testing.T) string {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(k)}))
}

func TestHTTPClientRevoke(t *testing.T) {
	for status, wantErr := range map[int]bool{204: false, 401: false, 500: true} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodDelete || r.URL.Path != "/installation/token" || r.Header.Get("Authorization") != "Bearer ghs_t" {
				t.Errorf("bad revoke request: %s %s %s", r.Method, r.URL.Path, r.Header.Get("Authorization"))
			}
			w.WriteHeader(status)
		}))
		err := NewHTTPClient().RevokeToken(context.Background(), srv.URL, "ghs_t")
		srv.Close()
		if (err != nil) != wantErr {
			t.Errorf("status %d: err=%v wantErr=%v", status, err, wantErr)
		}
	}
}

func TestHTTPClientSendsUserAgent(t *testing.T) {
	var ua string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ua = r.Header.Get("User-Agent")
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	if err := NewHTTPClient().VerifyKey(context.Background(), App{ID: 1, PrivateKeyPEM: newKeyPEM(t), BaseURL: srv.URL}); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(ua, "vault-plugin-secrets-github-app/") {
		t.Errorf("User-Agent = %q", ua)
	}
}

func TestHTTPClientInstallationPermissions(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/app/installations/5":
			_, _ = w.Write([]byte(`{"id":5,"permissions":{"contents":"write","metadata":"read"}}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()
	app := App{ID: 1, PrivateKeyPEM: newKeyPEM(t), BaseURL: srv.URL}
	got, err := NewHTTPClient().InstallationPermissions(context.Background(), app, 5)
	if err != nil || got["contents"] != "write" {
		t.Fatalf("got %v, %v", got, err)
	}
	if _, err := NewHTTPClient().InstallationPermissions(context.Background(), app, 6); !errors.Is(err, ErrInstallationNotFound) {
		t.Fatalf("404 should be ErrInstallationNotFound, got %v", err)
	}
}

func TestMissingPermissions(t *testing.T) {
	granted := map[string]string{"contents": "write", "administration": "admin", "metadata": "read"}
	got := MissingPermissions(map[string]string{
		"contents": "read", "administration": "write", "metadata": "write", "issues": "read",
	}, granted)
	want := []string{"issues=read (not granted to the installation)", "metadata=write (installation has read)"}
	if strings.Join(got, ";") != strings.Join(want, ";") {
		t.Fatalf("got %v, want %v", got, want)
	}
}

// InstallationRepositories mints a metadata-only token, pages through the
// listing with it, and deletes it, even when a page fails.
func TestHTTPClientInstallationRepositories(t *testing.T) {
	for _, failPage2 := range []bool{false, true} {
		var minted map[string]any
		var revoked bool
		var pages []string
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch {
			case r.Method == http.MethodPost && r.URL.Path == "/app/installations/7/access_tokens":
				_ = json.NewDecoder(r.Body).Decode(&minted)
				w.WriteHeader(http.StatusCreated)
				_, _ = w.Write([]byte(`{"token":"ghs_list","expires_at":"2030-01-01T00:00:00Z"}`))
			case r.Method == http.MethodGet && r.URL.Path == "/installation/repositories":
				if r.Header.Get("Authorization") != "Bearer ghs_list" {
					t.Errorf("listing must use the minted token")
				}
				page := r.URL.Query().Get("page")
				pages = append(pages, page)
				if page == "1" {
					repos := make([]string, 100)
					for i := range repos {
						repos[i] = fmt.Sprintf(`{"id":%d,"name":"r%d"}`, i+1, i+1)
					}
					fmt.Fprintf(w, `{"total_count":101,"repositories":[%s]}`, strings.Join(repos, ","))
					return
				}
				if failPage2 {
					w.WriteHeader(http.StatusBadGateway)
					return
				}
				_, _ = w.Write([]byte(`{"total_count":101,"repositories":[{"id":943714310,"name":"plexy","full_name":"o/plexy"}]}`))
			case r.Method == http.MethodDelete && r.URL.Path == "/installation/token":
				revoked = true
				w.WriteHeader(http.StatusNoContent)
			default:
				t.Errorf("unexpected %s %s", r.Method, r.URL)
			}
		}))
		app := App{ID: 1, PrivateKeyPEM: newKeyPEM(t), BaseURL: srv.URL}
		repos, err := NewHTTPClient().InstallationRepositories(context.Background(), app, 7)
		srv.Close()
		if p, _ := minted["permissions"].(map[string]any); len(p) != 1 || p["metadata"] != "read" {
			t.Errorf("listing token should ask for metadata=read only, got %v", minted["permissions"])
		}
		if !revoked {
			t.Errorf("failPage2=%v: listing token was not deleted", failPage2)
		}
		if failPage2 {
			if err == nil {
				t.Error("a failed page should fail the listing")
			}
			continue
		}
		if err != nil || len(repos) != 101 || repos[100].ID != 943714310 || strings.Join(pages, ",") != "1,2" {
			t.Fatalf("repos=%d pages=%v err=%v", len(repos), pages, err)
		}
	}
}

func TestUnknownRepositoryIDs(t *testing.T) {
	repos := []Repository{{ID: 1, Name: "plexy"}, {ID: 2, Name: "instaboxd"}}
	if bad := UnknownRepositoryIDs(repos, []int64{1, 3, 2}); fmt.Sprint(bad) != "[3]" {
		t.Fatalf("bad=%v", bad)
	}
}

func TestHTTPClientRefusesAllReposWithoutOptIn(t *testing.T) {
	_, err := NewHTTPClient().MintToken(context.Background(), App{ID: 1, PrivateKeyPEM: newKeyPEM(t)},
		MintRequest{InstallationID: 1, Permissions: map[string]string{"contents": "read"}})
	if err == nil || !strings.Contains(err.Error(), "AllRepositories") {
		t.Fatalf("a mint with no repository_ids reaches every repo and needs AllRepositories, got %v", err)
	}
}

// The App JWT must never follow a redirect to another host.
func TestHTTPClientDoesNotFollowRedirects(t *testing.T) {
	var leaked string
	sink := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		leaked = r.Header.Get("Authorization") + r.URL.Path
		w.WriteHeader(http.StatusCreated)
	}))
	defer sink.Close()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, sink.URL+r.URL.Path, http.StatusTemporaryRedirect)
	}))
	defer srv.Close()
	_, err := NewHTTPClient().MintToken(context.Background(), App{ID: 1, PrivateKeyPEM: newKeyPEM(t), BaseURL: srv.URL},
		MintRequest{InstallationID: 1, RepositoryIDs: []int64{1}, Permissions: map[string]string{"contents": "read"}})
	if err == nil || !strings.Contains(err.Error(), "HTTP 307") {
		t.Fatalf("a redirect should fail the mint, got %v", err)
	}
	if leaked != "" {
		t.Fatalf("the redirect was followed: %q", leaked)
	}
}

// Error bodies reach Vault callers: only GitHub's message field is repeated.
func TestHTTPClientDoesNotEchoBodies(t *testing.T) {
	for body, want := range map[string]string{
		`{"message":"Bad credentials","documentation_url":"x"}`: "Bad credentials",
		`<html>internal admin page: secret=hunter2</html>`:      "(no GitHub error message)",
		`{"access_key":"AKIA...","secret":"hunter2"}`:           "(no GitHub error message)",
	} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(body))
		}))
		err := NewHTTPClient().VerifyKey(context.Background(), App{ID: 1, PrivateKeyPEM: newKeyPEM(t), BaseURL: srv.URL})
		srv.Close()
		if err == nil || !strings.Contains(err.Error(), want) || strings.Contains(err.Error(), "hunter2") {
			t.Errorf("body %q: got error %v, want it to contain %q only", body, err, want)
		}
	}
}

func TestValidateBaseURL(t *testing.T) {
	for u, ok := range map[string]bool{
		"":                                 true,
		"https://api.github.com":           true,
		"https://ghe.example.com/api/v3":   true,
		"http://ghe.example.com/api/v3":    false,
		"https://":                         false,
		"https://user:pw@ghe.example.com":  false,
		"https://ghe.example.com/api?x=1":  false,
		"https://ghe.example.com/api#frag": false,
		"file:///etc/passwd":               false,
		"gopher://ghe.example.com":         false,
	} {
		if err := ValidateBaseURL(u, false); (err == nil) != ok {
			t.Errorf("ValidateBaseURL(%q) = %v, want ok=%v", u, err, ok)
		}
	}
	if err := ValidateBaseURL("http://127.0.0.1:8080", true); err != nil {
		t.Errorf("http with allowInsecure should pass: %v", err)
	}
}

func TestHTTPClientMarksRejectedJWT(t *testing.T) {
	status := http.StatusUnauthorized
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(status)
		_, _ = w.Write([]byte(`{"message":"A JSON web token could not be decoded"}`))
	}))
	defer srv.Close()
	app := App{ID: 1, PrivateKeyPEM: newKeyPEM(t), BaseURL: srv.URL}
	req := MintRequest{InstallationID: 1, RepositoryIDs: []int64{1}, Permissions: map[string]string{"contents": "read"}}
	c := NewHTTPClient()
	if _, err := c.MintToken(context.Background(), app, req); !errors.Is(err, ErrAppJWTRejected) || !strings.Contains(err.Error(), "HTTP 401") {
		t.Fatalf("mint 401: %v", err)
	}
	if err := c.VerifyKey(context.Background(), app); !errors.Is(err, ErrAppJWTRejected) {
		t.Fatalf("verify 401: %v", err)
	}
	if _, err := c.InstallationPermissions(context.Background(), app, 1); !errors.Is(err, ErrAppJWTRejected) {
		t.Fatalf("installation 401: %v", err)
	}
	status = http.StatusForbidden
	if _, err := c.MintToken(context.Background(), app, req); err == nil || errors.Is(err, ErrAppJWTRejected) {
		t.Fatalf("a 403 is not a rejected JWT: %v", err)
	}
}

func TestHTTPClientInstallationForAccount(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/app/installations" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		// Page 1 is full, so the client must ask for page 2.
		var items []string
		if r.URL.Query().Get("page") == "1" {
			for i := range 100 {
				items = append(items, fmt.Sprintf(`{"id":%d,"account":{"id":%d}}`, i+1, i+1000))
			}
		} else {
			items = []string{`{"id":500,"account":{"id":77}}`}
		}
		_, _ = w.Write([]byte("[" + strings.Join(items, ",") + "]"))
	}))
	defer srv.Close()
	app := App{ID: 1, PrivateKeyPEM: newKeyPEM(t), BaseURL: srv.URL}
	c := NewHTTPClient()
	if id, err := c.InstallationForAccount(context.Background(), app, 1005); err != nil || id != 6 {
		t.Fatalf("page 1: %d, %v", id, err)
	}
	if id, err := c.InstallationForAccount(context.Background(), app, 77); err != nil || id != 500 {
		t.Fatalf("page 2: %d, %v", id, err)
	}
	if _, err := c.InstallationForAccount(context.Background(), app, 1); !errors.Is(err, ErrInstallationNotFound) {
		t.Fatalf("unknown account: %v", err)
	}
	// A mint 404 (installation gone) is ErrInstallationNotFound too.
	_, err := c.MintToken(context.Background(), app, MintRequest{InstallationID: 9, RepositoryIDs: []int64{1}, Permissions: map[string]string{"contents": "read"}})
	if !errors.Is(err, ErrInstallationNotFound) {
		t.Fatalf("mint 404: %v", err)
	}
}
