package main

import (
	"context"
	"encoding/json"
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
