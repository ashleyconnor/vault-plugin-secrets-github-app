package main

import (
	"bytes"
	"context"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

const (
	defaultBaseURL = "https://api.github.com"
	// GitHub installation tokens always live one hour; the lifetime cannot be shortened.
	maxTokenTTL = time.Hour
)

// App holds the credentials needed to act as a GitHub App.
type App struct {
	ID            int64
	PrivateKeyPEM string
	BaseURL       string
}

// MintRequest describes the token to create. Permissions must never be empty:
// an empty body would inherit every permission the installation holds.
type MintRequest struct {
	InstallationID int64
	Repositories   []string
	RepositoryIDs  []int64
	Permissions    map[string]string
}

// InstallationToken is a minted GitHub installation token.
type InstallationToken struct {
	Token       string
	ExpiresAt   time.Time
	Permissions map[string]string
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
}

type httpClient struct {
	http *http.Client
	now  func() time.Time
}

// NewHTTPClient returns a Client that talks to the GitHub REST API.
func NewHTTPClient() Client {
	return &httpClient{http: &http.Client{Timeout: 20 * time.Second}, now: time.Now}
}

func (c *httpClient) appJWT(app App) (string, error) {
	key, err := jwt.ParseRSAPrivateKeyFromPEM([]byte(app.PrivateKeyPEM))
	if err != nil {
		return "", fmt.Errorf("parsing private key: %w", err)
	}
	now := c.now()
	claims := jwt.RegisteredClaims{
		Issuer:    strconv.FormatInt(app.ID, 10),
		IssuedAt:  jwt.NewNumericDate(now.Add(-30 * time.Second)), // allow clock drift
		ExpiresAt: jwt.NewNumericDate(now.Add(9 * time.Minute)),   // GitHub max is 10m
	}
	return jwt.NewWithClaims(jwt.SigningMethodRS256, claims).SignedString(key)
}

func (c *httpClient) do(ctx context.Context, method, url, bearer string, body any) (int, []byte, error) {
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
	req.Header.Set("Authorization", "Bearer "+bearer)
	resp, err := c.http.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	out, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	return resp.StatusCode, out, err
}

func baseOrDefault(u string) string {
	if u == "" {
		return defaultBaseURL
	}
	return strings.TrimRight(u, "/")
}

func (c *httpClient) MintToken(ctx context.Context, app App, r MintRequest) (*InstallationToken, error) {
	if len(r.Permissions) == 0 {
		return nil, errors.New("refusing to mint a token with no explicit permissions")
	}
	jwtStr, err := c.appJWT(app)
	if err != nil {
		return nil, err
	}
	body := map[string]any{"permissions": r.Permissions}
	if len(r.Repositories) > 0 {
		body["repositories"] = r.Repositories
	}
	if len(r.RepositoryIDs) > 0 {
		body["repository_ids"] = r.RepositoryIDs
	}
	url := fmt.Sprintf("%s/app/installations/%d/access_tokens", baseOrDefault(app.BaseURL), r.InstallationID)
	status, out, err := c.do(ctx, http.MethodPost, url, jwtStr, body)
	if err != nil {
		return nil, err
	}
	if status != http.StatusCreated {
		return nil, fmt.Errorf("github mint failed: HTTP %d: %s", status, truncate(out))
	}
	var parsed struct {
		Token       string            `json:"token"`
		ExpiresAt   time.Time         `json:"expires_at"`
		Permissions map[string]string `json:"permissions"`
	}
	if err := json.Unmarshal(out, &parsed); err != nil || parsed.Token == "" {
		return nil, errors.New("github mint returned an unreadable response")
	}
	return &InstallationToken{Token: parsed.Token, ExpiresAt: parsed.ExpiresAt, Permissions: parsed.Permissions}, nil
}

func (c *httpClient) RevokeToken(ctx context.Context, baseURL, token string) error {
	status, out, err := c.do(ctx, http.MethodDelete, baseOrDefault(baseURL)+"/installation/token", token, nil)
	if err != nil {
		return err
	}
	switch status {
	case http.StatusNoContent, http.StatusUnauthorized: // 401: already revoked or expired
		return nil
	default:
		return fmt.Errorf("github revoke failed: HTTP %d: %s", status, truncate(out))
	}
}

func (c *httpClient) VerifyKey(ctx context.Context, app App) error {
	jwtStr, err := c.appJWT(app)
	if err != nil {
		return err
	}
	status, out, err := c.do(ctx, http.MethodGet, baseOrDefault(app.BaseURL)+"/app", jwtStr, nil)
	if err != nil {
		return err
	}
	if status != http.StatusOK {
		return fmt.Errorf("github rejected the key: HTTP %d: %s", status, truncate(out))
	}
	return nil
}

func truncate(b []byte) string {
	if len(b) > 200 {
		b = b[:200]
	}
	return string(b)
}

// keyFingerprint returns the SHA-256 fingerprint GitHub shows next to each key
// in the App settings: base64(sha256(DER public key)). It lets an operator
// confirm which key is loaded without ever reading the key back.
func keyFingerprint(privateKeyPEM string) (string, error) {
	key, err := jwt.ParseRSAPrivateKeyFromPEM([]byte(privateKeyPEM))
	if err != nil {
		return "", err
	}
	return publicFingerprint(&key.PublicKey)
}

func publicFingerprint(pub *rsa.PublicKey) (string, error) {
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(der)
	return base64.StdEncoding.EncodeToString(sum[:]), nil
}
