//go:build integration

// Package integration runs the plugin inside a real Vault container, pointed at
// an in-process fake GitHub API (internal/fakegithub).
//
//	make integration
//
// Needs Docker. VAULT_IMAGE overrides the Vault image; PLUGIN_GOARCH overrides
// the architecture the plugin is cross-compiled for (default: this machine's,
// which matches Docker Desktop on both Apple Silicon and Intel).
package integration

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	vault "github.com/hashicorp/vault/api"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/wait"

	"github.com/ashleyconnor/vault-plugin-secrets-github-app/internal/fakegithub"
)

const (
	pluginName = "vault-plugin-secrets-github-app"
	// pluginVersion is stamped into the test build and given at registration,
	// as a release install would (`vault plugin register -version=...`).
	pluginVersion = "v0.0.0-integration"
	appID         = 4242
	rootToken     = "root"
)

var (
	gh       *fakegithub.Server
	appKey   *rsa.PrivateKey // the key GitHub (the fake) accepts
	vc       *vault.Client   // root client
	vaultCtr *testcontainers.DockerContainer
	// ghURLFromVault is the fake's base URL as seen from inside the container.
	ghURLFromVault string
)

func TestMain(m *testing.M) {
	code, err := run(m)
	if err != nil {
		fmt.Fprintln(os.Stderr, "integration setup failed:", err)
		os.Exit(1)
	}
	os.Exit(code)
}

func run(m *testing.M) (int, error) {
	ctx := context.Background()

	var err error
	if appKey, err = rsa.GenerateKey(rand.Reader, 2048); err != nil {
		return 0, err
	}
	if gh, err = fakegithub.New(appID, &appKey.PublicKey); err != nil {
		return 0, err
	}
	defer gh.Close()
	ghURLFromVault = fmt.Sprintf("http://%s:%d", testcontainers.HostInternal, gh.Port)

	bin, sum, err := buildPlugin()
	if err != nil {
		return 0, err
	}
	defer os.RemoveAll(filepath.Dir(bin))

	image := os.Getenv("VAULT_IMAGE")
	if image == "" {
		image = "hashicorp/vault:1.21"
	}
	vaultCtr, err = testcontainers.Run(ctx, image,
		testcontainers.WithCmd("server", "-dev",
			"-dev-root-token-id="+rootToken,
			"-dev-listen-address=0.0.0.0:8200",
			"-dev-plugin-dir=/vault/plugins"),
		testcontainers.WithEnv(map[string]string{"SKIP_SETCAP": "true"}),
		testcontainers.WithFiles(testcontainers.ContainerFile{
			HostFilePath: bin, ContainerFilePath: "/vault/plugins/" + pluginName, FileMode: 0o755,
		}),
		testcontainers.WithExposedPorts("8200/tcp"),
		// Lets the plugin, running inside the container, reach the fake on this host.
		testcontainers.WithHostPortAccess(gh.Port),
		testcontainers.WithWaitStrategy(wait.ForHTTP("/v1/sys/health").WithPort("8200/tcp").WithStartupTimeout(60*time.Second)),
	)
	if err != nil {
		return 0, fmt.Errorf("starting vault: %w", err)
	}
	defer func() { _ = vaultCtr.Terminate(context.Background()) }()

	endpoint, err := vaultCtr.PortEndpoint(ctx, "8200/tcp", "http")
	if err != nil {
		return 0, err
	}
	cfg := vault.DefaultConfig()
	cfg.Address = endpoint
	// The API client retries 5xx by default, which would hide injected GitHub failures.
	cfg.MaxRetries = 0
	if vc, err = vault.NewClient(cfg); err != nil {
		return 0, err
	}
	vc.SetToken(rootToken)

	// Register explicitly by checksum, as a production install would.
	if err := vc.Sys().RegisterPluginWithContext(ctx, &vault.RegisterPluginInput{
		Name: pluginName, Type: vault.PluginTypeSecrets, Command: pluginName, SHA256: sum,
		Version: pluginVersion,
	}); err != nil {
		return 0, fmt.Errorf("registering plugin: %w", err)
	}

	code := m.Run()
	if code != 0 {
		dumpVaultLogs()
	}
	return code, nil
}

// buildPlugin cross-compiles the plugin for Linux and returns its path and sha256.
func buildPlugin() (string, string, error) {
	dir, err := os.MkdirTemp("", "github-app-plugin-")
	if err != nil {
		return "", "", err
	}
	bin := filepath.Join(dir, pluginName)
	arch := os.Getenv("PLUGIN_GOARCH")
	if arch == "" {
		arch = runtime.GOARCH
	}
	cmd := exec.Command("go", "build",
		"-ldflags", "-X github.com/ashleyconnor/vault-plugin-secrets-github-app/internal/version.Version="+pluginVersion,
		"-o", bin, "./cmd/"+pluginName)
	cmd.Dir = ".." // module root
	cmd.Env = append(os.Environ(), "GOOS=linux", "GOARCH="+arch, "CGO_ENABLED=0")
	if out, err := cmd.CombinedOutput(); err != nil {
		return "", "", fmt.Errorf("building plugin: %v\n%s", err, out)
	}
	f, err := os.Open(bin)
	if err != nil {
		return "", "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", "", err
	}
	return bin, hex.EncodeToString(h.Sum(nil)), nil
}

func dumpVaultLogs() {
	rc, err := vaultCtr.Logs(context.Background())
	if err != nil {
		return
	}
	defer rc.Close()
	b, _ := io.ReadAll(rc)
	lines := strings.Split(string(b), "\n")
	if len(lines) > 80 {
		lines = lines[len(lines)-80:]
	}
	fmt.Fprintln(os.Stderr, "---- last vault log lines ----\n"+strings.Join(lines, "\n"))
}

// ---- helpers ----

func keyPEM(k *rsa.PrivateKey) string {
	return string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(k)}))
}

func pubPEM(k *rsa.PublicKey) string {
	der, _ := x509.MarshalPKIXPublicKey(k)
	return string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
}

// mount enables a fresh copy of the plugin for one test, configured against
// the fake, and disables it afterwards.
func mount(t *testing.T) string {
	t.Helper()
	path := "github-app-" + strings.ToLower(strings.NewReplacer("/", "-", "_", "-").Replace(t.Name()))
	if len(path) > 60 {
		path = path[:60]
	}
	ctx := context.Background()
	if err := vc.Sys().MountWithContext(ctx, path, &vault.MountInput{Type: pluginName, Config: vault.MountConfigInput{PluginVersion: pluginVersion}}); err != nil {
		t.Fatalf("mount: %v", err)
	}
	t.Cleanup(func() { _ = vc.Sys().UnmountWithContext(context.Background(), path) })
	// The fake GitHub is plain HTTP, which needs the explicit opt-in.
	write(t, path+"/config", map[string]any{
		"app_id": appID, "private_key": keyPEM(appKey), "base_url": ghURLFromVault, "allow_insecure_base_url": true,
	})
	return path
}

func write(t *testing.T, path string, data map[string]any) *vault.Secret {
	t.Helper()
	s, err := vc.Logical().WriteWithContext(context.Background(), path, data)
	if err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
	return s
}

func read(t *testing.T, c *vault.Client, path string) *vault.Secret {
	t.Helper()
	s, err := c.Logical().ReadWithContext(context.Background(), path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	if s == nil {
		t.Fatalf("read %s: empty response", path)
	}
	return s
}

// mintedToken returns the fake's record for the token in a Vault response.
func mintedToken(t *testing.T, s *vault.Secret) fakegithub.Token {
	t.Helper()
	v, _ := s.Data["token"].(string)
	tok, ok := gh.Token(v)
	if !ok {
		t.Fatalf("Vault returned a token the fake never issued: %q", v)
	}
	return tok
}

// eventually polls cond until it holds or the timeout passes.
func eventually(t *testing.T, timeout time.Duration, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(250 * time.Millisecond)
	}
	t.Fatalf("timed out after %s waiting for %s", timeout, what)
}

func revoked(value string) func() bool {
	return func() bool { tok, _ := gh.Token(value); return tok.Revoked }
}
