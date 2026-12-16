// Package backend is the Vault secrets engine: configuration, roles, token
// issue and revocation, the run index and the role usage report.
package backend

import (
	"context"
	"strings"
	"time"

	"github.com/hashicorp/vault/sdk/framework"
	"github.com/hashicorp/vault/sdk/helper/consts"
	"github.com/hashicorp/vault/sdk/logical"

	"github.com/ashleyconnor/vault-plugin-secrets-github-app/internal/github"
	"github.com/ashleyconnor/vault-plugin-secrets-github-app/internal/telemetry"
	"github.com/ashleyconnor/vault-plugin-secrets-github-app/internal/version"
)

const secretTypeToken = "github_token"

// Storage layout.
const (
	storageConfig   = "config"
	storageRolePfx  = "role/"
	storageStatsPfx = "role-stats/"
	storageRunPfx   = "run/"
	// storageRunClosedPfx records revoked (closed) runs; see path_runs.go.
	storageRunClosedPfx = "run-closed/"
)

type backend struct {
	*framework.Backend
	gh            github.Client
	now           func() time.Time
	installations installationCache
	// metrics serves <mount>/metrics; nil until Factory sets telemetry up.
	metrics *telemetry.Provider
}

// Factory is the entry point Vault calls to build the backend.
func Factory(ctx context.Context, conf *logical.BackendConfig) (logical.Backend, error) {
	b := newBackend(github.NewHTTPClient())
	if err := b.Setup(ctx, conf); err != nil {
		return nil, err
	}
	// One Provider per plugin process, shared by every mount it serves. A
	// bad OTEL_* setting must not stop the secrets engine from mounting:
	// log it and run without metrics.
	p, err := telemetry.Setup(context.WithoutCancel(ctx), telemetry.Config{ServiceName: telemetryServiceName})
	if err != nil {
		b.Logger().Error("metrics are disabled: telemetry setup failed", "error", err)
	} else if p.Pushing {
		b.Logger().Debug("pushing metrics over OTLP")
	}
	b.metrics = p
	return b, nil
}

// telemetryServiceName is the OpenTelemetry service.name of the plugin.
const telemetryServiceName = "vault-plugin-secrets-github-app"

// HandleRequest tags the request's context with its mount, so every metric
// recorded while serving it (GitHub calls included) carries the mount.
func (b *backend) HandleRequest(ctx context.Context, req *logical.Request) (*logical.Response, error) {
	return b.Backend.HandleRequest(telemetry.WithMount(ctx, req.MountPoint), req)
}

func newBackend(gh github.Client) *backend {
	b := &backend{gh: gh, now: time.Now}
	b.Backend = &framework.Backend{
		Help:        strings.TrimSpace(backendHelp),
		BackendType: logical.TypeLogical,
		// Reported to Vault so `vault plugin register -version=...` and
		// versioned upgrades work (Vault 1.12+). Empty for development builds.
		RunningVersion: version.Version,
		PathsSpecial: &logical.Paths{
			// The App private key and the run index (which
			// holds live tokens so a run can be revoked) are seal-wrapped.
			SealWrapStorage: []string{storageConfig, storageRunPfx},
			// Leases are local to a cluster, so the index of them is too, and
			// so are the closures that stop a revoked run minting more.
			LocalStorage: []string{storageRunPfx, storageRunClosedPfx},
		},
		Paths: framework.PathAppend(
			b.pathsConfig(),
			b.pathsKeys(),
			b.pathsRole(),
			[]*framework.Path{b.pathToken()},
			b.pathsRun(),
			[]*framework.Path{b.pathRoleReport()},
			[]*framework.Path{b.pathMetrics()},
		),
		Secrets:      []*framework.Secret{b.tokenSecret()},
		PeriodicFunc: b.periodic,
	}
	return b
}

// periodic drops run-index entries for tokens GitHub has already expired.
func (b *backend) periodic(ctx context.Context, req *logical.Request) error {
	// Standbys cannot write storage; the active node does the sweep.
	if b.System().ReplicationState().HasState(consts.ReplicationPerformanceStandby) {
		return nil
	}
	return b.pruneRunIndex(ctx, req.Storage)
}

const backendHelp = `
The github-app backend mints short-lived GitHub App installation tokens from named
roles and revokes them at GitHub when the Vault lease is revoked. Tokens issued
to a GitHub Actions run are indexed by run_id, so a whole run can be revoked at
once through runs/<run_id>/revoke (which the webhook relay calls when
GitHub reports a workflow_run as completed).
`
