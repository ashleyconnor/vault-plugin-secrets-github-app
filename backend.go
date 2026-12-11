package main

import (
	"context"
	"strings"

	"github.com/hashicorp/vault/sdk/framework"
	"github.com/hashicorp/vault/sdk/logical"
)

const secretTypeToken = "github_token"

type backend struct {
	*framework.Backend
	gh Client
}

// Factory is the entry point Vault calls to build the backend.
func Factory(ctx context.Context, conf *logical.BackendConfig) (logical.Backend, error) {
	b := newBackend(NewHTTPClient())
	if err := b.Setup(ctx, conf); err != nil {
		return nil, err
	}
	return b, nil
}

func newBackend(gh Client) *backend {
	b := &backend{gh: gh}
	b.Backend = &framework.Backend{
		Help:        strings.TrimSpace(backendHelp),
		BackendType: logical.TypeLogical,
		PathsSpecial: &logical.Paths{
			SealWrapStorage: []string{pathConfig}, // the App private key lives here
		},
		Paths: framework.PathAppend(
			[]*framework.Path{
				b.pathConfig(),
				b.pathConfigRotate(),
				b.pathRoleList(),
				b.pathRole(),
				b.pathToken(),
			},
		),
		Secrets: []*framework.Secret{b.tokenSecret()},
	}
	return b
}

const backendHelp = `
The ghapp backend mints short-lived GitHub App installation tokens from named
roles and revokes them at GitHub when the Vault lease is revoked.
`
