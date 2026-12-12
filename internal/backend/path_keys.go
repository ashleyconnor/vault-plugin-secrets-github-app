package backend

import (
	"context"
	"errors"
	"fmt"

	"github.com/hashicorp/vault/sdk/framework"
	"github.com/hashicorp/vault/sdk/logical"

	"github.com/ashleyconnor/vault-plugin-secrets-github-app/internal/github"
)

// maxKeys is GitHub's limit on private keys per App.
const maxKeys = 25

// keys returns the App's private keys, primary first.
func (c *config) keys() []string {
	return append([]string{c.PrivateKeyPEM}, c.AdditionalKeys...)
}

func (c *config) setKeys(keys []string) {
	c.PrivateKeyPEM, c.AdditionalKeys = keys[0], keys[1:]
	if len(c.AdditionalKeys) == 0 {
		c.AdditionalKeys = nil
	}
}

// keyIndex returns the position of the key named id, or -1.
func (c *config) keyIndex(id string) int {
	for i, k := range c.keys() {
		if kid, _ := github.KeyID(k); kid == id {
			return i
		}
	}
	return -1
}

// withApp runs fn with the App signed by each key in turn, primary first,
// moving on only when GitHub rejected the App JWT. A key deleted at GitHub
// before it was removed here then costs one extra request, not an outage.
func (b *backend) withApp(cfg *config, fn func(github.App) error) error {
	var err error
	for i, k := range cfg.keys() {
		app := cfg.app()
		app.PrivateKeyPEM = k
		if err = fn(app); !errors.Is(err, github.ErrAppJWTRejected) {
			if err == nil && i > 0 {
				id, _ := github.KeyID(k)
				b.Logger().Warn("GitHub rejected the primary App key; a non-primary key worked. Promote it, and remove the rejected key",
					"key_id", id, "promote", "config/keys/"+id+"/promote")
			}
			return err
		}
	}
	return err
}

func keyInfo(pemKey string, primary bool) map[string]interface{} {
	id, _ := github.KeyID(pemKey)
	fp, _ := github.KeyFingerprint(pemKey)
	return map[string]interface{}{"key_id": id, "fingerprint": fp, "primary": primary}
}

func (b *backend) pathsKeys() []*framework.Path {
	keyID := framework.GenericNameRegex("key_id")
	idField := map[string]*framework.FieldSchema{
		"key_id": {Type: framework.TypeString, Description: "Key ID, as config/keys lists it."},
	}
	return []*framework.Path{
		{
			Pattern: "config/keys/?$",
			Fields: map[string]*framework.FieldSchema{
				"private_key": {Type: framework.TypeString, Description: "App private key to add, PEM. GitHub must accept it.",
					DisplayAttrs: &framework.DisplayAttributes{Sensitive: true}},
				"primary": {Type: framework.TypeBool, Description: "Make the new key the primary (signing) key."},
			},
			Operations: map[logical.Operation]framework.OperationHandler{
				logical.ReadOperation:   &framework.PathOperation{Callback: b.keysRead},
				logical.ListOperation:   &framework.PathOperation{Callback: b.keysList},
				logical.UpdateOperation: &framework.PathOperation{Callback: b.keysAdd},
			},
			HelpSynopsis: "List the App's private keys, or add one.",
		},
		{
			Pattern: "config/keys/" + keyID + "$",
			Fields:  idField,
			Operations: map[logical.Operation]framework.OperationHandler{
				logical.ReadOperation:   &framework.PathOperation{Callback: b.keyRead},
				logical.DeleteOperation: &framework.PathOperation{Callback: b.keyDelete},
			},
			HelpSynopsis: "Read or remove one App private key.",
		},
		{
			Pattern: "config/keys/" + keyID + "/promote$",
			Fields:  idField,
			Operations: map[logical.Operation]framework.OperationHandler{
				logical.UpdateOperation: &framework.PathOperation{Callback: b.keyPromote},
			},
			HelpSynopsis: "Make a key the primary (signing) key.",
		},
	}
}

func (b *backend) configuredOrError(ctx context.Context, s logical.Storage) (*config, *logical.Response, error) {
	c, err := getConfig(ctx, s)
	if err != nil {
		return nil, nil, err
	}
	if c == nil {
		return nil, logical.ErrorResponse("not configured: write config first"), nil
	}
	return c, nil, nil
}

func (b *backend) keysRead(ctx context.Context, req *logical.Request, _ *framework.FieldData) (*logical.Response, error) {
	c, resp, err := b.configuredOrError(ctx, req.Storage)
	if c == nil {
		return resp, err
	}
	var keys []map[string]interface{}
	for i, k := range c.keys() {
		keys = append(keys, keyInfo(k, i == 0))
	}
	return &logical.Response{Data: map[string]interface{}{"keys": keys}}, nil
}

func (b *backend) keysList(ctx context.Context, req *logical.Request, _ *framework.FieldData) (*logical.Response, error) {
	c, resp, err := b.configuredOrError(ctx, req.Storage)
	if c == nil {
		return resp, err
	}
	var ids []string
	for _, k := range c.keys() {
		id, _ := github.KeyID(k)
		ids = append(ids, id)
	}
	return logical.ListResponse(ids), nil
}

func (b *backend) keyRead(ctx context.Context, req *logical.Request, d *framework.FieldData) (*logical.Response, error) {
	c, resp, err := b.configuredOrError(ctx, req.Storage)
	if c == nil {
		return resp, err
	}
	i := c.keyIndex(d.Get("key_id").(string))
	if i < 0 {
		return nil, nil
	}
	return &logical.Response{Data: keyInfo(c.keys()[i], i == 0)}, nil
}

// addKey verifies newKey with GitHub and adds it, as primary or last.
func (b *backend) addKey(ctx context.Context, c *config, newKey string, primary bool) (*logical.Response, error) {
	id, err := github.KeyID(newKey)
	if err != nil {
		return logical.ErrorResponse("private_key is not a valid RSA PEM key: %v", err), nil
	}
	if c.keyIndex(id) >= 0 {
		return logical.ErrorResponse("key %s is already configured", id), nil
	}
	if len(c.keys()) >= maxKeys {
		return logical.ErrorResponse("GitHub allows at most %d keys per App; remove one first", maxKeys), nil
	}
	candidate := c.app()
	candidate.PrivateKeyPEM = newKey
	if err := b.gh.VerifyKey(ctx, candidate); err != nil {
		return logical.ErrorResponse("GitHub did not accept the new key; nothing changed: %v", err), nil
	}
	if primary {
		c.setKeys(append([]string{newKey}, c.keys()...))
	} else {
		c.setKeys(append(c.keys(), newKey))
	}
	return nil, nil
}

func (b *backend) keysAdd(ctx context.Context, req *logical.Request, d *framework.FieldData) (*logical.Response, error) {
	c, resp, err := b.configuredOrError(ctx, req.Storage)
	if c == nil {
		return resp, err
	}
	newKey, _ := d.Get("private_key").(string)
	if newKey == "" {
		return logical.ErrorResponse("private_key is required"), nil
	}
	if resp, err := b.addKey(ctx, c, newKey, d.Get("primary").(bool)); resp != nil || err != nil {
		return resp, err
	}
	if err := putConfig(ctx, req.Storage, c); err != nil {
		return nil, err
	}
	return b.keysRead(ctx, req, d)
}

func (b *backend) keyPromote(ctx context.Context, req *logical.Request, d *framework.FieldData) (*logical.Response, error) {
	c, resp, err := b.configuredOrError(ctx, req.Storage)
	if c == nil {
		return resp, err
	}
	id := d.Get("key_id").(string)
	i := c.keyIndex(id)
	if i < 0 {
		return logical.ErrorResponse("no key %s", id), nil
	}
	keys := c.keys()
	k := keys[i]
	c.setKeys(append([]string{k}, append(keys[:i:i], keys[i+1:]...)...))
	if err := putConfig(ctx, req.Storage, c); err != nil {
		return nil, err
	}
	return b.keysRead(ctx, req, d)
}

func (b *backend) keyDelete(ctx context.Context, req *logical.Request, d *framework.FieldData) (*logical.Response, error) {
	c, resp, err := b.configuredOrError(ctx, req.Storage)
	if c == nil {
		return resp, err
	}
	id := d.Get("key_id").(string)
	i := c.keyIndex(id)
	if i < 0 {
		return nil, nil
	}
	keys := c.keys()
	if len(keys) == 1 {
		return logical.ErrorResponse("key %s is the only key; add another first", id), nil
	}
	c.setKeys(append(keys[:i:i], keys[i+1:]...))
	if err := putConfig(ctx, req.Storage, c); err != nil {
		return nil, err
	}
	resp = &logical.Response{}
	if i == 0 {
		next, _ := github.KeyID(c.PrivateKeyPEM)
		resp.AddWarning(fmt.Sprintf("Removed the primary key; %s is now primary.", next))
	}
	resp.AddWarning(fmt.Sprintf("Delete this key (fingerprint %s) in the GitHub App settings too, if you haven't.", keyInfo(keys[i], false)["fingerprint"]))
	return resp, nil
}
