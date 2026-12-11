package main

import (
	"context"
	"errors"
	"fmt"

	"github.com/hashicorp/vault/sdk/framework"
	"github.com/hashicorp/vault/sdk/logical"
)

const pathConfig = "config"

type config struct {
	AppID         int64  `json:"app_id"`
	PrivateKeyPEM string `json:"private_key"`
	BaseURL       string `json:"base_url"`
}

func (c *config) app() App {
	return App{ID: c.AppID, PrivateKeyPEM: c.PrivateKeyPEM, BaseURL: c.BaseURL}
}

func getConfig(ctx context.Context, s logical.Storage) (*config, error) {
	entry, err := s.Get(ctx, pathConfig)
	if err != nil || entry == nil {
		return nil, err
	}
	c := &config{}
	if err := entry.DecodeJSON(c); err != nil {
		return nil, err
	}
	return c, nil
}

func putConfig(ctx context.Context, s logical.Storage, c *config) error {
	entry, err := logical.StorageEntryJSON(pathConfig, c)
	if err != nil {
		return err
	}
	return s.Put(ctx, entry)
}

func (b *backend) pathConfig() *framework.Path {
	return &framework.Path{
		Pattern: "config",
		Fields: map[string]*framework.FieldSchema{
			"app_id": {Type: framework.TypeInt, Description: "GitHub App ID."},
			"private_key": {
				Type:         framework.TypeString,
				Description:  "App private key, PEM (PKCS#1 or PKCS#8). Write-only.",
				DisplayAttrs: &framework.DisplayAttributes{Sensitive: true},
			},
			"base_url": {Type: framework.TypeString, Description: "GitHub API base URL (GHES). Defaults to https://api.github.com."},
		},
		Operations: map[logical.Operation]framework.OperationHandler{
			logical.UpdateOperation: &framework.PathOperation{Callback: b.configWrite},
			logical.CreateOperation: &framework.PathOperation{Callback: b.configWrite},
			logical.ReadOperation:   &framework.PathOperation{Callback: b.configRead},
			logical.DeleteOperation: &framework.PathOperation{Callback: b.configDelete},
		},
		ExistenceCheck: func(ctx context.Context, req *logical.Request, _ *framework.FieldData) (bool, error) {
			c, err := getConfig(ctx, req.Storage)
			return c != nil, err
		},
		HelpSynopsis: "Configure the GitHub App credentials.",
	}
}

func (b *backend) configWrite(ctx context.Context, req *logical.Request, d *framework.FieldData) (*logical.Response, error) {
	c, err := getConfig(ctx, req.Storage)
	if err != nil {
		return nil, err
	}
	if c == nil {
		c = &config{}
	}
	if v, ok := d.GetOk("app_id"); ok {
		c.AppID = int64(v.(int))
	}
	if v, ok := d.GetOk("private_key"); ok {
		c.PrivateKeyPEM = v.(string)
	}
	if v, ok := d.GetOk("base_url"); ok {
		c.BaseURL = v.(string)
	}
	if c.AppID <= 0 {
		return logical.ErrorResponse("app_id is required"), nil
	}
	if _, err := keyFingerprint(c.PrivateKeyPEM); err != nil {
		return logical.ErrorResponse("private_key is not a valid RSA PEM key: %v", err), nil
	}
	if err := putConfig(ctx, req.Storage, c); err != nil {
		return nil, err
	}
	return nil, nil
}

// configRead never returns the key. The fingerprint matches the one GitHub
// shows in the App settings, so operators can confirm which key is loaded.
func (b *backend) configRead(ctx context.Context, req *logical.Request, _ *framework.FieldData) (*logical.Response, error) {
	c, err := getConfig(ctx, req.Storage)
	if err != nil || c == nil {
		return nil, err
	}
	fp, _ := keyFingerprint(c.PrivateKeyPEM)
	return &logical.Response{Data: map[string]interface{}{
		"app_id":                  c.AppID,
		"base_url":                c.BaseURL,
		"private_key_fingerprint": fp,
	}}, nil
}

func (b *backend) configDelete(ctx context.Context, req *logical.Request, _ *framework.FieldData) (*logical.Response, error) {
	return nil, req.Storage.Delete(ctx, pathConfig)
}

// pathConfigRotate swaps in a new App private key, but only after GitHub has
// accepted it. GitHub has no API to create or delete keys, so the operator
// generates the new key in the App settings (up to 25 may coexist), writes it
// here, and deletes the old key in the UI afterwards.
func (b *backend) pathConfigRotate() *framework.Path {
	return &framework.Path{
		Pattern: "config/rotate",
		Fields: map[string]*framework.FieldSchema{
			"private_key": {Type: framework.TypeString, Description: "New App private key, PEM.", Required: true,
				DisplayAttrs: &framework.DisplayAttributes{Sensitive: true}},
		},
		Operations: map[logical.Operation]framework.OperationHandler{
			logical.UpdateOperation: &framework.PathOperation{Callback: b.configRotate},
		},
		HelpSynopsis: "Verify a new App private key with GitHub, then promote it.",
	}
}

func (b *backend) configRotate(ctx context.Context, req *logical.Request, d *framework.FieldData) (*logical.Response, error) {
	c, err := getConfig(ctx, req.Storage)
	if err != nil {
		return nil, err
	}
	if c == nil {
		return logical.ErrorResponse("not configured: write config first"), nil
	}
	newKey, _ := d.Get("private_key").(string)
	newFP, err := keyFingerprint(newKey)
	if err != nil {
		return logical.ErrorResponse("private_key is not a valid RSA PEM key: %v", err), nil
	}
	oldFP, _ := keyFingerprint(c.PrivateKeyPEM)
	if newFP == oldFP {
		return logical.ErrorResponse("new key is identical to the current key"), nil
	}
	candidate := c.app()
	candidate.PrivateKeyPEM = newKey
	if err := b.gh.VerifyKey(ctx, candidate); err != nil {
		return logical.ErrorResponse("GitHub did not accept the new key; nothing changed: %v", err), nil
	}
	c.PrivateKeyPEM = newKey
	if err := putConfig(ctx, req.Storage, c); err != nil {
		return nil, err
	}
	resp := &logical.Response{Data: map[string]interface{}{
		"private_key_fingerprint":          newFP,
		"previous_private_key_fingerprint": oldFP,
	}}
	resp.AddWarning(fmt.Sprintf("Promoted. Delete the old key (fingerprint %s) in the GitHub App settings.", oldFP))
	return resp, nil
}

var errNotConfigured = errors.New("backend is not configured")
