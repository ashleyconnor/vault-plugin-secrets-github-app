package backend

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/ashleyconnor/vault-plugin-secrets-github-app/internal/github"
)

// installationCacheTTL bounds how long a looked-up installation is reused.
const installationCacheTTL = 5 * time.Minute

// installationCache maps an account to its installation of the App. Keys
// include the App and base URL, so a config change never reuses an entry.
type installationCache struct {
	mu      sync.Mutex
	entries map[string]cachedInstallation
}

type cachedInstallation struct {
	id      int64
	expires time.Time
}

func installationKey(cfg *config, accountID int64) string {
	return fmt.Sprintf("%s|%d|%d", cfg.BaseURL, cfg.AppID, accountID)
}

func (c *installationCache) get(key string, now time.Time) (int64, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	e, ok := c.entries[key]
	return e.id, ok && now.Before(e.expires)
}

func (c *installationCache) put(key string, id int64, now time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.entries == nil {
		c.entries = map[string]cachedInstallation{}
	}
	c.entries[key] = cachedInstallation{id: id, expires: now.Add(installationCacheTTL)}
}

func (c *installationCache) drop(key string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.entries, key)
}

// lookupInstallation returns the App's installation on accountID, from the
// cache unless fresh is set. cached reports whether it came from the cache.
func (b *backend) lookupInstallation(ctx context.Context, cfg *config, accountID int64, fresh bool) (id int64, cached bool, err error) {
	key := installationKey(cfg, accountID)
	if !fresh {
		if id, ok := b.installations.get(key, b.now()); ok {
			return id, true, nil
		}
	}
	err = b.withApp(cfg, func(app github.App) (err error) {
		id, err = b.gh.InstallationForAccount(ctx, app, accountID)
		return err
	})
	if err != nil {
		b.installations.drop(key)
		if errors.Is(err, github.ErrInstallationNotFound) {
			return 0, false, fmt.Errorf("the GitHub App is not installed on account %d", accountID)
		}
		return 0, false, err
	}
	b.installations.put(key, id, b.now())
	return id, false, nil
}

// mintFor mints mintReq. For a lookup role it resolves the installation on
// accountID first, and if GitHub no longer knows a cached installation (the
// App was reinstalled), looks it up again once.
func (b *backend) mintFor(ctx context.Context, cfg *config, r *role, accountID int64, mintReq github.MintRequest) (*github.InstallationToken, error) {
	mint := func() (tok *github.InstallationToken, err error) {
		err = b.withApp(cfg, func(app github.App) (err error) {
			tok, err = b.gh.MintToken(ctx, app, mintReq)
			return err
		})
		return tok, err
	}
	if !r.InstallationLookup {
		return mint()
	}
	id, cached, err := b.lookupInstallation(ctx, cfg, accountID, false)
	if err != nil {
		return nil, err
	}
	mintReq.InstallationID = id
	tok, err := mint()
	if cached && errors.Is(err, github.ErrInstallationNotFound) {
		if id, _, err = b.lookupInstallation(ctx, cfg, accountID, true); err != nil {
			return nil, err
		}
		mintReq.InstallationID = id
		tok, err = mint()
	}
	return tok, err
}
