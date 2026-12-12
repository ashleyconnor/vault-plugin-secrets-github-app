// Package version holds the plugin's release version, set at build time:
//
//	go build -ldflags "-X github.com/ashleyconnor/vault-plugin-secrets-github-app/internal/version.Version=v0.1.0"
//
// Vault 1.12+ compares this with the version given to `vault plugin register
// -version=...` and refuses a mismatch, so a release build must set it. An
// empty value registers as an unversioned plugin, which is fine for development.
package version

import "strings"

// Version is the plugin's semantic version with a leading "v", or "" for a
// development build.
var Version = ""

// UserAgent is sent on every GitHub API request.
func UserAgent() string {
	v := strings.TrimPrefix(Version, "v")
	if v == "" {
		v = "dev"
	}
	return "vault-plugin-secrets-github-app/" + v
}
