# Security policy

This plugin holds a GitHub App private key and issues GitHub tokens, so we take
reports seriously.

## Reporting a vulnerability

Please **do not open a public issue**. Report it privately through GitHub:
**Security → Report a vulnerability** on this repository
([private vulnerability reporting](https://docs.github.com/en/code-security/security-advisories/guidance-on-reporting-and-writing-information-about-vulnerabilities/privately-reporting-a-security-vulnerability)).

Include what you found, how to reproduce it, the plugin and Vault versions, and
the impact you expect. You should get a reply within a week. We'll agree a
disclosure date with you and credit you in the advisory unless you'd rather not.

## Supported versions

Only the latest release gets security fixes while the project is before 1.0.0.

## Scope

In scope: the plugin, the webhook relay (`github-app-webhook-relay` and its Lambda version), and the release artifacts.
Problems in Vault itself or in GitHub should go to
[HashiCorp](https://www.hashicorp.com/security) or
[GitHub](https://bounty.github.com/) respectively.

## Verifying releases

Each release lists `SHA256SUMS` for its binaries. Register the plugin with the
matching hash (`vault plugin register -sha256=...`).

Releases made while the repository is public also carry build provenance and a
keyless [cosign](https://docs.sigstore.dev/) signature of `SHA256SUMS`
(`SHA256SUMS.sigstore.json`), both tied to the release workflow. Check the
checksums file, then a binary against it:

```bash
cosign verify-blob SHA256SUMS --bundle SHA256SUMS.sigstore.json \
  --certificate-identity-regexp '^https://github.com/ashleyconnor/vault-plugin-secrets-github-app/\.github/workflows/release\.yml@refs/tags/v' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
shasum -a 256 --check --ignore-missing SHA256SUMS
```

Or check a binary's provenance directly:

```bash
gh attestation verify vault-plugin-secrets-github-app_vX.Y.Z_linux_amd64 \
  --repo ashleyconnor/vault-plugin-secrets-github-app
```
