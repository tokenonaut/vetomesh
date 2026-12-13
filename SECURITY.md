# Reporting a vulnerability

If you suspect a security problem in VetoMesh, keep the details private. Public issues, pull requests, comments, and CI logs can expose affected users.

## Send a private report

1. Open the [VetoMesh Security tab](https://github.com/tokenonaut/vetomesh/security) on GitHub.
2. If **Report a vulnerability** is available, use it to [submit a private report](https://github.com/tokenonaut/vetomesh/security/advisories/new).
3. If the option is unavailable, [ask the maintainers for a private reporting channel](https://github.com/tokenonaut/vetomesh/issues/new). In that public request, say only that you need a private channel. Wait for one before sharing any details.

## What to include privately

- The affected component, commit or release, and relevant environment versions.
- What you expected, what happened, and who could be affected.
- A minimal, safe example using synthetic data, if available.
- Any known workaround and whether you have already disclosed the issue elsewhere.

Remove secrets, keys, kubeconfigs, private endpoints, personal data, and customer logs. Leave out working exploits. You do not need to test on a live system. Coordinate disclosure with maintainers through the private channel.

For ordinary bugs and feature requests, follow the [contribution guide](CONTRIBUTING.md).
