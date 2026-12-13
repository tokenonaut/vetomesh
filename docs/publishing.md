# Publish the documentation

The site uses a fixed list of Markdown sources in [build_docs.py](../scripts/build_docs.py). Each guide remains readable on GitHub. Links to other published guides stay on the site. Links to source code and detailed specifications open the corresponding paths on GitHub.

## Preview a change

From the checkout root, use the Python environment in the [contributor guide](../CONTRIBUTING.md). Building the site requires no Go compiler.

```bash
make check-docs PYTHON=.venv/bin/python
make docs PYTHON=.venv/bin/python
.venv/bin/python -m http.server 3000 --bind 127.0.0.1 --directory build/site
```

Open [the local site](http://127.0.0.1:3000/) in your browser. Rebuild after edits. Check navigation on a narrow screen, keyboard search and the links in any changed sections. Stop the server with Ctrl+C.

## Add a guide

1. Write a Markdown file with one top-level heading. Use second-level headings for page navigation. Prefer relative links to files in the repository.
2. Add the source and a stable URL slug to the site navigation in the builder. Keep images local and explicitly list each published asset.
3. Run both documentation targets. Inspect the output in `build/site` before proposing the change. The build replaces this generated directory. Keep personal notes, credentials and private evidence out of all published sources.

## Prepare the first public deployment

- Confirm the project name, license, third-party notices and public claims. Review the repository history, issues, attachments and CI logs separately from the Pages output. Repository visibility changes can expose more than the published guides.
- Confirm GitHub Actions has runner capacity and permission to use the pinned actions. Require review of changes to workflows. Protect `main` and release tags. Enable private vulnerability reporting and check the [security policy](../SECURITY.md).
- When the repository owner is ready to publish, select **Settings → Pages → Build and deployment → Source → GitHub Actions**. Restrict the `github-pages` environment to `main`. Confirm that public access is intended before changing repository visibility.
- After the repository is public, run **Actions → Documentation → Run workflow** on `main`. Check the deployment URL in the job summary. With the default project URL the site lives at `https://tokenonaut.github.io/vetomesh/`. Verify the quick start, search and diagram there.

## Updates and rollback

[Documentation](../.github/workflows/pages.yml) builds pull requests with read-only permissions. Only a public repository's `main` can deploy, on push or manual dispatch. The deployment job receives Pages write and OIDC permissions and uses the artifact from that run. Revert a bad change through a reviewed pull request to rebuild the last known good site.

[Binary releases](releases.md) use a separate tag workflow. A documentation deployment creates no release and changes no Kubernetes policy.
