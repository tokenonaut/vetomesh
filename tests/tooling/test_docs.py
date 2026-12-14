"""Exercise the same Markdown and page graph that GitHub Pages receives."""

from pathlib import Path
import tempfile
import unittest

from scripts import build_docs as docs
from scripts.checklib import strict_yaml


class DocumentationTests(unittest.TestCase):
    def test_architecture_walkthroughs_are_local_and_link_back(self):
        pages = docs.render()
        def article_links(slug):
            body = pages[f"{slug}.html"].partition("<article>")[2].partition("</article>")[0]
            return docs.Links(body).urls

        overview = article_links("architecture")
        for guide in ("policy-lifecycle", "event-delivery", "coverage-example"):
            with self.subTest(guide=guide):
                self.assertIn(f"{guide}.html", overview)
                self.assertIn("architecture.html", article_links(guide))

    def test_project_site_has_relative_routes_and_local_assets(self):
        pages = docs.render()
        self.assertIn('href="quickstart.html"', pages["index.html"])
        self.assertIn('href="trust.html"', pages["quickstart.html"])
        self.assertIn('src="architecture.svg"', pages["architecture.html"])
        self.assertIn('href="security.html"', pages["contributing.html"])
        self.assertIn('href="console.html"', pages["reference.html"])
        self.assertIn("vetomesh-console", pages["console.html"])
        self.assertNotIn("/ui/v1/login", pages["index.html"])
        self.assertIn(docs.REPO + "/blob/main/docs/spec/VALIDATION.md", pages["reference.html"])
        for page in pages.values():
            self.assertNotIn('href="/', page)
            self.assertNotIn('src="http', page)
            self.assertNotIn(".scratch/", page)

    def test_site_rejects_missing_pages_assets_and_fragments(self):
        for target in ("no-page.html", "index.html#oops", "/site.css", "//example.com"):
            with self.subTest(target=target), self.assertRaises(ValueError):
                docs.validate({"index.html": f'<a href="{target}">check</a>'})
        with self.assertRaises(ValueError):
            docs.validate({"index.html": '<img src="absent.svg">'})

    def test_source_links_stay_in_checkout(self):
        guide = docs.ROOT / "docs/architecture.md"
        for link in ("../../", "missing.md", "%2e%2e/%2e%2e/", "/tmp"):
            with self.subTest(link=link), self.assertRaises(ValueError):
                docs.resolve_link(guide, link)
        with self.assertRaises(ValueError):
            docs.resolve_link(guide, "../LICENSE", image=True)

    def test_raw_html_in_guides_is_inert(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "guide.md"
            path.write_text("# Guide\n\n<script>alert(1)</script>\n", encoding="utf-8")
            self.assertNotIn("<script>", docs.article(path)[0])

    def test_publish_jobs_are_separate_from_checks(self):
        def workflow(name):
            path = docs.ROOT / ".github/workflows" / (name + ".yml")
            return strict_yaml(path.read_text(encoding="utf-8"))

        pages = workflow("pages")
        self.assertEqual(pages["permissions"], {"contents": "read"})
        deploy = pages["jobs"]["deploy"]
        self.assertEqual(deploy["needs"], "build")
        self.assertIn("github.event_name != 'pull_request'", deploy["if"])
        self.assertIn("github.ref == 'refs/heads/main'", deploy["if"])
        self.assertIn("!github.event.repository.private", deploy["if"])
        self.assertEqual(deploy["permissions"], {"pages": "write", "id-token": "write"})
        self.assertIn("workflow_call", workflow("ci")["on"])
        jobs = workflow("release")["jobs"]
        self.assertEqual(jobs["checks"]["uses"], "./.github/workflows/ci.yml")
        self.assertEqual(jobs["package"]["needs"], "checks")
        self.assertEqual(jobs["publish"]["needs"], "package")
        for name in ("ci", "pages", "release"):
            for job in workflow(name)["jobs"].values():
                for step in job.get("steps", []):
                    if "uses" in step:
                        self.assertRegex(step["uses"], r"@[0-9a-f]{40}$")
