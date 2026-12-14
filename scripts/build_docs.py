"""Build the allowlisted GitHub Pages site or check its links in memory."""

import argparse
from html import escape
from html.parser import HTMLParser
from pathlib import Path
import re
import shutil
from string import Template
from urllib.parse import unquote, urlsplit

from markdown_it import MarkdownIt

ROOT = Path(__file__).resolve().parents[1]
SITE = ROOT / "docs/site"
REPO = "https://github.com/tokenonaut/vetomesh"
# Stable public URLs, navigation labels and their sources in reading order.
PAGES = {
    "quickstart": ("Quick start", "docs/quickstart.md"),
    "architecture": ("Architecture", "docs/architecture.md"),
    "policy-lifecycle": ("Policy lifecycle", "docs/development/policy-lifecycle.md"),
    "event-delivery": ("Event delivery", "docs/development/event-delivery.md"),
    "coverage-example": ("Fleet coverage", "docs/development/coverage-example.md"),
    "reference": ("Component reference", "docs/reference.md"),
    "console": ("Local console", "docs/console.md"),
    "trust": ("OCI verification", "docs/development/trust.md"),
    "operations": ("Operations", "docs/runbooks/operations.md"),
    "evidence": ("Release evidence", "docs/evidence/release-index.md"),
    "releases": ("Releases", "docs/releases.md"),
    "contributing": ("Contributing", "CONTRIBUTING.md"),
    "security": ("Security policy", "SECURITY.md"),
    "publishing": ("Publishing the docs", "docs/publishing.md"),
}
ASSETS = {
    "site.css": SITE / "site.css",
    "site.js": SITE / "site.js",
    "mesh.svg": SITE / "mesh.svg",
    "mark.svg": ROOT / "docs/assets/mark.svg",
    "architecture.svg": ROOT / "docs/assets/architecture.svg",
}
ROUTES = {ROOT / path: slug + ".html" for slug, (_, path) in PAGES.items()}
ROUTES.update({path: name for name, path in ASSETS.items()})
ROUTES[ROOT / "README.md"] = "index.html"


def resolve_link(source, href, image=False):
    url = urlsplit(href)
    if url.scheme in ("https", "http", "mailto") and not image:
        return href
    if url.scheme or url.netloc or url.path.startswith("/") or url.query:
        raise ValueError(f"{source}: unsupported link {href}")
    target = (source.parent / unquote(url.path)).resolve() if url.path else source
    if not target.is_relative_to(ROOT) or not target.exists():
        raise ValueError(f"{source}: broken link {href}")
    location = ROUTES.get(target)
    if not location:
        if image:
            raise ValueError(f"{source}: unlisted image {href}")
        kind = "tree" if target.is_dir() else "blob"
        location = f"{REPO}/{kind}/main/{target.relative_to(ROOT).as_posix()}"
    return location + ("#" + url.fragment if url.fragment else "")


def article(source):
    md = MarkdownIt("commonmark", {"html": False}).enable("table")
    tokens = md.parse(source.read_text(encoding="utf-8"))
    sections = []
    ids = set()
    for i, token in enumerate(tokens):
        if token.type == "heading_open":
            title = tokens[i + 1].content.replace(chr(96), "")
            anchor = re.sub(r"[^\w -]", "", title.lower()).replace(" ", "-")
            if not anchor or anchor in ids:
                raise ValueError(f"{source}: ambiguous heading {title}")
            ids.add(anchor)
            token.attrSet("id", anchor)
            if token.tag == "h2":
                sections.append((anchor, title))
        for child in token.children or ():
            if child.type in ("link_open", "image"):
                key = "href" if child.type == "link_open" else "src"
                child.attrSet(key, resolve_link(source, child.attrGet(key), key == "src"))
    if sum(t.type == "heading_open" and t.tag == "h1" for t in tokens) != 1:
        raise ValueError(f"{source}: expected one page title")
    return md.renderer.render(tokens, md.options, {}), sections


class Links(HTMLParser):
    def __init__(self, content):
        super().__init__()
        self.ids = set()
        self.urls = []
        self.feed(content)

    def handle_starttag(self, tag, attrs):
        for key, value in attrs:
            if key == "id":
                if value in self.ids:
                    raise ValueError(f"duplicate id {value}")
                self.ids.add(value)
            if key in ("src", "href"):
                self.urls.append(value)


def validate(pages):
    links = {name: Links(html) for name, html in pages.items()}
    for name, page in links.items():
        for href in page.urls:
            url = urlsplit(href)
            if url.scheme in ("https", "http", "mailto"):
                continue
            target = url.path or name
            if (url.netloc or target not in {*links, *ASSETS} or
                    url.fragment and (target not in links or unquote(url.fragment) not in links[target].ids)):
                raise ValueError(f"{name}: broken site link {href}")


def render():
    for path in ASSETS.values():
        if not path.is_file() or path.is_symlink():
            raise ValueError(f"missing or linked asset {path}")
    template = Template((SITE / "layout.html").read_text(encoding="utf-8"))
    articles = {slug: article(ROOT / path) for slug, (_, path) in PAGES.items()}
    search = []
    for slug, (title, _) in PAGES.items():
        search.append(f'<a href="{slug}.html">{title}</a>')
        for anchor, section in articles[slug][1]:
            search.append(f'<a href="{slug}.html#{anchor}">{title} / {escape(section)}</a>')

    pages = {}
    for slug, (title, path) in {"index": ("Runtime mitigations for Kubernetes", ""), **PAGES}.items():
        def link(item):
            current = ' aria-current="page"' if item == slug else ""
            return f'<a href="{item}.html"{current}>{PAGES[item][0]}</a>'

        if slug == "index":
            body = (SITE / "home.html").read_text(encoding="utf-8")
        else:
            body, sections = articles[slug]
            nav = "".join(link(item) for item in PAGES)
            toc = "".join(f'<a href="#{key}">{escape(label)}</a>' for key, label in sections)
            body = f"""<div class="guide wrap">
                <nav aria-label="All guides"><strong>Documentation</strong>{nav}</nav>
                <article>{body}<a class="source" href="{REPO}/blob/main/{path}">View source on GitHub →</a></article>
                <aside><strong>On this page</strong>{toc}</aside></div>"""
        pages[slug + ".html"] = template.substitute(
            title=title, body=body, search="".join(search), repo=REPO,
            nav="".join(link(s) for s in ("quickstart", "architecture", "releases", "contributing")))
    validate(pages)
    return pages


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="validate without writing output")
    args = parser.parse_args()
    pages = render()
    if not args.check:
        output = ROOT / "build/site"
        if output.parent.is_symlink() or output.is_symlink():
            raise ValueError("refusing linked site output")
        if output.exists():
            shutil.rmtree(output)
        output.mkdir(parents=True)
        for name, html in pages.items():
            (output / name).write_text(html, encoding="utf-8")
        for name, path in ASSETS.items():
            shutil.copyfile(path, output / name)
    print(f"Checked {len(pages)} pages and {len(ASSETS)} assets")


if __name__ == "__main__":
    main()
