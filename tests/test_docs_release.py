"""Release metadata, website and documentation asset consistency checks."""
from __future__ import annotations

import re
import tomllib
from html.parser import HTMLParser
from pathlib import Path

from turboflash import __version__

ROOT = Path(__file__).resolve().parents[1]
DOCS = ROOT / "docs"


class _AssetParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.refs: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        for key, value in attrs:
            if key in {"href", "src"} and value:
                self.refs.append(value)


def test_version_metadata_is_consistent():
    pyproject = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    assert pyproject["project"]["version"] == __version__
    installer = (ROOT / "packaging" / "installer.iss").read_text(encoding="utf-8")
    assert f'#define MyAppVersion "{__version__}"' in installer
    version_info = (ROOT / "packaging" / "version_info.txt").read_text(encoding="utf-8")
    assert f"StringStruct('ProductVersion', '{__version__}')" in version_info
    parts = [int(part) for part in __version__.split(".")]
    assert f"filevers=({parts[0]}, {parts[1]}, {parts[2]}, 0)" in version_info
    manifest = (ROOT / "packaging" / "TurboFlash.manifest").read_text(encoding="utf-8")
    assert f'version="{__version__}.0"' in manifest
    changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    assert f"## [{__version__}]" in changelog
    assert "https://turboflash.tribewarez.com" in pyproject["project"]["urls"]["Homepage"]


def test_readme_screenshots_exist_and_are_png():
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    refs = re.findall(r"\]\((docs/screenshots/[^)]+)\)", readme)
    assert refs, "README should embed documentation screenshots"
    for ref in refs:
        path = ROOT / ref
        assert path.is_file(), f"Missing README screenshot {ref}"
        assert path.read_bytes()[:8] == b"\x89PNG\r\n\x1a\n"


def test_website_local_links_and_assets_exist():
    assert (DOCS / "CNAME").read_text(encoding="ascii").strip() == "turboflash.tribewarez.com"
    index = (DOCS / "index.html").read_text(encoding="utf-8")
    assert "https://turboflash.tribewarez.com/" in index
    parser = _AssetParser()
    parser.feed(index)
    for ref in parser.refs:
        if ref.startswith(("http://", "https://", "mailto:", "#")):
            continue
        rel = ref.split("#", 1)[0].split("?", 1)[0]
        if not rel:
            continue
        target = DOCS / rel.lstrip("/")
        assert target.is_file(), f"Missing website asset: {ref}"
    for node in ("404.html", "style.css", "site.js", "robots.txt", "sitemap.xml", ".nojekyll"):
        assert (DOCS / node).is_file(), f"Missing website file: {node}"
    for shot in ("dashboard.png", "apple.png", "apple-guided-flow.png", "qualcomm.png",
                 "settings.png", "help-safety.png", "samsung.png", "mediatek.png", "audit-log.png"):
        assert (DOCS / "screenshots" / shot).is_file()
    release_workflow = (ROOT / ".github" / "workflows" / "release.yml").read_text(encoding="utf-8")
    assert 'tags:' in release_workflow and '"v*.*.*"' in release_workflow
    assert "packaging/build.ps1 -SkipTests" in release_workflow
    assert "gh release create" in release_workflow
    assert "Verify release artifacts and checksums" in release_workflow
    assert "CHANGELOG.md" in release_workflow
    assert not (ROOT / ".github" / "workflows" / "pages.yml").exists()


def test_community_and_ci_files_present():
    for rel in ("CONTRIBUTING.md", "SECURITY.md", "CODE_OF_CONDUCT.md", "CHANGELOG.md",
                ".github/PULL_REQUEST_TEMPLATE.md",
                ".github/ISSUE_TEMPLATE/bug_report.yml",
                ".github/ISSUE_TEMPLATE/feature_request.yml",
                ".github/ISSUE_TEMPLATE/config.yml"):
        assert (ROOT / rel).is_file(), f"Missing {rel}"
