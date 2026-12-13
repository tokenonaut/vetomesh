"""Check the imported design catalog and local documentation, without writes."""

import re
import sys
from pathlib import Path
from urllib.parse import unquote, urlsplit

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from scripts.checklib import cli, read_json, require

SOURCE_ID = r"(?:R[0-9]+|S[0-9]+|C[0-9]+|RU[0-9]+)"
CASE_ID = r"(?:CASE|CLASS)-[0-9]{2}"
REQUIRED_FILES = (
    "README.md", "SPEC.md", "CONTROL_PLANE.md", "COVERAGE.md", "coverage.json",
    "VALIDATION.md", "IMPLEMENTATION_PLAN.md", "SOURCES.md",
    "contracts/plugin-api.md", "contracts/extension-api.md",
    "contracts/scenario.schema.json", "contracts/scenario.example.yaml",
)


def verify(root):
    spec = root / "docs/spec"
    for name in REQUIRED_FILES:
        require((spec / name).is_file(), f"missing specification file: {name}")
    catalog = read_json(spec / "coverage.json")
    require(catalog["specVersion"] == "0.1.0", "unsupported catalog version")
    require(catalog["generatedAt"] == "2026-12-03", "preserve the research date")
    require(catalog["status"] == "DESIGN_ONLY" and catalog["localTestsExecuted"] is False
            and catalog["exploitCodeIncluded"] is False, "catalog must retain untested design caveats")
    cases = catalog["cases"]
    identifiers = [case["caseId"] for case in cases]
    expected_ids = {f"CASE-{number:02}" for number in range(1, 19)}
    expected_ids.update(f"CLASS-{number:02}" for number in range(1, 5))
    require(len(identifiers) == len(set(identifiers)) and set(identifiers) == expected_ids,
            "imported catalog must retain 22 unique case IDs")
    cves = {cve for case in cases for cve in case["cveIds"]}
    require(len(cves) == 15 and all(re.fullmatch(r"CVE-[0-9]{4}-[0-9]{4,19}", cve) for cve in cves),
            "imported catalog must retain 15 valid CVE IDs")
    source_text = (spec / "SOURCES.md").read_text(encoding="utf-8")
    source_list = re.findall(rf"^\| ({SOURCE_ID}) \|", source_text, re.MULTILINE)
    source_ids = set(source_list)
    require(len(source_list) == len(source_ids) == 48, "expected 48 unique research sources")
    schema = read_json(spec / "contracts/scenario.schema.json")
    effects = set(schema["$defs"]["Effect"]["enum"])
    maturity = set(schema["$defs"]["EvidenceMaturity"]["enum"])
    markdown = (spec / "COVERAGE.md").read_text(encoding="utf-8")
    headings = list(re.finditer(rf"^### ({CASE_ID})\. ([^\n]+)$", markdown, re.MULTILINE))
    require([match[1] for match in headings] == identifiers,
            "Markdown case headings must match catalog order and IDs")
    table_rows = {}
    for line in markdown.splitlines():
        if line.startswith("| "):
            cells = [cell.strip() for cell in line.strip("|").split("|")]
            if len(cells) == 6 and cells[0] not in ("Case",):
                require(cells[0] not in table_rows, f"duplicate Markdown case row: {cells[0]}")
                table_rows[cells[0]] = cells
    require(set(table_rows) == {case["name"] for case in cases}, "Markdown case table differs from catalog")
    for index, case in enumerate(cases):
        case_id = case["caseId"]
        require(case["localValidation"] == "UNTESTED" and case["proposalMaturity"] == "DESIGN_ONLY"
                and case["protectionClaim"] == "NOT_ESTABLISHED", f"{case_id}: unearned protection claim")
        require(case["sourceMaturity"] in maturity, f"{case_id}: unknown source maturity")
        require(bool(case["candidateEffects"]) and set(case["candidateEffects"]) <= effects,
                f"{case_id}: unsupported effect")
        require(bool(case["sourceIds"]) and set(case["sourceIds"]) <= source_ids,
                f"{case_id}: unresolved source reference")
        require(headings[index][2] == case["name"], f"{case_id}: Markdown name differs")
        end = headings[index + 1].start() if index + 1 < len(headings) else len(markdown)
        section = markdown[headings[index].end():end]
        evidence = (f"{case['sourceMaturity']} for sources, "
                    f"{case['proposalMaturity']} for our proposal, "
                    f"{case['localValidation']} locally. [{', '.join(case['sourceIds'])}]")
        evidence_lines = re.findall(r"^\*\*Evidence:\*\* (.+)$", section, re.MULTILINE)
        require(evidence_lines == [evidence], f"{case_id}: Markdown evidence differs")
        require(f"**Boundary:** {case['protectedBoundary']}" in section,
                f"{case_id}: Markdown boundary differs")
        for field in ("preconditions", "residualRisks", "requiredValidation"):
            require(bool(case[field]) and all(value in section for value in case[field]),
                    f"{case_id}: Markdown {field} differs")
        row = table_rows[case["name"]]
        require(set(re.findall(r"CVE-[0-9]{4}-[0-9]{4,19}", row[1])) == set(case["cveIds"]),
                f"{case_id}: Markdown CVEs differ")
        require(row[2] == case["proposedMechanism"], f"{case_id}: Markdown mechanism differs")
        require(set(row[3].split(", ")) == set(case["candidateEffects"]),
                f"{case_id}: Markdown effects differ")
        require(set(re.findall(SOURCE_ID, row[5])) == set(case["sourceIds"]),
                f"{case_id}: Markdown source references differ")
    documents = sorted(spec.rglob("*.md"))
    for path in documents:
        text = path.read_text(encoding="utf-8")
        require(len(re.findall(r"^```", text, re.MULTILINE)) % 2 == 0,
                f"unbalanced code fence: {path.relative_to(root)}")
        for group in re.findall(rf"\[({SOURCE_ID}(?:,\s*{SOURCE_ID})*)\]", text):
            require(set(re.split(r",\s*", group)) <= source_ids,
                    f"unresolved source in {path.relative_to(root)}: {group}")
        for target in re.findall(r"(?<!!)\[[^\]]+\]\(([^)]+)\)", text):
            parsed = urlsplit(target)
            if parsed.scheme or target.startswith("#"):
                continue
            linked = (path.parent / unquote(parsed.path)).resolve()
            require(linked.is_relative_to(root.resolve()) and linked.exists(),
                    f"invalid local link: {path.relative_to(root)} -> {target}")
    return {"scope": "design_catalog_and_documentation", "cases": len(cases),
            "cves": len(cves), "sources": len(source_ids), "documents": len(documents),
            "runtime_tests_executed": False}


if __name__ == "__main__":
    raise SystemExit(cli(verify, "Check imported research coverage and local documentation (read-only)."))
