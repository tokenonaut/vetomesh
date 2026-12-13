"""Use Python Playwright and Chromium. The Linux producer requires OpenSSL 3.

Linux: python3 tests/console/browser.py
Windows: python tests/console/browser.py --wsl Ubuntu-24.04
"""

import argparse
import json
import os
import re
import subprocess
import sys
from pathlib import Path

from playwright.sync_api import expect, sync_playwright


def button(page, name):
    return page.get_by_role("button", name=name, exact=True)


def visit(page, name):
    page.get_by_role("navigation").get_by_role("button", name=re.compile("^" + name)).click()
    expect(page.get_by_role("heading", level=1)).to_have_text(name)


def visible(page, text):
    expect(page.get_by_text(text, exact=True)).to_be_visible()


def layout(page, screenshots, label):
    width = page.viewport_size["width"]
    if screenshots:
        page.screenshot(path=screenshots / f"{label}.png", full_page=True)
    assert page.evaluate("document.documentElement.scrollWidth") == width, label


def login(page, url, access):
    page.goto(url, wait_until="networkidle")
    field = page.get_by_label("Access token")
    expect(field).to_be_focused()
    try:
        field.fill(access)
    except Exception:
        raise RuntimeError("Cannot enter session credentials") from None
    page.keyboard.press("Enter")
    expect(field).to_have_count(0)


def check_failure(page):
    # Hold one real refresh in flight, then interrupt it. Retry goes to the CLI.
    held = []
    page.route("**/ui/v1/state", lambda route: held.append(route), times=1)
    with page.expect_request("**/ui/v1/state"):
        button(page, "Refresh").click()
    visible(page, "Loading inventory…")
    held.pop().abort()
    visible(page, "Inventory unavailable")
    expect(page.get_by_role("table")).to_have_count(0)
    expect(page.get_by_role("navigation").get_by_role("button")).to_have_count(0)
    button(page, "Retry").click()
    visible(page, "FRESH")
    expect(button(page, "Report opened")).to_be_visible()


def check_alert(page, screenshots, label):
    expect(button(page, "Report opened")).to_have_count(1)
    metric = page.locator(".metrics").get_by_text("Delivery gaps", exact=True)
    expect(metric.locator("..").get_by_role("strong")).to_have_text("0")
    button(page, "Report opened").click()
    for text in ("event-5", "incident-9", "rev-old", "MATCHED", "RECEIVED_DURABLY",
                 "Owner unreported", "Test collector", "Compare selected snapshot · Observe files rev-new"):
        visible(page, text)
    expect(page.get_by_role("main")).not_to_contain_text("OPERATION_DENIED")
    layout(page, screenshots, label + "-alert")
    button(page, "Open original snapshot").click()
    visible(page, "HISTORICAL")
    visible(page, "Compare selected snapshot · Observe files rev-old")
    button(page, "Reader").click()
    visible(page, "422")
    button(page, "Refresh").click()
    visible(page, "FRESH")


def check_hosts(page, screenshots, label):
    # Tab to the next navigation item and activate it with the keyboard.
    nav = page.get_by_role("navigation")
    nav.get_by_role("button", name=re.compile("^Systems")).focus()
    page.keyboard.press("Tab")
    expect(nav.get_by_role("button", name=re.compile("^Hosts"))).to_be_focused()
    page.keyboard.press("Enter")
    expect(page.get_by_role("main")).to_be_focused()
    expect(button(page, "Shared node")).to_have_count(1)
    button(page, "Shared node").click()
    for text in ("Shared host", "Blue team", "Gold team", "Frontend", "Batch"):
        visible(page, text)
    layout(page, screenshots, label + "-shared")
    button(page, "Back").click()
    button(page, "Plain Linux").click()
    page.get_by_text("Host identity and sources").click()
    visible(page, "boot-linux")
    visible(page, "Containers reported · 0")
    expect(page.get_by_role("main")).not_to_contain_text("Cluster UID")
    button(page, "Reader").click()
    visible(page, "Version mismatch")
    button(page, "libdemo").click()
    visible(page, "2:2.9-1")
    expect(page.get_by_role("main")).to_contain_text("2:3.0-2")
    expect(button(page, "Writer")).to_be_visible()
    layout(page, screenshots, label + "-library")


def export(page):
    with page.expect_download() as download:
        button(page, "Export JSON").click()
    return json.loads(download.value.path().read_bytes())


def check_software(page, screenshots, label):
    visit(page, "Software")
    button(page, "helper").click()
    visible(page, "Unknown package owner")
    gap = "language package index unavailable"
    expect(page.get_by_role("main")).to_contain_text(gap)
    button(page, "Back").click()
    page.get_by_role("searchbox").fill("2:2.9-1")
    expect(button(page, "helper")).to_have_count(0)
    expect(button(page, "libdemo")).to_be_visible()
    data = export(page)
    assert data["freshness"] == "FRESH"
    row, = data["results"]
    assert row["software"]["version"] == "2:3.0-2"
    assert {item["entity"]["name"]: item["usage"]["version"] for item in row["consumers"]} == {
        "Reader": "2:2.9-1", "Writer": "2:3.0-2",
    }
    host, = data["hosts"]
    assert host["gaps"] == [gap]
    assert page.get_by_role("main").inner_text().count(gap) == 1
    visible(page, "1 other host has incomplete software or usage data.")
    expect(button(page, "Private node")).to_have_count(0)
    button(page, "Version mismatch").press("Enter")
    expect(page.get_by_role("main")).to_contain_text(gap)
    page.get_by_role("searchbox").fill("batch-tool")
    expect(button(page, "batch-tool-40")).to_have_count(0)
    expect(page.get_by_role("main")).to_contain_text(gap)
    assert len(export(page)["results"]) == 41
    button(page, "Next").press("Enter")
    expect(page.get_by_role("searchbox")).to_be_focused()
    button(page, "batch-tool-40").press("Enter")
    expect(page.get_by_role("main")).to_contain_text(gap)
    button(page, "Back").click()
    expect(button(page, "batch-tool-40")).to_be_visible()
    expect(page.get_by_role("main")).to_contain_text(gap)
    page.get_by_role("searchbox").fill("no-such-package")
    visible(page, "No matching components.")
    visible(page, "2 other hosts have incomplete software or usage data.")
    expect(page.get_by_role("main")).not_to_contain_text(gap)
    expect(button(page, "Private node")).to_have_count(0)
    page.get_by_role("searchbox").fill("DENIED")
    visible(page, "No matching components.")
    visible(page, "DENIED")
    expect(page.get_by_role("main")).to_contain_text("package data withheld")
    expect(button(page, "Private node")).to_be_visible()
    data = export(page)
    host, = data["hosts"]
    assert host["id"] == "restricted" and host["softwareState"] == "DENIED"
    assert host["gaps"] == ["package data withheld"] and data["results"] == []
    layout(page, screenshots, label + "-denied")
    button(page, "Private node").click()
    expect(page.get_by_role("heading", level=1)).to_have_text("Private node")
    main = page.get_by_role("main")
    main.get_by_role("button", name="Software", exact=True).press("Enter")
    page.get_by_role("searchbox").fill("no-such-package")
    visible(page, "No matching components.")
    assert main.inner_text().count("package data withheld") == 1
    expect(main).not_to_contain_text(gap)
    expect(main).not_to_contain_text("other host")


def preview(page, kind, target, allowed):
    page.get_by_label("Target type").select_option(kind)
    page.get_by_label("Target", exact=True).select_option(target)
    with page.expect_response("**/ui/v1/preview") as response:
        button(page, "Preview assignment").click()
    data = response.value.json()
    assert data["allowed"] is allowed and data["activationAuthorized"] is False
    visible(page, "Ready for review" if allowed else "Proposal blocked")
    expect(button(page, "Save draft")).to_have_count(int(allowed))
    return data


def check_proposals(page, screenshots, label, save):
    visit(page, "Policies")
    visible(page, "No drafts reported.")
    button(page, "File guard").click()
    visible(page, "guard-new")
    visible(page, "OBSERVE")
    visible(page, "guard-old")
    assignment = page.locator(".row").filter(has_text="Desired effect")
    expect(assignment).to_contain_text("DENY_OPERATION")
    expect(assignment).not_to_contain_text("OBSERVE")
    layout(page, screenshots, label + "-assignment")
    button(page, "Back").click()
    button(page, "Observe files").click()
    preview(page, "HOST", "linux", False)
    visible(page, "Resolve conflicting effect with guard")
    scoped = preview(page, "SYSTEM", "blue", True)
    assert scoped["entityIds"] == ["front"] and scoped["hostIds"] == ["shared"]
    host = preview(page, "HOST", "shared", True)
    assert host["entityIds"] == ["batch", "front"] and host["systemIds"] == ["blue", "gold"]
    visible(page, "SYSTEM blue / watch")
    layout(page, screenshots, label + "-preview")
    with page.expect_response("**/ui/v1/state") as state:
        button(page, "Refresh").click()
    assert not state.value.json()["proposals"]
    visible(page, "No drafts reported.")
    if save:
        button(page, "Observe files").click()
        preview(page, "HOST", "shared", True)
        with page.expect_response("**/ui/v1/proposals") as response:
            button(page, "Save draft").click()
        assert response.value.json()["activationAuthorized"] is False
        visible(page, "Draft saved")


def check_phase(page, phase, screenshots, label, save, fingerprint):
    if phase == "empty":
        visible(page, "No inventory yet")
        expect(page.get_by_role("table")).to_have_count(0)
    elif phase == "stale":
        visible(page, "STALE")
        visible(page, "Snapshot expired. Refresh for current observations.")
        visit(page, "Policies")
        button(page, "Observe files").click()
        preview(page, "HOST", "shared", False)
        visible(page, "Refresh inventory and recalculate scope")
    elif phase == "fresh":
        visit(page, "Alerts")
        visible(page, "Manual source report · fixture · latest")
        check_failure(page)
        check_alert(page, screenshots, label)
        check_hosts(page, screenshots, label)
        check_software(page, screenshots, label)
        check_proposals(page, screenshots, label, save)
    elif phase == "restart":
        visit(page, "Policies")
        page.get_by_text("watch · HOST · shared", exact=True).click()
        visible(page, "batch, front")
        button(page, "Observe files").click()
        preview(page, "HOST", "shared", False)
        visible(page, "Missing proposal permission")
        visit(page, "Software")
        expect(button(page, "Export JSON")).to_have_count(0)
    elif phase == "partial":
        visible(page, "PARTIAL")
        expect(page.get_by_role("main")).to_contain_text("Watch interrupted")
        visit(page, "Hosts")
        expect(button(page, "Shared node")).to_be_visible()
        visit(page, "Policies")
        button(page, "Observe files").click()
        preview(page, "HOST", "shared", False)
        visible(page, "Refresh inventory and recalculate scope")
        button(page, "Inspect partial snapshot").click()
        visible(page, "Inventory gaps · Watch interrupted")
        visit(page, "Hosts")
        visible(page, "Hosts unavailable. Check source completeness.")
        button(page, "Refresh").click()
        expect(button(page, "Shared node")).to_be_visible()
    elif phase == "signed":
        visible(page, "FRESH")
        visible(page, "Signed source report · fixture · page-52")
        visible(page, "Source key")
        visible(page, fingerprint)
        expect(button(page, "Report opened")).to_have_count(1)
    layout(page, screenshots, label)


def check_new_report(page, message, complete, screenshots):
    refresh = button(page, "Refresh")
    refresh.focus()
    page.clock.fast_forward(31_000)
    notice = page.get_by_role("status").filter(has_text=message)
    expect(notice).to_contain_text(complete)
    visible(page, "No report loaded" if "PARTIAL" in message else "Partial report #1")
    expect(refresh).to_be_focused()
    for width in (390, 720, 1440):
        page.set_viewport_size({"width": width, "height": 900})
        for theme in ("dark", "light"):
            if page.evaluate("getComputedStyle(document.documentElement).colorScheme") != theme:
                button(page, theme.capitalize() + " theme").press("Enter")
            expect(notice).to_be_visible()
            assert page.locator("#theme").bounding_box()["width"] >= 44
            label = "incoming-partial" if "PARTIAL" in message else "incoming-complete"
            layout(page, screenshots, f"{label}-{width}-{theme}")
    refresh.press("Enter")
    expect(notice).to_have_count(0)


def check_hidden_complete(page, proc, history, status):
    # Keep two known complete reports outside the newest 50 rows.
    proc.stdin.write("publish-more-gaps\n")
    proc.stdin.flush()
    assert proc.stdout.readline().strip() == "published-more-gaps"
    history.select_option("page-52")
    visible(page, "PARTIAL")
    expect(history.locator("option")).to_have_count(51)
    for selected, invalid in [("page-52", 53), ("prior", 2)]:
        if selected == "prior":
            for count in (100, 104):
                button(page, "Older snapshots").press("Enter")
                expect(history.locator("option")).to_have_count(count)
            history.select_option("prior")
            visible(page, "HISTORICAL")
        expect(history).to_have_value(selected)
        # A partial append cannot advance the previous complete cut from
        # 52 to 53 or turn a historical report into the latest complete cut.
        bad = dict(storage="FILE", signed=True, revision=105, completeRevision=invalid,
                   freshness="PARTIAL", completeFreshness="FRESH")
        page.route(status, lambda route: route.fulfill(json=bad), times=1)
        page.clock.fast_forward(31_000)
        visible(page, "Stream unavailable")
        expect(history).to_have_count(0)
        button(page, "Retry").press("Enter")
        expect(history).to_have_value(selected)
        with page.expect_response(status) as response:
            page.clock.fast_forward(31_000)
        assert response.value.json()["completeRevision"] == 52
        expect(history).to_have_value(selected)


def check_stream_recovery(page, proc, screenshots):
    history = page.get_by_label("Snapshot history")
    button(page, "Older snapshots").press("Enter")
    expect(history.locator("option")).to_have_count(52)
    history.select_option("prior")
    visible(page, "HISTORICAL")
    history.focus()
    status = "**/ui/v1/status"
    # Emulate tab suspension without depending on the host window manager.
    page.evaluate("""() => {
        Object.defineProperty(document, 'hidden', {value: true, configurable: true});
        Object.defineProperty(document, 'visibilityState', {value: 'hidden', configurable: true});
        document.dispatchEvent(new Event('visibilitychange'));
    }""")
    polls = []
    page.on("request", lambda r: polls.append(r.url) if r.url.endswith("/ui/v1/status") else None)
    proc.stdin.write("publish-gap\n")
    proc.stdin.flush()
    assert proc.stdout.readline().strip() == "published-gap"
    page.clock.fast_forward(31_000)
    with page.expect_response(status):
        page.evaluate("""() => {
            delete document.hidden;
            delete document.visibilityState;
            document.dispatchEvent(new Event('visibilitychange'));
        }""")
    assert len(polls) == 1
    notice = page.get_by_role("status").filter(has_text="New report #53 (PARTIAL).")
    expect(notice).to_contain_text("Last complete #52 (FRESH).")
    expect(history).to_have_value("prior")
    expect(history).to_be_focused()
    visible(page, "HISTORICAL")
    layout(page, screenshots, "signed-history-update")

    for code, payload in [(503, {}), (200, {"revision": 1, "signed": False})]:
        page.route(status, lambda route: route.fulfill(status=code, json=payload), times=1)
        page.clock.fast_forward(31_000)
        visible(page, "Stream unavailable")
        expect(history).to_have_count(0)
        expect(notice).to_have_count(0)
        expect(button(page, "Report opened")).to_have_count(0)
        button(page, "Retry").press("Enter")
        visible(page, "HISTORICAL")
        expect(history).to_have_value("prior")

    check_hidden_complete(page, proc, history, status)
    # A previous status response must never invalidate a newer inspection.
    held = []
    page.route(status, lambda route: held.append(route))
    with page.expect_request(status):
        page.clock.fast_forward(31_000)
    # Trigger another check before the 30-second request deadline.
    page.evaluate("document.dispatchEvent(new Event('visibilitychange'))")
    button(page, "Refresh").press("Enter")
    visible(page, "PARTIAL")
    expect(history).to_have_value("page-52")
    assert len(held) == 1
    with page.expect_response(status):
        held[0].fulfill(status=503, json={})
    page.unroute(status)
    expect(history).to_have_value("page-52")
    page.route(status, lambda route: route.fulfill(status=401, json={}), times=1)
    page.clock.fast_forward(31_000)
    expect(page.get_by_label("Access token")).to_be_focused()
    expect(history).to_have_count(0)
    expect(button(page, "Report opened")).to_have_count(0)


def matrix(browser, proc, screenshots):
    for phase in ("empty", "stale", "fresh", "restart", "partial", "signed"):
        proc.stdin.write(phase + "\n")
        proc.stdin.flush()
        address = proc.stdout.readline().strip()
        access = proc.stdout.readline().strip()
        if not re.fullmatch(r"Local console http://127\.0\.0\.1:\d+/", address) or not access.startswith("Access token: "):
            raise RuntimeError("Could not start the Linux console")
        errors = []
        page = browser.new_page()
        page.set_default_timeout(5000)
        page.on("pageerror", lambda _: errors.append("Uncaught JavaScript error"))
        try:
            if phase == "signed":
                page.clock.install()
            login(page, address.split()[-1], access.split()[-1])
            fingerprint = None
            if phase == "signed":
                fingerprint = proc.stdout.readline().strip()
                assert re.fullmatch(r"sha256:[0-9a-f]{64}", fingerprint)
                visible(page, "No report loaded")
                visible(page, fingerprint)
                proc.stdin.write("publish-partial\n")
                proc.stdin.flush()
                assert proc.stdout.readline().strip() == "published-partial"
                check_new_report(page, "New report #1 (PARTIAL).", "No complete report.", screenshots)
                visible(page, "Partial report #1")
                visible(page, "Signed source report")
                visible(page, fingerprint)
                proc.stdin.write("publish\n")
                proc.stdin.flush()
                assert proc.stdout.readline().strip() == "published"
                check_new_report(page, "New report #52 (FRESH).", "Last complete #52 (FRESH).", screenshots)
                history = page.get_by_label("Snapshot history")
                expect(history.locator("option")).to_have_count(50)
                button(page, "Older snapshots").press("Enter")
                expect(history.locator("option")).to_have_count(52)
                history.select_option("prior")
                visible(page, "HISTORICAL")
                expect(history).to_have_value("prior")
                button(page, "Refresh").click()
                page.get_by_text("Signed source report · fixture · page-52", exact=True).click()
            for width in (390, 720, 1440):
                page.set_viewport_size({"width": width, "height": 900})
                for theme in ("dark", "light"):
                    label = f"{phase}-{width}-{theme}"
                    print("Checking", label, flush=True)
                    if page.evaluate("getComputedStyle(document.documentElement).colorScheme") != theme:
                        button(page, theme.capitalize() + " theme").press("Enter")
                    assert page.evaluate("getComputedStyle(document.documentElement).colorScheme") == theme
                    check_phase(page, phase, screenshots, label, width == 1440 and theme == "light", fingerprint)
                    assert not errors, errors
            if phase == "signed":
                check_stream_recovery(page, proc, screenshots)
                assert not errors, errors
        finally:
            page.close()
        proc.stdin.write("stop\n")
        proc.stdin.flush()
    assert proc.wait(timeout=15) == 0


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--wsl", help="Run the CLI in this WSL distribution")
    parser.add_argument("--screenshots", type=Path, help="Optional local screenshot directory")
    args = parser.parse_args()
    if not __debug__ or os.environ.get("DEBUG") or os.environ.get("PWDEBUG"):
        parser.error("Use enabled assertions and disable Playwright debug logging")
    cmd = ["wsl.exe", "-d", args.wsl, "--", "python3"] if args.wsl else [sys.executable]
    with sync_playwright() as pw:
        browser = pw.chromium.launch()
        try:
            print("Chromium", browser.version)
            with subprocess.Popen(cmd + ["tests/console/session.py"], stdin=subprocess.PIPE,
                                  stdout=subprocess.PIPE, text=True) as proc:
                matrix(browser, proc, args.screenshots)
        finally:
            browser.close()
    print("PASS console browser matrix")


if __name__ == "__main__":
    main()
