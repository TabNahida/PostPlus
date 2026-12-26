"""Optional Playwright smoke checks. All requests, including the API, stay local."""
from pathlib import Path
from urllib.parse import urlsplit

from playwright.sync_api import expect, sync_playwright


WEB = Path(__file__).resolve().parents[1] / "web"
ORIGIN = "https://postplus.test"
USER = "alex@example.com"
MESSAGES = [
    dict(id=str(i), uid=i, folder="INBOX", subject=f"Update {i}", seen=False,
         size=120, text="Hello", **{"from": "Sam <sam@example.com>", "to": USER})
    for i in range(1, 5)
]


def check(page):
    errors = []
    page.on("pageerror", lambda error: errors.append(str(error)))
    signed_in = False
    defaults = {"domain": "example.com", "ports": {}, "allow_insecure_auth": True}
    responses = {
        "/api/public/config": defaults,
        "/api/setup": {"defaults": defaults, "schema": []},
        "/api/session": {"username": USER, "admin": True, "csrf": "fixture"},
        "/api/folders": {"folders": [{"name": "INBOX", "unread": len(MESSAGES)}]},
        "/api/messages": {"messages": MESSAGES},
        "/api/admin/stats": {"messages": 4, "queued": 0, "bytes": 480},
        "/api/admin/users": {"users": [{"username": USER, "admin": True}]},
        "/api/admin/queue": {"jobs": []},
        "/api/admin/config": {"values": defaults, "schema": []},
        "/api/public/invitations/inspect": {"domain": "example.com"},
    }
    for message in MESSAGES:
        responses["/api/messages/" + message["id"]] = {"message": message, "raw": message["text"]}

    def respond(route):
        path = urlsplit(route.request.url).path
        if path.startswith("/api/"):
            ok = signed_in or path != "/api/session"
            route.fulfill(status=200 if ok else 401, json={"ok": ok, **responses.get(path, {})})
        elif path in assets:
            route.fulfill(path=assets[path])
        else:
            route.abort()

    def fits():
        # Wide tables and long message bodies may scroll inside their own panels.
        overflow = page.locator("html, .workspace, .mail-toolbar, .login-panel, .setup-page, "
                                ".admin-content, dialog[open]").evaluate_all("""
            nodes => nodes.filter(el => el.clientWidth && el.scrollWidth > el.clientWidth + 1)
                          .map(el => el.id || el.className || el.tagName)
        """)
        assert not overflow, (page.url, page.viewport_size, overflow)

    assets = {"/" + file.name: file for file in WEB.iterdir() if file.is_file()}
    page.route("**/*", respond)
    page.set_default_timeout(5000)
    page.goto(ORIGIN + "/index.html")
    expect(page.locator("#login-domain")).to_contain_text("example.com")
    page.click("#password-visibility")
    expect(page.locator("#login-password")).to_have_attribute("type", "text")
    page.click(".login-language button")
    page.select_option("#preference-language", "zh-CN")
    page.select_option("#preference-theme", "dark")
    page.select_option("#preference-density", "compact")
    page.click("#preferences-dialog .primary")
    fits()

    signed_in = True
    page.reload()
    rows = page.locator(".message-row")
    expect(rows).to_have_count(len(MESSAGES))
    expect(page.locator("html")).to_have_attribute("lang", "zh-CN")
    expect(page.locator("html")).to_have_attribute("data-theme", "dark")
    divider = page.locator("#pane-divider")
    initial = page.locator("#message-column").evaluate("el => el.offsetWidth")
    expect(divider).to_have_attribute("aria-valuenow", str(initial))
    divider.press("ArrowRight")
    expect(divider).to_have_attribute("aria-valuenow", str(initial + 16))
    page.reload()
    expect(divider).to_have_attribute("aria-valuenow", str(initial + 16))
    divider.press("Enter")
    expect(divider).to_have_attribute("aria-valuenow", str(initial))
    bounds = divider.bounding_box()
    x, y = bounds["x"] + bounds["width"] / 2, bounds["y"] + bounds["height"] / 2
    page.mouse.move(x, y)
    page.mouse.down()
    page.mouse.move(x + 48, y, steps=4)
    page.mouse.up()
    expect(divider).to_have_attribute("aria-valuenow", str(initial + 48))
    divider.dblclick()
    expect(divider).to_have_attribute("aria-valuenow", str(initial))
    page.keyboard.press("/")
    expect(page.locator("#mail-search-query")).to_be_focused()
    page.locator("#mail-search-query").press("/")
    expect(page.locator("#mail-search-query")).to_have_value("/")
    rows.first.focus()
    page.keyboard.press("ArrowDown")
    expect(rows.nth(1)).to_be_focused()
    expect(page.locator(".message-row.seen")).to_have_count(0)
    page.keyboard.press("Enter")
    expect(page.locator("#message-subject")).to_have_text("Update 3")
    fits()

    page.set_viewport_size({"width": 320, "height": 640})
    page.click("#message-move")
    expect(page.locator("#message-move-menu")).to_be_in_viewport()
    page.keyboard.press("Escape")
    expect(page.locator("#reader")).to_be_visible()
    page.keyboard.press("Escape")
    expect(rows.nth(1)).to_be_focused()
    page.click("#mobile-compose")
    expect(page.locator("#compose-dialog")).to_be_visible()
    fits()
    page.keyboard.press("Escape")
    page.click("#navigation-toggle")
    expect(page.locator("#portal-navigation")).to_have_attribute("aria-modal", "true")
    page.keyboard.press("Escape")
    expect(page.locator("#navigation-toggle")).to_be_focused()
    page.click(".mail-search-filters summary")
    expect(rows.first).to_be_in_viewport()
    fits()

    page.goto(ORIGIN + "/admin.html")
    page.click("#navigation-toggle")
    page.click("#nav-accounts")
    expect(page.locator("#users-body")).to_contain_text(USER)
    expect(page.locator(".account-actions button").last).to_be_in_viewport()
    fits()
    page.goto(ORIGIN + "/register.html#pp_inv_" + "a" * 64)
    expect(page.locator("#register-form")).to_be_visible()
    fits()
    page.goto(ORIGIN + "/setup.html")
    page.fill("#setup-token", "fixture")
    page.click("#setup-unlock-submit")
    expect(page.locator("#setup-domain")).to_be_visible()
    fits()
    assert not errors, errors


if __name__ == "__main__":
    with sync_playwright() as playwright:
        browser = playwright.chromium.launch()
        try:
            check(browser.new_page(viewport={"width": 1280, "height": 800}, reduced_motion="reduce"))
        finally:
            browser.close()
    print("PASS portal layouts, keyboard navigation, display preferences and mobile actions")
