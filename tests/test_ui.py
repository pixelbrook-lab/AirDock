"""UI regression tests using an isolated Chromium profile and synthetic device data only."""

import os
from pathlib import Path

from playwright.sync_api import sync_playwright

HTML = (Path(__file__).resolve().parents[1] / "src/web/airdock.html").read_text(
    encoding="utf8"
)


def sample():
    now = 1797187580
    apps = [
        {
            "label": "Keyboard",
            "bundle": "test.keyboard",
            "created": 1797187594,
            "expires_at": 1797792394,
            "days": 6,
            "members": [{}, {}],
            "level": "ok",
            "status": "valid",
        },
        {
            "label": "Reader",
            "bundle": "test.reader",
            "status": "missing",
            "can_repair": True,
            "level": "bad",
            "expires_at": None,
        },
        {
            "label": "Emulator",
            "bundle": "test.simulator",
            "status": "missing",
            "can_repair": True,
            "level": "bad",
            "expires_at": None,
        },
    ]
    return {
        "now": now,
        "busy": False,
        "pairing": True,
        "account": {
            "present": True,
            "apple_id": "test@example.invalid",
            "password_saved": True,
            "team": True,
        },
        "phone": {
            "verified_at": now - 12,
            "address": "127.0.0.1:49152",
            "reachable": True,
            "checking": False,
        },
        "apps": apps,
        "job": {"kind": "", "lines": []},
        "login": {"phase": "idle"},
        "history": [],
        "automation": {
            "enabled": True,
            "device_states": {
                "d": {
                    "online": True,
                    "last_query": now - 12,
                    "apps": apps,
                    "checks": [
                        {
                            "time": now,
                            "source": "deadline",
                            "result": "partial",
                            "apps": 3,
                            "incomplete": 2,
                        }
                    ],
                }
            },
            "device_rules": {"d": {"mode": "elapsed", "days": 3, "enabled": True}},
        },
        "network": {
            "mode": "manual",
            "rows": [],
            "selected": "127.0.0.1:1",
            "message": "test",
            "updated": now,
        },
        "manager": {
            "device": {"name": "Test iPad"},
            "devices": [
                {"id": "d", "name": "Test iPad", "model": "iPad", "online": True}
            ],
            "config": {
                "default_device_id": "d",
                "default_device_name": "iPad",
                "max_ipa_mb": 2048,
                "queue_ttl_hours": 12,
            },
            "free_bytes": 10**10,
            "jobs": [],
            "notices": [],
            "busy": False,
            "renewal_records": [],
            "profile_backups": {
                "keep_count": 3,
                "keep_days": 7,
                "total_bytes": 0,
                "rows": [],
                "events": [],
            },
            "activities": [
                {
                    "id": "act1",
                    "time": now,
                    "ok": True,
                    "title": "远程 JIT · app",
                    "device_name": "iPad",
                },
                {
                    "id": "act2",
                    "time": now,
                    "ok": True,
                    "title": "已续签",
                    "device_name": "iPad",
                },
            ],
        },
        "jit": {"ddi_ready": True, "token_configured": True},
    }


def test(p, width, height, proxy):
    state = sample()
    seen = []
    errors = []
    calls = []
    auto_actions = []
    page = p.new_page(
        viewport={"width": width, "height": height},
        timezone_id="Asia/Taipei",
        is_mobile=width < 800,
        has_touch=width < 800,
    )
    page.set_default_timeout(6000)
    page.on("pageerror", lambda e: errors.append(str(e)))
    page.on("dialog", lambda d: d.accept())
    prefix = "/cgi-bin/luci/admin/services/airdock/proxy" if proxy else ""

    def respond(route):
        req = route.request
        url = req.url.replace("http://localhost", "")
        if url == prefix + "/":
            return route.fulfill(
                status=200, content_type="text/html; charset=utf-8", body=HTML
            )
        if url == prefix + "/api/state":
            return route.fulfill(json=state)
        if url == prefix + "/api/jit/auto-settings":
            body = req.post_data_json
            auto_actions.append(body)
            assert body["device_id"] == "d" and body["bundle_id"] == "test.keyboard"
            auto = state["jit"].setdefault("automation", {"rules": []})
            if body.get("issue_token"):
                auto["rules"][0]["token_configured"] = True
                return route.fulfill(
                    json={
                        "ok": True,
                        "token": "a" * 64,
                        "endpoint": "http://example.invalid/api/jit/auto",
                    }
                )
            auto["rules"] = (
                []
                if body["mode"] == "off"
                else [
                    {
                        **body,
                        "status": "armed",
                        "updated": state["now"],
                        "message": "等待启动",
                    }
                ]
            )
            return route.fulfill(json={"ok": True})
        if url == prefix + "/api/renew":
            seen.append(req.post_data_json)
            return route.fulfill(json={"ok": True})
        if url == prefix + "/api/manager/preflight":
            assert req.post_data_json["monitor_jit"] is False
            calls.append("start")
            return route.fulfill(
                json={
                    "automation": {
                        "job": {"id": "job"},
                        "upload_ticket": "test-ticket",
                        "stream_chunk_bytes": 4,
                    }
                }
            )
        if url.startswith(
            ("/airdock-stream" if proxy else "") + "/api/ipa/jobs/job/chunks"
        ):
            off = int(url.split("offset=")[-1])
            calls.append(off)
            if off == 4 and calls.count(4) <= 4:
                return route.abort("connectionreset")
            return route.fulfill(
                json={"automation": {"received": off + len(req.post_data_buffer)}}
            )
        if url == prefix + "/api/manager/finish":
            calls.append("finish")
            return route.fulfill(json={"ok": True})
        if url == prefix + "/api/automation/settings":
            data = req.post_data_json
            state["automation"]["device_rules"]["d"] = data
            return route.fulfill(json={"automation": {"next_check": 1797187594}})
        if url.endswith("favicon.ico"):
            return route.fulfill(status=204)
        errors.append(url)
        route.abort()

    page.route("**/*", respond)
    page.goto("http://localhost" + prefix + "/")
    try:
        page.locator("#apps li").first.wait_for()
        assert page.locator("#apps li").count() == 3
        assert page.get_by_text("补签此应用", exact=True).count() == 2
        assert "2026/12/21 02:46:34" in page.locator("#apps").text_content()
        assert page.evaluate("remaining(101800,100000)") == "剩余 30 分钟"
        assert (
            page.evaluate("logTime('2026-12-13T18:46:19Z (resident probe)')")
            == 1797187579
        )
        assert page.evaluate("document.documentElement.scrollWidth<=innerWidth+1")
        assert not page.locator("#install-jit").is_checked()
        page.locator("#smart-jit > summary").click()
        choices = page.locator("#smart-jit-list select")
        assert choices.count() == 3
        assert all(choices.nth(i).input_value() == "off" for i in range(3))
        assert not choices.first.is_disabled() and choices.nth(1).is_disabled()
        first = page.locator("#smart-jit-list li").first
        save = first.get_by_text("保存", exact=True)
        choices.first.select_option("shortcut")
        page.evaluate("refresh()")
        assert choices.first.input_value() == "shortcut"
        assert not auto_actions
        save.click()
        page.wait_for_function(
            "!smartSaving && document.querySelector('#smart-jit-list li').dataset.mode==='shortcut'"
        )
        first.get_by_text("生成自动化参数", exact=True).click()
        page.wait_for_function(
            "!smartSaving && !document.getElementById('smart-jit-guide').hidden"
        )
        assert (
            "X-AirDock-Auto-Token" in page.locator("#smart-jit-values").text_content()
        )
        assert "test.keyboard" in page.locator("#smart-jit-values").text_content()
        assert "/api/jit/auto" in page.locator("#smart-jit-values").text_content()
        assert page.evaluate("document.documentElement.scrollWidth<=innerWidth+1")
        page.locator("#smart-jit-hide").click()
        assert page.locator("#smart-jit-values").text_content() == ""
        for choice in ["monitor", "off"]:
            choices.first.select_option(choice)
            save.click()
            page.wait_for_function(
                "mode=>!smartSaving && document.querySelector('#smart-jit-list li').dataset.mode===mode",
                arg=choice,
            )
            assert auto_actions[-1]["mode"] == choice
        assert len(auto_actions) == 4 and auto_actions[1]["issue_token"]
        assert page.locator("#smart-jit-count").text_content() == "全部关闭"
        assert not seen
        page.locator("#smart-jit > summary").click()
        page.get_by_text("补签此应用", exact=True).first.click()
        page.wait_for_function("!renewSubmitting")
        assert seen[-1] == {"mode": "repair", "bundle": "test.reader"}
        page.locator("#btn-due").click()
        page.wait_for_function("!renewSubmitting")
        assert seen[-1] == {"mode": "due"}
        page.locator("#btn-all").click()
        page.wait_for_function("!renewSubmitting")
        assert seen[-1] == {"mode": "now"}
        page.get_by_text("自动续签设置", exact=True).click()
        page.locator("#auto-days").fill("2.5")
        page.evaluate("refresh()")
        assert page.locator("#auto-days").input_value() == "2.5"
        page.locator("#auto-save").click()
        page.wait_for_function("!autoSaving")
        assert state["automation"]["device_rules"]["d"]["days"] == 2.5
        page.evaluate(
            "document.querySelector('#records-filter').closest('details').open=true"
        )
        for opt, text in [("jit", "远程 JIT"), ("renew", "已续签")]:
            page.locator("#records-filter").select_option(opt)
            assert page.locator("#service-records li").count() == 1
            assert text in page.locator("#service-records").text_content()
        if proxy:
            page.locator("#ipa-file").set_input_files(
                {
                    "name": "sample.ipa",
                    "mimeType": "application/octet-stream",
                    "buffer": b"0123456789",
                }
            )
            page.locator("#upload-resume").wait_for(state="visible", timeout=11000)
            page.locator("#upload-resume").click()
            page.wait_for_function(
                "document.getElementById('upload-feedback').textContent.includes('已提交安装队列')"
            )
            assert calls == ["start", 0, 4, 4, 4, 4, 4, 8, "finish"], calls
        state["apps"] = []
        state["phone"]["reachable"] = None
        page.evaluate("refresh()")
        assert "待重新确认" in page.locator("#phone-pill").inner_text()
        assert page.locator("#apps li").count() == 0
        assert not errors, errors
        print(
            "PASS",
            width,
            height,
            "LuCI" if proxy else "direct",
            seen,
            calls,
            flush=True,
        )
    except Exception:
        print(
            "FAIL",
            errors,
            page.locator("#phone-error").text_content(),
            calls,
            flush=True,
        )
        raise
    finally:
        page.close()


if __name__ == "__main__":
    with sync_playwright() as pw:
        browser = pw.chromium.launch(
            headless=True,
            **(
                {"channel": os.environ["AIRDOCK_TEST_BROWSER"]}
                if os.environ.get("AIRDOCK_TEST_BROWSER")
                else {}
            ),
        )
        try:
            for size in [(1440, 900, False), (390, 844, True), (820, 1180, False)]:
                test(browser, *size)
        finally:
            browser.close()
