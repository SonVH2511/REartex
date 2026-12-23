#!/usr/bin/env python3
"""Render an authentic REartex code PoC screenshot via the embedded `/poc-render` UI route.

Single source of truth: captures `#poc-shot` DOM produced by `<REPoCFrame>` in the running
REartex server (same `tokenizeCodeLine`, `RE_CODE_PALETTE`, and Sticky Scroll logic as
Functions & Annotations and the interactive Capture PoC modal).

Supports Python Playwright first (`msedge` -> `chrome` -> bundled `chromium`), and falls back
to Node Playwright (used in the official Docker runtime image) when Python Playwright is absent.
"""
import json
import os
import pathlib
import shutil
import subprocess
import sys


def render_with_python_playwright(payload: dict, out_png: pathlib.Path, render_url: str) -> tuple[bool, str]:
    try:
        from playwright.sync_api import sync_playwright
    except Exception as exc:
        return False, f"python playwright unavailable: {exc}"

    width_px = 1600 if payload.get("auto_width") else max(560, min(1600, int(payload.get("width_px") or 1160)))
    with sync_playwright() as p:
        browser = None
        last_err = ""
        for kwargs in (
            {"headless": True, "channel": "msedge"},
            {"headless": True, "channel": "chrome"},
            {"headless": True},
        ):
            try:
                browser = p.chromium.launch(**kwargs)
                break
            except Exception as exc:
                last_err = str(exc)
                continue
        if browser is None:
            return False, f"no chromium/edge launch succeeded: {last_err}"
        try:
            page = browser.new_page(viewport={"width": width_px, "height": 900}, device_scale_factor=2)
            page.goto(render_url, wait_until="domcontentloaded", timeout=20000)
            page.wait_for_function("() => Boolean(window.__pocRenderBooted && window.__renderPoC)", timeout=20000)
            res = page.evaluate("async (arg) => await window.__renderPoC(arg)", payload)
            if not res or not res.get("ok"):
                return False, f"__renderPoC returned {res!r}"
            page.wait_for_selector('#poc-shot[data-poc-ready="1"]', timeout=10000)
            kind = payload.get("language")
            if kind in ("world-map", "snippet", "cfg", "cfg_overview") and page.locator("#poc-shot").get_attribute("data-poc-kind") != kind:
                return False, "Print view does not support this illustration. Refresh the embedded UI."
            if kind == "world-map":
                figure = payload["world_map"]
                selected = (figure.get("primary") or []) + (figure.get("secondary") or [])
                expected = set(selected).intersection(figure.get("dots") or {})
                actual = page.locator("#poc-shot circle[data-country]").evaluate_all("els => els.map(el => el.dataset.country)")
                if expected != set(actual):
                    return False, "Map markers differ from the supplied dataset. Check the print UI version."
            page.locator("#poc-shot").screenshot(path=str(out_png), animations="disabled")
            if out_png.is_file() and out_png.stat().st_size > 0:
                return True, ""
            return False, "screenshot produced empty file"
        except Exception as exc:
            return False, f"python playwright render error: {exc}"
        finally:
            browser.close()


NODE_HELPER = r"""
const fs = require("fs");
// With node -e there is no script filename in argv.
const [payloadPath, outPath, renderUrl] = process.argv.slice(1);
const payload = JSON.parse(fs.readFileSync(payloadPath, "utf8"));
const widthPx = payload.auto_width ? 1600 : Math.max(560, Math.min(1600, parseInt(payload.width_px || 1160, 10) || 1160));
let pw;
for (const mod of ["playwright", "playwright-core"]) {
  try { pw = require(mod); break; } catch (_) {}
}
if (!pw) {
  console.error("node playwright module not found");
  process.exit(4);
}
(async () => {
  let browser = null;
  let lastErr = "";
  for (const opts of [{ headless: true, channel: "msedge" }, { headless: true, channel: "chrome" }, { headless: true }]) {
    try { browser = await pw.chromium.launch(opts); break; } catch (e) { lastErr = String(e); }
  }
  if (!browser) {
    console.error("node playwright launch failed:", lastErr);
    process.exit(5);
  }
  try {
    const page = await browser.newPage({ viewport: { width: widthPx, height: 900 }, deviceScaleFactor: 2 });
    await page.goto(renderUrl, { waitUntil: "domcontentloaded", timeout: 20000 });
    await page.waitForFunction(() => Boolean(window.__pocRenderBooted && window.__renderPoC), { timeout: 20000 });
    const res = await page.evaluate(async (arg) => await window.__renderPoC(arg), payload);
    if (!res || !res.ok) throw new Error("__renderPoC failed: " + JSON.stringify(res));
    await page.waitForSelector('#poc-shot[data-poc-ready="1"]', { timeout: 10000 });
    if (["world-map", "snippet", "cfg", "cfg_overview"].includes(payload.language) &&
        await page.locator("#poc-shot").getAttribute("data-poc-kind") !== payload.language) {
      throw new Error("Print view does not support this illustration. Refresh the embedded UI.");
    }
    if (payload.language === "world-map") {
      const m = payload.world_map;
      const expected = [...m.primary, ...(m.secondary || [])].filter(code => m.dots?.[code]);
      const actual = await page.locator("#poc-shot circle[data-country]").evaluateAll(els => els.map(el => el.dataset.country));
      if (expected.length !== actual.length || expected.some(code => !actual.includes(code))) {
        throw new Error("Map markers differ from the supplied dataset. Check the print UI version.");
      }
    }
    await page.locator("#poc-shot").screenshot({ path: outPath, animations: "disabled" });
  } finally {
    await browser.close();
  }
})().catch((err) => {
  console.error(String(err));
  process.exit(1);
});
"""


def render_with_node_playwright(in_json: pathlib.Path, out_png: pathlib.Path, render_url: str) -> tuple[bool, str]:
    node_bin = shutil.which("node")
    if not node_bin:
        return False, "node binary not found"
    env = os.environ.copy()
    if not env.get("NODE_PATH"):
        npm_bin = shutil.which("npm")
        if npm_bin:
            try:
                root = subprocess.check_output([npm_bin, "root", "-g"], text=True, timeout=5).strip()
                if root:
                    env["NODE_PATH"] = root
            except Exception:
                pass
    proc = subprocess.run(
        [node_bin, "-e", NODE_HELPER, str(in_json), str(out_png), render_url],
        env=env,
        capture_output=True,
        text=True,
        timeout=35,
    )
    if proc.returncode == 0 and out_png.is_file() and out_png.stat().st_size > 0:
        return True, ""
    return False, (proc.stderr or proc.stdout or f"node exit {proc.returncode}").strip()


def main() -> int:
    if len(sys.argv) < 4:
        print("usage: render_poc_png.py <payload.json> <output.png> <render_url>", file=sys.stderr)
        return 2
    in_json = pathlib.Path(sys.argv[1]).resolve()
    out_png = pathlib.Path(sys.argv[2]).resolve()
    render_url = sys.argv[3].strip()
    if not (render_url.startswith("http://127.0.0.1:") or render_url.startswith("http://localhost:") or render_url.startswith("http://[::1]:")):
        print("refusing non-loopback render_url", file=sys.stderr)
        return 2

    payload = json.loads(in_json.read_text(encoding="utf-8"))
    ok, py_err = render_with_python_playwright(payload, out_png, render_url)
    if ok:
        return 0
    ok2, node_err = render_with_node_playwright(in_json, out_png, render_url)
    if ok2:
        return 0
    print(f"PoC PNG renderer unavailable ({py_err}; {node_err})", file=sys.stderr)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
