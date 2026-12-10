#!/usr/bin/env python3
"""Render a 1920x1080 malware-report-flow SVG cleanly to a crisp PNG.

Tries Playwright (system Edge / Chrome / bundled Chromium) first for exact CSS & SVG
marker/font fidelity, then falls back to PyMuPDF (pymupdf) if no browser channel is available.
"""
import pathlib
import sys


def render_with_playwright(svg_text: str, out_png: pathlib.Path) -> bool:
    try:
        from playwright.sync_api import sync_playwright
    except Exception:
        return False

    html = (
        "<!doctype html><html><head><meta charset='utf-8'>"
        "<style>html,body{margin:0;padding:0;width:1920px;height:1080px;overflow:hidden;background:#F7F8F8;}"
        "svg{display:block;width:1920px;height:1080px;}</style></head><body>"
        + svg_text
        + "</body></html>"
    )
    with sync_playwright() as p:
        browser = None
        for kwargs in (
            {"headless": True, "channel": "msedge"},
            {"headless": True, "channel": "chrome"},
            {"headless": True},
        ):
            try:
                browser = p.chromium.launch(**kwargs)
                break
            except Exception:
                continue
        if browser is None:
            return False
        try:
            page = browser.new_page(viewport={"width": 1920, "height": 1080}, device_scale_factor=1)
            page.set_content(html, wait_until="load")
            page.screenshot(path=str(out_png), full_page=False)
            return out_png.is_file() and out_png.stat().st_size > 0
        finally:
            browser.close()


def render_with_pymupdf(svg_text: str, out_png: pathlib.Path) -> bool:
    try:
        import pymupdf
    except Exception:
        return False
    doc = pymupdf.open(stream=svg_text.encode("utf-8"), filetype="svg")
    try:
        pix = doc[0].get_pixmap(dpi=72)
        pix.save(str(out_png))
        return out_png.is_file() and out_png.stat().st_size > 0
    finally:
        doc.close()


def main() -> int:
    if len(sys.argv) < 3:
        print("usage: render_flow_png.py <input.svg> <output.png>", file=sys.stderr)
        return 2
    in_svg = pathlib.Path(sys.argv[1]).resolve()
    out_png = pathlib.Path(sys.argv[2]).resolve()
    svg_text = in_svg.read_text(encoding="utf-8")

    if render_with_playwright(svg_text, out_png):
        return 0
    if render_with_pymupdf(svg_text, out_png):
        return 0
    print("No SVG->PNG backend succeeded (tried playwright msedge/chrome/chromium and pymupdf)", file=sys.stderr)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
