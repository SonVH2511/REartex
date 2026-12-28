package main

// BuildSplashHTML generates the unified REartex startup & recovery screen.
// Designed for small windows, 150% DPI, full keyboard navigation, long scrollable
// error messages without clipping actions, and prefers-reduced-motion.
func BuildSplashHTML(logoSVG string) string {
	return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>REartex</title>
<style>
  * { box-sizing: border-box; margin: 0; padding: 0; }
  :root {
    color-scheme: dark;
    --bg: #0d0d13;
    --surface: #14141d;
    --border: rgba(255, 255, 255, 0.1);
    --fg: #f4f4f5;
    --muted: #a1a1aa;
    --accent: #818cf8;
    --accent-solid: #4f46e5;
    --accent-hover: #6366f1;
    --danger-bg: rgba(239, 68, 68, 0.11);
    --danger-border: rgba(239, 68, 68, 0.38);
    --danger-fg: #fecaca;
  }
  html, body {
    width: 100%;
    height: 100%;
    background: var(--bg);
    color: var(--fg);
    font-family: "Segoe UI Variable", "Segoe UI", system-ui, -apple-system, sans-serif;
    overflow: hidden;
    user-select: none;
  }
  .titlebar {
    position: fixed;
    top: 0;
    left: 0;
    right: 0;
    height: 40px;
    display: flex;
    align-items: stretch;
    justify-content: flex-end;
    background: var(--bg);
    z-index: 20;
  }
  .drag-zone {
    flex: 1;
    height: 100%;
  }
  .win-btn {
    width: 46px;
    height: 40px;
    border: none;
    background: transparent;
    color: var(--muted);
    display: inline-flex;
    align-items: center;
    justify-content: center;
    cursor: default;
    transition: background-color 120ms ease, color 120ms ease;
  }
  .win-btn:hover {
    background: rgba(255, 255, 255, 0.08);
    color: var(--fg);
  }
  .win-btn.close:hover {
    background: #e81123;
    color: #ffffff;
  }
  .win-btn:focus-visible,
  .action-btn:focus-visible,
  .error-scroll:focus-visible {
    outline: 2px solid var(--accent);
    outline-offset: -2px;
  }
  .action-btn:focus-visible {
    outline-offset: 2px;
  }
  .viewport {
    position: fixed;
    inset: 40px 0 0 0;
    overflow-y: auto;
    display: flex;
    flex-direction: column;
    align-items: center;
    justify-content: safe center;
    padding: 20px 20px 28px;
  }
  .wrap {
    display: flex;
    flex-direction: column;
    align-items: center;
    gap: 18px;
    width: 100%;
    max-width: 520px;
    text-align: center;
  }
  .mark {
    width: min(156px, 38vw);
    height: auto;
    display: flex;
    align-items: center;
    justify-content: center;
    animation: breathe 2.2s ease-in-out infinite;
  }
  .mark svg {
    width: 100%;
    height: auto;
    display: block;
  }
  @keyframes breathe {
    0%, 100% { opacity: 0.92; transform: translateY(0); }
    50% { opacity: 1; transform: translateY(-2px); }
  }
  .brand {
    font-size: 20px;
    font-weight: 600;
    letter-spacing: 0.08em;
    color: var(--fg);
  }
  .brand .re {
    color: var(--accent);
  }
  .subtitle {
    margin-top: -10px;
    font-size: 12px;
    color: var(--muted);
  }
  .status-row {
    display: flex;
    align-items: center;
    justify-content: center;
    gap: 10px;
    font-size: 13px;
    color: var(--muted);
    min-height: 22px;
  }
  .spinner {
    width: 14px;
    height: 14px;
    flex-shrink: 0;
    border-radius: 50%;
    border: 2px solid rgba(129, 140, 248, 0.25);
    border-top-color: var(--accent);
    animation: spin 0.75s linear infinite;
  }
  @keyframes spin {
    to { transform: rotate(360deg); }
  }
  .error-box {
    display: none;
    flex-direction: column;
    gap: 12px;
    padding: 16px;
    border-radius: 10px;
    background: var(--danger-bg);
    border: 1px solid var(--danger-border);
    color: var(--danger-fg);
    font-size: 12.5px;
    line-height: 1.5;
    text-align: left;
    width: 100%;
  }
  .error-title {
    font-size: 13.5px;
    font-weight: 600;
    color: #fee2e2;
  }
  .error-scroll {
    max-height: min(36vh, 210px);
    overflow-y: auto;
    padding: 8px 10px;
    border-radius: 6px;
    background: rgba(13, 13, 19, 0.55);
    border: 1px solid rgba(255, 255, 255, 0.08);
    user-select: text;
    white-space: pre-wrap;
    word-break: break-word;
    font-family: ui-monospace, "Cascadia Mono", Consolas, monospace;
    font-size: 12px;
    line-height: 1.5;
  }
  .error-actions {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 8px;
    flex-shrink: 0;
  }
  .action-btn {
    padding: 7px 16px;
    border-radius: 7px;
    font-size: 12.5px;
    font-weight: 500;
    cursor: pointer;
    transition: background-color 120ms ease, border-color 120ms ease;
  }
  .retry-btn {
    border: 1px solid rgba(129, 140, 248, 0.5);
    background: var(--accent-solid);
    color: #ffffff;
  }
  .retry-btn:hover { background: var(--accent-hover); }
  .retry-btn:disabled { opacity: 0.6; cursor: default; }
  .close-btn {
    border: 1px solid var(--border);
    background: var(--surface);
    color: var(--fg);
  }
  .close-btn:hover { background: rgba(255, 255, 255, 0.08); }
  @media (max-height: 430px), (max-width: 460px) {
    .viewport {
      justify-content: flex-start;
      padding: 12px 14px 20px;
    }
    .wrap { gap: 12px; }
    .mark { width: 88px; }
    .subtitle { display: none; }
    .error-scroll { max-height: 140px; }
  }
  @media (prefers-reduced-motion: reduce) {
    .mark { animation: none; }
    .spinner {
      animation: none;
      border-color: var(--accent);
      background: rgba(129, 140, 248, 0.22);
    }
    .win-btn, .action-btn { transition: none; }
  }
</style>
</head>
<body>
  <div class="titlebar">
    <div class="drag-zone" id="splash-drag"></div>
    <button class="win-btn" type="button" aria-label="Minimize" title="Minimize" onclick="window.__reartexWinMinimize && window.__reartexWinMinimize()">
      <svg width="10" height="10" viewBox="0 0 10 10" aria-hidden="true"><path d="M1 5h8" stroke="currentColor" stroke-width="1.1"/></svg>
    </button>
    <button class="win-btn" type="button" aria-label="Maximize" title="Maximize" onclick="window.__reartexWinToggleMaximize && window.__reartexWinToggleMaximize()">
      <svg width="10" height="10" viewBox="0 0 10 10" aria-hidden="true"><rect x="1.5" y="1.5" width="7" height="7" fill="none" stroke="currentColor" stroke-width="1.1"/></svg>
    </button>
    <button class="win-btn close" type="button" aria-label="Close REartex" title="Close REartex" onclick="window.__reartexWinClose && window.__reartexWinClose()">
      <svg width="10" height="10" viewBox="0 0 10 10" aria-hidden="true"><path d="M1.5 1.5l7 7M8.5 1.5l-7 7" stroke="currentColor" stroke-width="1.1"/></svg>
    </button>
  </div>
  <main class="viewport">
    <div class="wrap">
      <div class="mark" aria-hidden="true">` + logoSVG + `</div>
      <div class="brand"><span class="re">RE</span>artex</div>
      <p class="subtitle">Autonomous Reverse Engineering &amp; Security</p>
      <div id="status-row" class="status-row" role="status" aria-live="polite">
        <div class="spinner" aria-hidden="true"></div>
        <span id="status-text">Initializing REartex…</span>
      </div>
      <section id="error-box" class="error-box" role="alert" aria-labelledby="error-heading">
        <div id="error-heading" class="error-title">Could not start REartex</div>
        <div id="error-text" class="error-scroll" tabindex="0" aria-label="Startup error details"></div>
        <div class="error-actions">
          <button id="retry-btn" class="action-btn retry-btn" type="button">Retry</button>
          <button id="close-btn" class="action-btn close-btn" type="button">Close</button>
        </div>
      </section>
    </div>
  </main>
  <script>
    (function() {
      var drag = document.getElementById('splash-drag');
      if (drag) {
        drag.addEventListener('mousedown', function(e) {
          if (e.button === 0 && e.detail === 1 && window.__reartexWinStartDrag) {
            window.__reartexWinStartDrag();
          }
        });
        drag.addEventListener('dblclick', function() {
          if (window.__reartexWinToggleMaximize) window.__reartexWinToggleMaximize();
        });
      }
      var retryBtn = document.getElementById('retry-btn');
      var closeBtn = document.getElementById('close-btn');
      if (retryBtn) {
        retryBtn.addEventListener('click', function() {
          if (retryBtn.disabled) return;
          retryBtn.disabled = true;
          if (window.reartexRetry) window.reartexRetry();
        });
      }
      if (closeBtn) {
        closeBtn.addEventListener('click', function() {
          if (window.__reartexWinClose) window.__reartexWinClose();
        });
      }
      var recovering = false;
      var recoverToApp = function(targetUrl) {
        if (recovering || !targetUrl) return;
        recovering = true;
        try { window.history.forward(); } catch (_) {}
        setTimeout(function() {
          try { window.location.replace(targetUrl); } catch (_) {}
        }, 120);
      };
      var notifyReady = function() {
        if (window.__ARTEX_DESKTOP__ && typeof window.__reartexWinClose === 'function' && typeof window.__reartexSplashReady === 'function') {
          try {
            var res = window.__reartexSplashReady();
            if (res && typeof res.then === 'function') {
              res.then(function(url) {
                if (typeof url === 'string' && url) recoverToApp(url);
              }).catch(function() {});
            } else if (typeof res === 'string' && res) {
              recoverToApp(res);
            }
          } catch (_) {}
          return true;
        }
        return false;
      };
      if (!notifyReady()) {
        var tries = 0;
        var timer = setInterval(function() {
          if (notifyReady() || ++tries > 40) clearInterval(timer);
        }, 15);
      }
      window.addEventListener('pageshow', function(e) {
        if (e && e.persisted) {
          recovering = false;
          notifyReady();
        }
      });
    })();
    window.__setStatus = function(msg) {
      var statusRow = document.getElementById('status-row');
      var errorBox = document.getElementById('error-box');
      var statusText = document.getElementById('status-text');
      var retryBtn = document.getElementById('retry-btn');
      if (statusRow) statusRow.style.display = 'flex';
      if (errorBox) errorBox.style.display = 'none';
      if (statusText) statusText.textContent = msg;
      if (retryBtn) retryBtn.disabled = false;
    };
    window.__setError = function(msg) {
      var statusRow = document.getElementById('status-row');
      var errorBox = document.getElementById('error-box');
      var errorText = document.getElementById('error-text');
      var retryBtn = document.getElementById('retry-btn');
      if (statusRow) statusRow.style.display = 'none';
      if (errorBox) errorBox.style.display = 'flex';
      if (errorText) {
        errorText.textContent = msg;
        errorText.scrollTop = 0;
      }
      if (retryBtn) {
        retryBtn.disabled = false;
        retryBtn.focus();
      }
    };
  </script>
</body>
</html>`
}
