"""Monochrome Light/Dark Embedded Web Interface following the VietOps studio template."""

from __future__ import annotations

import html
import json

from service.config import (
    HUB_UI_URL,
    OAUTH_CLIENT_ID,
    SERVICE_VERSION,
    oauth_redirect_uri,
)


def render_ui_html(
    *,
    lang: str,
    theme: str,
    slug: str,
    user_name: str,
    user_email: str,
    user_role: str,
    is_proxy_verified: bool,
) -> str:
    is_en = lang == "en"
    initial_theme = "dark" if theme == "dark" else "light"
    redirect_uri = oauth_redirect_uri(slug)

    safe_user_name = html.escape(user_name)
    safe_user_email = html.escape(user_email)
    safe_user_role = html.escape(user_role)
    badge_text = "✓ HMAC Proxy Verified" if is_proxy_verified else "Direct Mode"

    t = {
        "title": "Spam Guard Microservice UI" if is_en else "Spam Guard — Phân loại SPAM & Blacklist",
        "oauthBtn": "Authorize OAuth2 Inline" if is_en else "Cấp quyền OAuth2 ngay tại đây",
        "themeBtn": "Toggle Theme" if is_en else "Đổi giao diện",
        "oauthTitle": (
            "Inline OAuth2 User Profile & Token Received"
            if is_en
            else "Đã nhận thông tin User & Token qua Inline OAuth2"
        ),
        "classifyTitle": "SPAM & Phishing Classifier" if is_en else "Phân loại SPAM & Tự động Blacklist",
        "classifyDesc": (
            "Combines domain ML, bilingual content ML, 234k+ suspicious domains, and live blacklist."
            if is_en
            else "Kết hợp ML tên miền, ML nội dung song ngữ, 234k+ miền đáng ngờ và danh sách đen."
        ),
        "senderLabel": "Sender Email" if is_en else "Email người gửi",
        "subjectLabel": "Subject" if is_en else "Tiêu đề",
        "bodyLabel": "Message Body" if is_en else "Nội dung tin nhắn",
        "autoBlLabel": "Auto-add detected SPAM to blacklist" if is_en else "Tự động đưa SPAM vào Blacklist",
        "classifyBtn": "Classify Message" if is_en else "Phân loại ngay",
        "demoBtn": "Run Demo Batch" if is_en else "Chạy bộ mẫu",
        "statsBtn": "Model Stats" if is_en else "Thống kê ML",
        "blTitle": "Blacklist Management" if is_en else "Quản lý Danh sách đen (Blacklist)",
        "blDesc": (
            "Search, add, or remove blacklisted emails and domains stored in JSON/TXT."
            if is_en
            else "Tra cứu, thêm mới hoặc gỡ bỏ email/tên miền khỏi blacklist cục bộ."
        ),
        "searchLabel": "Search Blacklist" if is_en else "Tìm kiếm trong Blacklist",
        "kindLabel": "Type" if is_en else "Loại",
        "addLabel": "Email or Domain to Add / Remove" if is_en else "Email hoặc tên miền cần thêm / xóa",
        "reasonLabel": "Reason (when adding)" if is_en else "Lý do (khi thêm)",
        "reloadBtn": "Load List" if is_en else "Tải danh sách",
        "addBtn": "Add" if is_en else "Thêm",
        "removeBtn": "Remove" if is_en else "Gỡ bỏ",
        "ready": "Ready." if is_en else "Sẵn sàng.",
        "running": "Running..." if is_en else "Đang xử lý...",
    }

    return f"""<!DOCTYPE html>
<html lang="{html.escape(lang)}" data-theme="{initial_theme}">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width,initial-scale=1" />
  <title>{t['title']}</title>
  <style>
    :root {{
      --bg: #ffffff;
      --surface: #fafafa;
      --text: #000000;
      --muted: #666666;
      --border: #e5e5e5;
      --btn-bg: #000000;
      --btn-text: #ffffff;
      --code-bg: #f5f5f5;
    }}
    html[data-theme="dark"] {{
      --bg: #000000;
      --surface: #0a0a0a;
      --text: #ffffff;
      --muted: #a3a3a3;
      --border: #262626;
      --btn-bg: #ffffff;
      --btn-text: #000000;
      --code-bg: #111111;
    }}
    * {{ box-sizing: border-box; }}
    body {{
      margin: 0;
      background: var(--bg);
      color: var(--text);
      font-family: Inter, system-ui, -apple-system, sans-serif;
      padding: 16px;
      transition: background .15s, color .15s;
    }}
    .container {{ max-width: 1100px; margin: 0 auto; display: grid; gap: 14px; }}
    .bar {{
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 12px;
      padding: 16px;
      display: flex;
      flex-wrap: wrap;
      justify-content: space-between;
      align-items: center;
      gap: 12px;
    }}
    .pill {{
      display: inline-flex;
      align-items: center;
      gap: 6px;
      padding: 3px 9px;
      border-radius: 999px;
      font-size: 11px;
      font-weight: 600;
      border: 1px solid var(--border);
      background: var(--bg);
    }}
    .dot {{ width: 7px; height: 7px; border-radius: 50%; background: var(--text); display: inline-block; }}
    .grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(320px, 1fr)); gap: 14px; }}
    .card {{
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 12px;
      padding: 16px;
    }}
    h2 {{ margin: 0 0 4px; font-size: 16px; font-weight: 700; }}
    h3 {{ margin: 0 0 8px; font-size: 14px; font-weight: 700; }}
    p {{ margin: 0 0 10px; font-size: 12px; color: var(--muted); line-height: 1.5; }}
    label {{ display: block; font-size: 11px; color: var(--muted); margin-bottom: 4px; font-weight: 600; }}
    input, select, textarea {{
      width: 100%;
      background: var(--bg);
      border: 1px solid var(--border);
      color: var(--text);
      padding: 8px 10px;
      border-radius: 8px;
      font-size: 12px;
      margin-bottom: 10px;
      outline: none;
      font-family: inherit;
    }}
    textarea {{ min-height: 82px; resize: vertical; }}
    input:focus, select:focus, textarea:focus {{ border-color: var(--text); }}
    .checkbox-row {{
      display: flex;
      align-items: center;
      gap: 8px;
      margin-bottom: 12px;
      font-size: 12px;
      color: var(--text);
    }}
    .checkbox-row input {{ width: auto; margin: 0; }}
    .actions {{ display: flex; gap: 8px; flex-wrap: wrap; }}
    button {{
      cursor: pointer;
      display: inline-flex;
      align-items: center;
      justify-content: center;
      gap: 6px;
      background: var(--btn-bg);
      color: var(--btn-text);
      border: 1px solid var(--btn-bg);
      padding: 8px 13px;
      border-radius: 8px;
      font-weight: 600;
      font-size: 12px;
      transition: opacity .15s;
    }}
    button:hover {{ opacity: 0.85; }}
    button.outline {{ background: transparent; color: var(--text); border: 1px solid var(--border); }}
    button.outline:hover {{ border-color: var(--text); }}
    pre {{
      margin: 10px 0 0;
      background: var(--code-bg);
      border: 1px solid var(--border);
      border-radius: 8px;
      padding: 10px;
      font-size: 11px;
      font-family: ui-monospace, monospace;
      color: var(--text);
      max-height: 260px;
      overflow: auto;
      white-space: pre-wrap;
      word-break: break-word;
    }}
  </style>
</head>
<body>
  <div class="container">
    <div class="bar">
      <div>
        <div style="display:flex;align-items:center;gap:8px;margin-bottom:6px;flex-wrap:wrap;">
          <span class="pill"><span class="dot"></span> EMBED_PROXY UI</span>
          <span class="pill">{badge_text}</span>
        </div>
        <h2>Spam Guard v{SERVICE_VERSION}</h2>
        <p style="margin:0;">User: <strong>{safe_user_name}</strong> ({safe_user_email} · {safe_user_role})</p>
      </div>
      <div class="actions">
        <button class="outline" onclick="toggleTheme()">{t['themeBtn']}</button>
        <button onclick="triggerInlineOAuth2()">{t['oauthBtn']}</button>
      </div>
    </div>

    <div id="oauthCard" class="card" style="display:none;">
      <h3>✓ {t['oauthTitle']}</h3>
      <pre id="oauthOut"></pre>
    </div>

    <div class="grid">
      <div class="card">
        <h3>{t['classifyTitle']}</h3>
        <p>{t['classifyDesc']}</p>
        <label for="sender">{t['senderLabel']}</label>
        <input id="sender" value="promo-alert@0-mail.com" />
        <label for="subject">{t['subjectLabel']}</label>
        <input id="subject" value="Chúc mừng trúng thưởng 500 triệu!" />
        <label for="body">{t['bodyLabel']}</label>
        <textarea id="body">Chúc mừng bạn đã trúng thưởng 500 triệu đồng! Nhấn vào link http://0-mail.com/claim để nhận quà miễn phí.</textarea>
        <label class="checkbox-row">
          <input id="autoBlacklist" type="checkbox" checked />
          <span>{t['autoBlLabel']}</span>
        </label>
        <div class="actions">
          <button onclick="runClassify()">{t['classifyBtn']}</button>
          <button class="outline" onclick="runDemo()">{t['demoBtn']}</button>
          <button class="outline" onclick="loadStats()">{t['statsBtn']}</button>
        </div>
        <pre id="classifyOut">{t['ready']}</pre>
      </div>

      <div class="card">
        <h3>{t['blTitle']}</h3>
        <p>{t['blDesc']}</p>
        <label for="blQuery">{t['searchLabel']}</label>
        <input id="blQuery" placeholder="gmail.com, 0-mail.com..." />
        <label for="blKind">{t['kindLabel']}</label>
        <select id="blKind">
          <option value="all">All (Emails + Domains)</option>
          <option value="email">Emails</option>
          <option value="domain">Domains</option>
        </select>
        <div class="actions" style="margin-bottom:12px;">
          <button onclick="loadBlacklist()">{t['reloadBtn']}</button>
        </div>

        <label for="blValue">{t['addLabel']}</label>
        <input id="blValue" placeholder="spammer@bad-domain.xyz" />
        <label for="blReason">{t['reasonLabel']}</label>
        <input id="blReason" value="Manual block from Spam Guard UI" />
        <div class="actions">
          <button onclick="addBlacklist()">{t['addBtn']}</button>
          <button class="outline" onclick="removeBlacklist()">{t['removeBtn']}</button>
        </div>
        <pre id="blacklistOut">{t['ready']}</pre>
      </div>
    </div>
  </div>

  <script>
    const CLIENT_ID = {json.dumps(OAUTH_CLIENT_ID)};
    const REDIRECT_URI = {json.dumps(redirect_uri)};
    const HUB_UI_URL = {json.dumps(HUB_UI_URL)};
    const RUNNING_TEXT = {json.dumps(t['running'])};

    function getApiBase() {{
      if (location.pathname === '/') return '/ui/api/';
      const base = location.pathname.endsWith('/') ? location.pathname : location.pathname + '/';
      return base + 'api/';
    }}

    function toggleTheme() {{
      const cur = document.documentElement.getAttribute('data-theme');
      document.documentElement.setAttribute('data-theme', cur === 'dark' ? 'light' : 'dark');
    }}

    window.addEventListener('message', async (ev) => {{
      const data = ev.data || {{}};
      if (data.type === 'VIETOPS_THEME_CHANGE' && (data.theme === 'dark' || data.theme === 'light')) {{
        document.documentElement.setAttribute('data-theme', data.theme);
      }}
      if (data.type === 'VIETOPS_OAUTH2_RESULT') {{
        const card = document.getElementById('oauthCard');
        const out = document.getElementById('oauthOut');
        card.style.display = 'block';
        if (!data.approved || !data.code) {{
          out.textContent = 'OAuth2 authorization was denied by user.';
          return;
        }}
        out.textContent = 'Exchanging authorization_code for access_token & userinfo...';
        try {{
          const res = await fetch(getApiBase() + 'oauth-exchange', {{
            method: 'POST',
            headers: {{ 'Content-Type': 'application/json' }},
            body: JSON.stringify({{ code: data.code, redirectUri: REDIRECT_URI }})
          }});
          out.textContent = JSON.stringify(await res.json(), null, 2);
        }} catch (err) {{
          out.textContent = 'Exchange error: ' + err.message;
        }}
      }}
    }});

    function triggerInlineOAuth2() {{
      const reqPayload = {{
        type: 'VIETOPS_OAUTH2_REQUEST',
        clientId: CLIENT_ID,
        redirectUri: REDIRECT_URI,
        scope: 'openid profile email tools:invoke',
        state: 'inline_' + Date.now()
      }};
      if (window.parent && window.parent !== window) {{
        window.parent.postMessage(reqPayload, '*');
      }} else {{
        const qs = new URLSearchParams({{
          client_id: CLIENT_ID,
          redirect_uri: REDIRECT_URI,
          response_type: 'code',
          scope: reqPayload.scope,
          state: reqPayload.state,
          display: 'popup'
        }});
        window.open(HUB_UI_URL + '/oauth/authorize?' + qs.toString(), 'vietops_oauth', 'width=460,height=600');
      }}
    }}

    async function runClassify() {{
      const out = document.getElementById('classifyOut');
      out.textContent = RUNNING_TEXT;
      try {{
        const res = await fetch(getApiBase() + 'classify', {{
          method: 'POST',
          headers: {{ 'Content-Type': 'application/json' }},
          body: JSON.stringify({{
            sender: document.getElementById('sender').value,
            subject: document.getElementById('subject').value,
            body: document.getElementById('body').value,
            autoBlacklist: document.getElementById('autoBlacklist').checked
          }})
        }});
        out.textContent = JSON.stringify(await res.json(), null, 2);
      }} catch (e) {{
        out.textContent = 'Error: ' + e.message;
      }}
    }}

    async function runDemo() {{
      const out = document.getElementById('classifyOut');
      out.textContent = RUNNING_TEXT;
      try {{
        const res = await fetch(getApiBase() + 'demo', {{
          method: 'POST',
          headers: {{ 'Content-Type': 'application/json' }},
          body: JSON.stringify({{ autoBlacklist: false }})
        }});
        out.textContent = JSON.stringify(await res.json(), null, 2);
      }} catch (e) {{
        out.textContent = 'Error: ' + e.message;
      }}
    }}

    async function loadStats() {{
      const out = document.getElementById('classifyOut');
      out.textContent = RUNNING_TEXT;
      try {{
        const res = await fetch(getApiBase() + 'stats');
        out.textContent = JSON.stringify(await res.json(), null, 2);
      }} catch (e) {{
        out.textContent = 'Error: ' + e.message;
      }}
    }}

    async function loadBlacklist() {{
      const out = document.getElementById('blacklistOut');
      out.textContent = RUNNING_TEXT;
      try {{
        const qs = new URLSearchParams({{
          q: document.getElementById('blQuery').value,
          kind: document.getElementById('blKind').value,
          limit: '30'
        }});
        const res = await fetch(getApiBase() + 'blacklist?' + qs.toString());
        out.textContent = JSON.stringify(await res.json(), null, 2);
      }} catch (e) {{
        out.textContent = 'Error: ' + e.message;
      }}
    }}

    async function addBlacklist() {{
      const out = document.getElementById('blacklistOut');
      out.textContent = RUNNING_TEXT;
      try {{
        const res = await fetch(getApiBase() + 'blacklist', {{
          method: 'POST',
          headers: {{ 'Content-Type': 'application/json' }},
          body: JSON.stringify({{
            value: document.getElementById('blValue').value,
            reason: document.getElementById('blReason').value
          }})
        }});
        out.textContent = JSON.stringify(await res.json(), null, 2);
      }} catch (e) {{
        out.textContent = 'Error: ' + e.message;
      }}
    }}

    async function removeBlacklist() {{
      const out = document.getElementById('blacklistOut');
      out.textContent = RUNNING_TEXT;
      try {{
        const res = await fetch(getApiBase() + 'blacklist', {{
          method: 'DELETE',
          headers: {{ 'Content-Type': 'application/json' }},
          body: JSON.stringify({{ value: document.getElementById('blValue').value }})
        }});
        out.textContent = JSON.stringify(await res.json(), null, 2);
      }} catch (e) {{
        out.textContent = 'Error: ' + e.message;
      }}
    }}
  </script>
</body>
</html>"""
