# Spam Guard — SPAM Classification & Auto-Blacklist Microservice

Microservice phân loại tin nhắn/email SPAM song ngữ Việt - Anh và tự động quản lý Blacklist, viết bằng Python thuần (ASGI + `ThreadingHTTPServer`, tương thích VietOps `EMBED_PROXY` / `FORM_API` / `EXTERNAL_OAUTH` và deploy Vercel).

## Cấu trúc dự án

```text
├── api/
│   └── index.py                  # Vercel Python Function ASGI entrypoint
├── core/
│   ├── constants.py              # URL dữ liệu, danh sách provider, bộ mẫu & regex
│   ├── datasets.py               # Tải & cache 3 nguồn dữ liệu GitHub/Gist
│   ├── blacklist.py              # Quản lý blacklist JSON/TXT (thread-safe)
│   └── classifier.py             # Mô hình ML (domain + content TF-IDF + LogisticRegression)
├── service/
│   ├── app.py                    # Application factory create_app() mount các domain router
│   ├── router.py                 # Lõi ASGI Router hỗ trợ prefix, middleware, Vercel alias
│   ├── context.py                # RequestContext đóng gói ASGI scope/body/response
│   ├── http.py                   # Helper đọc/ghi HTTP & JSON/HTML
│   ├── security.py               # Xác thực chữ ký HMAC-SHA256 & VietOps Embed Proxy
│   ├── config.py                 # Cấu hình biến môi trường
│   ├── routes/
│   │   ├── health.py             # GET /health (hỗ trợ xác thực HMAC health check)
│   │   ├── v1.py                 # POST /v1/execute (HMAC-signed, chuẩn FORM_API)
│   │   ├── session.py            # GET /ui/api/session (kiểm tra phiên Embed Proxy)
│   │   ├── classify.py           # POST /ui/api/classify, /ui/api/demo, GET /ui/api/stats
│   │   ├── blacklist.py          # GET/POST/DELETE /ui/api/blacklist
│   │   ├── oauth.py              # POST /ui/api/oauth-exchange, GET /ui/oauth/callback & /oauth/callback
│   │   └── ui.py                 # GET /, /ui, /ui/
│   ├── services/                 # SpamGuardService & OAuth2 exchange service
│   └── templates/                # Giao diện Monochrome Light/Dark & OAuth2 callback HTML
├── tests/
│   └── test_service.py           # Unit tests cho router, auth, ML và HTTP bridge
├── data/                         # Mô hình đã huấn luyện & blacklist ban đầu
├── server.py                     # Chạy HTTP server cục bộ (không cần uvicorn)
├── code.py                       # CLI (serve, train, check, demo, blacklist, interactive)
├── vercel.json                   # Cấu hình rewrite cho Vercel
└── requirements.txt
```

## Cài đặt & Chạy

```bash
pip install -r requirements.txt

# Khởi động microservice local (mặc định cổng 4102)
python server.py
# hoặc qua CLI:
python code.py serve --port 4102
```

Các lệnh CLI khác:

```bash
python code.py train
python code.py demo
python code.py check --sender "promo@0-mail.com" --subject "Trúng thưởng" --body "Nhận quà ngay"
python code.py blacklist list
python code.py interactive
```

## Endpoints chính

| Method | Path | Mô tả |
| --- | --- | --- |
| `GET` | `/health` | Kiểm tra trạng thái service, model và blacklist (xác thực `X-VietOps-Health-Check: 1` & HMAC `timestamp.health` khi bật `VIETOPS_SHARED_SECRET`) |
| `POST` | `/v1/execute` | API headless xác thực HMAC (`X-VietOps-Timestamp`, `X-VietOps-Signature`), trả `{ status, summary, output }` |
| `GET` | `/`, `/ui`, `/ui/` | Giao diện nhúng Monochrome Light/Dark (hỗ trợ `EMBED_PROXY` & OAuth2 inline) |
| `GET` | `/ui/api/session` | Kiểm tra phiên người dùng từ VietOps Embed Proxy |
| `POST` | `/ui/api/classify` | Phân loại 1 tin nhắn/email |
| `POST` | `/ui/api/demo` | Chạy phân loại bộ mẫu song ngữ Việt - Anh |
| `GET` | `/ui/api/stats` | Thống kê mô hình ML & blacklist |
| `GET`/`POST`/`DELETE` | `/ui/api/blacklist` | Tra cứu, thêm và gỡ email/domain khỏi blacklist |
| `POST` | `/ui/api/oauth-exchange` | Đổi OAuth2 `authorization_code` (+ PKCE `code_verifier`) lấy profile & token |
| `GET` | `/ui/oauth/callback`, `/oauth/callback` | Callback OAuth2 dạng redirect dự phòng |

## Tuân thủ chuẩn VietOps SuperTools

- Toàn bộ response đính kèm header bắt buộc: `Server: VIETOPS Server`, `X-Powered-By: ASP.NET`, `Content-Language: vi|en`.
- Khi đặt biến môi trường `VIETOPS_SHARED_SECRET` (production trên Vercel / VietOps):
  - `GET /health` bắt buộc chữ ký `sha256=HMAC_SHA256(timestamp + ".health", secret)` kèm `X-VietOps-Health-Check: 1`.
  - `POST /v1/execute` bắt buộc chữ ký `sha256=HMAC_SHA256(timestamp + "." + rawBody, secret)`, đọc `context.lang` & `context.requestId` và trả `summary` song ngữ.
  - `/ui/api/*` bắt buộc đi qua VietOps Embed Proxy (`X-VietOps-Proxy: 1` và `X-VietOps-Proxy-Signature`).
- Khi chạy local không đặt `VIETOPS_SHARED_SECRET`, `GET /health` và `/ui/api/*` hoạt động ở chế độ Direct Mode để kiểm thử nhanh.

## Biến môi trường

- `PORT`: Cổng chạy local (mặc định `4102`).
- `VIETOPS_SHARED_SECRET`: Khóa bí mật HMAC production (bật chế độ kiểm tra chữ ký nghiêm ngặt cho `/health` và `/ui/api/*`).
- `SHARED_SECRET`: Khóa HMAC dự phòng cho môi trường dev.
- `VIETOPS_TOOL_SLUG`: Slug công cụ (mặc định `spam-guard`).
- `HUB_UI_URL`: URL giao diện cổng VietOps (mặc định `https://vietops.com`).
- `HUB_PUBLIC_API_URL`, `HUB_INTERNAL_API_URL`: URL API cổng VietOps cho OAuth2 (mặc định `https://api.vietops.com`).
- `OAUTH_CLIENT_ID`, `OAUTH_CLIENT_SECRET`: Thông tin OAuth2 client.
- `ALLOW_PUBLIC_HEALTH=1` / `ALLOW_DIRECT_UI_API=1`: Tùy chọn mở truy cập trực tiếp khi cần debug.

## Chạy test

```bash
python -m unittest discover -s tests -v
```
