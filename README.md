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
│   │   ├── health.py             # GET /health
│   │   ├── v1.py                 # POST /v1/execute (HMAC-signed)
│   │   ├── classify.py           # POST /ui/api/classify, /ui/api/demo, GET /ui/api/stats
│   │   ├── blacklist.py          # GET/POST/DELETE /ui/api/blacklist
│   │   ├── oauth.py              # POST /ui/api/oauth-exchange, GET /ui/oauth/callback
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
| `GET` | `/health` | Kiểm tra trạng thái service, model và blacklist |
| `POST` | `/v1/execute` | API headless xác thực HMAC (`X-VietOps-Timestamp`, `X-VietOps-Signature`) |
| `GET` | `/`, `/ui`, `/ui/` | Giao diện nhúng Monochrome Light/Dark (hỗ trợ `EMBED_PROXY` & OAuth2 inline) |
| `POST` | `/ui/api/classify` | Phân loại 1 tin nhắn/email |
| `POST` | `/ui/api/demo` | Chạy phân loại bộ mẫu song ngữ Việt - Anh |
| `GET` | `/ui/api/stats` | Thống kê mô hình ML & blacklist |
| `GET`/`POST`/`DELETE` | `/ui/api/blacklist` | Tra cứu, thêm và gỡ email/domain khỏi blacklist |
| `POST` | `/ui/api/oauth-exchange` | Đổi OAuth2 `authorization_code` lấy profile & token |
| `GET` | `/ui/oauth/callback` | Callback OAuth2 dạng redirect dự phòng |

## Biến môi trường

- `PORT`: Cổng chạy local (mặc định `4102`).
- `VIETOPS_SHARED_SECRET` / `SHARED_SECRET`: Khóa bí mật HMAC cho `/v1/execute` và Embed Proxy.
- `VIETOPS_TOOL_SLUG`: Slug công cụ (mặc định `spam-guard`).
- `HUB_UI_URL`, `HUB_PUBLIC_API_URL`, `HUB_INTERNAL_API_URL`: URL cổng VietOps cho OAuth2.
- `OAUTH_CLIENT_ID`, `OAUTH_CLIENT_SECRET`: Thông tin OAuth2 client.

## Chạy test

```bash
python -m unittest discover -s tests -v
```
