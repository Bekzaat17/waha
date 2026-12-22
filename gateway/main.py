import hmac
import html
import json
import os
import re
import secrets
import threading
import time
from contextlib import asynccontextmanager
from pathlib import Path
from uuid import UUID

import requests
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import HTMLResponse, RedirectResponse, Response
from routes import Routes
from starlette.concurrency import run_in_threadpool

WAHA_INTERNAL_URL = os.getenv("WAHA_INTERNAL_URL", "http://waha_service:3000")
WAHA_API_KEY = os.getenv("WAHA_API_KEY")
EXPECTED_PHONE = os.getenv("WAHA_EXPECTED_PHONE", "")
WAHA_SESSION = os.getenv("WAHA_SESSION", "default")
LOGIN_TOKEN = os.getenv("GATEWAY_LOGIN_TOKEN")
LID_DIR = Path(os.getenv("WAHA_LID_DIR", "/app/waha_lids"))
API_KEY = os.environ["GATEWAY_API_KEY"]
WEBHOOK_SECRET = os.environ["GATEWAY_WEBHOOK_SECRET"]
KEYS = json.loads(os.getenv("GATEWAY_DOMAIN_KEYS", "{}"))
if (
    not isinstance(KEYS, dict)
    or any(
        not isinstance(k, str) or k in (API_KEY, WEBHOOK_SECRET) for k in KEYS.values()
    )
    or len(set(KEYS.values())) != len(KEYS)
):
    raise RuntimeError("Use separate domain keys")
secrets_in_use = [API_KEY, WEBHOOK_SECRET, WAHA_API_KEY, LOGIN_TOKEN, *KEYS.values()]
if (
    not KEYS
    or any(not value or len(value) < 32 for value in secrets_in_use)
    or len(set(secrets_in_use)) != len(secrets_in_use)
    or not re.fullmatch("7[0-9]{10}", EXPECTED_PHONE)
):
    raise RuntimeError(
        "Configure WAHA_EXPECTED_PHONE, domains and independent secrets (32+ characters)"
    )
for domain, key in KEYS.items():
    if (
        not re.fullmatch(r"https://(?:[a-z0-9][a-z0-9-]*\.)+[a-z]{2,63}", domain)
        or not isinstance(key, str)
        or not key
    ):
        raise RuntimeError("Invalid domain configuration")

routes = Routes(Path(os.getenv("GATEWAY_DATA", "/app/data")), KEYS)


@asynccontextmanager
async def lifespan(app):
    stop = threading.Event()
    workers = [
        threading.Thread(target=routes.run, args=(stop,), daemon=True) for _ in range(4)
    ]
    workers.append(threading.Thread(target=history_worker, args=(stop,), daemon=True))
    for worker in workers:
        worker.start()
    app.state.workers = workers
    try:
        yield
    finally:
        stop.set()
        for worker in workers:
            worker.join(timeout=10)


app = FastAPI(lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None)


def secure_equals(a, b):
    return bool(a and b) and hmac.compare_digest(a.encode(), b.encode())


def authorize(request, expected):
    if not secure_equals(request.headers.get("X-Api-Key"), expected):
        raise HTTPException(403)


def normalize_phone(value):
    raw = str(value or "").strip()
    if not re.fullmatch(r"\+?[0-9 ()-]{11,32}", raw):
        return None
    digits = re.sub("[^0-9]", "", raw)
    if len(digits) == 11 and digits[0] in "78":
        return "7" + digits[1:]


def correct_owner(data):
    me = data.get("me") if isinstance(data, dict) else None
    match = (
        re.fullmatch(
            r"(7[0-9]{10})(?::[0-9]+)?@(?:c\.us|s\.whatsapp\.net)", str(me.get("id"))
        )
        if isinstance(me, dict)
        else None
    )
    return bool(match and match[1] == EXPECTED_PHONE)


def resolve_sender(payload):
    raw = payload.get("_data", {})
    key = raw.get("key", {}) if isinstance(raw, dict) else None
    if (
        not isinstance(key, dict)
        or not payload.get("from")
        or payload.get("participant")
        or key.get("participant")
        or key.get("fromMe")
    ):
        return None
    phones = set()
    lids = set()
    for jid in (payload.get("from", ""), key.get("remoteJid"), key.get("remoteJidAlt")):
        if jid is None:
            continue
        match = re.fullmatch(
            r"([0-9]{6,20})(?::[0-9]+)?@(lid|c\.us|s\.whatsapp\.net)", str(jid)
        )
        if not match:
            return None
        if match[2] == "lid":
            lids.add(match[1])
        elif re.fullmatch("7[0-9]{10}", match[1]):
            phones.add(match[1])
        else:
            return None
    if len(lids) > 1:
        return None
    if not phones and lids:
        try:
            phone = json.loads(
                (LID_DIR / f"lid-mapping-{lids.pop()}_reverse.json").read_text()
            )
            return normalize_phone(phone)
        except (OSError, ValueError):
            return None
    return phones.pop() if len(phones) == 1 else None


def address_state(payload):
    """Иностранный номер пропускаем только при однозначных адресах."""
    raw = payload.get("_data", {})
    key = raw.get("key", {}) if isinstance(raw, dict) else None
    if (
        not isinstance(key, dict)
        or payload.get("participant")
        or key.get("participant")
        or key.get("fromMe")
    ):
        return "ambiguous"
    phones, lids = set(), set()
    for jid in (payload.get("from"), key.get("remoteJid"), key.get("remoteJidAlt")):
        if not jid:
            continue
        m = re.fullmatch(
            r"([0-9]{6,20})(?::[0-9]+)?@(lid|c[.]us|s[.]whatsapp[.]net)", str(jid)
        )
        if not m:
            return "ambiguous"
        (lids if m[2] == "lid" else phones).add(m[1])
    if len(lids) > 1 or len(phones) > 1:
        return "ambiguous"
    if phones and re.fullmatch("[1-689][0-9]{5,14}", next(iter(phones))):
        return "unsupported"
    if lids and not phones:
        return "lid"
    return "ambiguous"


@app.get("/health")
def health():
    count, pending = routes.counts()
    if any(not w.is_alive() for w in getattr(app.state, "workers", [])):
        raise HTTPException(503)
    return {
        "status": "ok",
        "routes": count,
        "pending": pending,
        "history_ready": history_ready(),
        "history_through": checked_through,
        "history_error": history_error,
        **routes.recovery_status(),
        **routes.age(),
    }


@app.post("/register")
def register(request: Request, data: dict):
    phone = normalize_phone(data.get("phone"))
    domain = str(data.get("domain") or "").rstrip("/")
    authorize(request, KEYS.get(domain))
    if not phone:
        raise HTTPException(400)
    if not routes.register(phone, domain):
        raise HTTPException(409, "Number already registered")
    return {"status": "ok"}


@app.get("/list")
def list_all(request: Request):
    authorize(request, API_KEY)
    return routes.all()


@app.delete("/remove/{phone}")
def remove_phone(request: Request, phone: str, domain: str):
    authorize(request, KEYS.get(domain))
    phone = normalize_phone(phone)
    if not phone:
        raise HTTPException(400)
    routes.remove(phone, domain)
    return {"status": "ok"}


@app.post("/webhook")
async def handle_webhook(request: Request):
    if not secure_equals(request.headers.get("X-Webhook-Secret"), WEBHOOK_SECRET):
        raise HTTPException(403)
    body = bytearray()
    async for chunk in request.stream():
        if len(body) + len(chunk) > 1048576:
            raise HTTPException(413)
        body.extend(chunk)
    try:
        data = json.loads(body)
    except (ValueError, RecursionError):
        raise HTTPException(400)
    ignored = {"status": "ignored"}
    if (
        not isinstance(data, dict)
        or data.get("session") != WAHA_SESSION
        or data.get("event") not in ("message", "message.upsert")
    ):
        return ignored
    if not correct_owner(data):
        raise HTTPException(503)
    payload = data.get("payload")
    if (
        not isinstance(payload, dict)
        or payload.get("fromMe") is not False
        or payload.get("isGroupStatus")
    ):
        return ignored
    command = COMMANDS.get(str(payload.get("body", "")).strip().lower())
    mid = payload.get("id")
    stamp = payload.get("timestamp")
    if (
        not command
        or not isinstance(mid, str)
        or not 0 < len(mid) <= 256
        or type(stamp) != int
        or not 0 < stamp <= time.time() + 300
    ):
        return ignored
    phone = await run_in_threadpool(resolve_sender, payload)
    if not phone and address_state(payload) == "lid":
        await run_in_threadpool(routes.hold_lid, mid, payload["from"], command, stamp)
    if not phone or not await run_in_threadpool(
        routes.enqueue, phone, command, mid, stamp
    ):
        return ignored
    return {"status": "ok", "queued_tasks": 1}


@app.middleware("http")
async def private_response(request: Request, call_next):
    response = await call_next(request)
    response.headers["Cache-Control"] = "no-store"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["X-Frame-Options"] = "DENY"
    return response


# --- Вход в WhatsApp по QR ---
# Обычные (не async) функции: FastAPI выполняет их в пуле потоков,
# поэтому медленный ответ WAHA не блокирует приём вебхуков.


def waha_request(method, path, **kwargs):
    return requests.request(
        method,
        f"{WAHA_INTERNAL_URL}{path}",
        headers={"X-Api-Key": WAHA_API_KEY},
        timeout=15,
        allow_redirects=False,
        **kwargs,
    )


COMMANDS = {"стоп": "stop", "старт": "start", "stop": "stop", "start": "start"}
checked_through = 0
history_ok = False
history_error = ""
PAGE = 50


def history_ready():
    return (
        history_ok
        and 0 <= time.time() - checked_through <= 90
        and not routes.recovery_status()["unresolved"]
    )


def verify_history_owner():
    response = waha_request("GET", f"/api/sessions/{WAHA_SESSION}")
    info = response.json()
    if (
        response.status_code != 200
        or not correct_owner(info)
        or info.get("status") != "WORKING"
        or ((info.get("config") or {}).get("noweb") or {})
        .get("store", {})
        .get("enabled")
        is not True
    ):
        raise ValueError("history unavailable")


def replay_commands():
    global checked_through, history_ok
    verify_history_owner()
    through, end, offset, _ = routes.window(EXPECTED_PHONE, int(time.time()))
    if end - through > 90:
        history_ok = False
    start = routes.lower_bound()
    routes.resolve_lids(resolve_sender)
    for _ in range(8):
        with waha_request(
            "GET",
            f"/api/{WAHA_SESSION}/chats/all/messages",
            params={
                "limit": PAGE,
                "offset": offset,
                "filter.timestamp.gte": start,
                "filter.timestamp.lte": end,
                "filter.fromMe": "false",
                "downloadMedia": "false",
            },
            stream=True,
        ) as response:
            if response.status_code != 200:
                raise ValueError("history unavailable")
            raw = response.raw.read(4194305, decode_content=True)
            if len(raw) > 4194304:
                raise ValueError("oversize page")
            rows = json.loads(raw)
        if not isinstance(rows, list) or len(rows) > PAGE:
            raise ValueError("invalid page")
        verify_history_owner()
        ids = []
        ignored = 0
        for msg in rows:
            stamp = msg.get("timestamp")
            mid = msg.get("id")
            if (
                type(stamp) is not int
                or not start <= stamp <= end
                or not isinstance(mid, str)
                or not 0 < len(mid) <= 256
            ):
                raise ValueError("invalid message")
            ids.append(mid)
            command = COMMANDS.get(str(msg.get("body", "")).strip().lower())
            if (
                not command
                or msg.get("fromMe") is True
                or msg.get("participant")
                or msg.get("isGroupStatus")
                or str(msg.get("from", "")).endswith(
                    ("@g.us", "@broadcast", "@newsletter")
                )
            ):
                continue
            phone = resolve_sender(msg)
            if msg.get("fromMe") is not False:
                raise ValueError("invalid direction")
            if not phone:
                state = address_state(msg)
                if state == "lid":
                    routes.hold_lid(mid, msg["from"], command, stamp)
                    continue
                if state == "unsupported":
                    ignored += 1
                    continue
                raise ValueError("unresolved sender")
            routes.enqueue(phone, command, mid, stamp)
        if not routes.advance(EXPECTED_PHONE, end, offset, ids, PAGE, ignored):
            history_ok = False
            offset = 0
            continue
        if not rows:
            checked_through = end
            state = routes.recovery_status()
            history_ok = not state["unresolved"] and state["gap_start"] is None
            return
        offset += len(ids)
    history_ok = False


def history_worker(stop):
    global history_ok, history_error
    while not stop.is_set():
        try:
            replay_commands()
            history_error = "" if history_ready() else "pending"
        except Exception as exc:
            history_error = type(exc).__name__
            history_ok = False
        stop.wait(30 if history_ready() else 10)


COOKIE_KEY = secrets.token_bytes(32)


def check_login_token(token):
    try:
        expiry, signature = token.split(".")
        return int(expiry) > time.time() and secure_equals(
            signature, hmac.digest(COOKIE_KEY, expiry.encode(), "sha256").hex()
        )
    except (AttributeError, ValueError):
        return False


@app.post("/login")
async def sign_in(request: Request):
    from urllib.parse import parse_qs

    if request.headers.get("content-type") != "application/x-www-form-urlencoded":
        raise HTTPException(403)
    password = parse_qs((await request.body()).decode(errors="ignore")).get(
        "token", [""]
    )[0]
    if not secure_equals(password, LOGIN_TOKEN):
        raise HTTPException(403)
    expiry = str(int(time.time()) + 600)
    cookie = expiry + "." + hmac.digest(COOKIE_KEY, expiry.encode(), "sha256").hex()
    response = RedirectResponse("/login", 303)
    response.set_cookie(
        "wa_login",
        cookie,
        secure=True,
        httponly=True,
        samesite="strict",
        max_age=600,
        path="/login",
    )
    return response


LOGIN_PAGE = """<!doctype html><html lang="ru"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Вход в WhatsApp</title>
<style>body{font-family:system-ui,sans-serif;background:#f4f5f7;color:#222;display:flex;
justify-content:center;padding:24px 16px;margin:0}.card{background:#fff;border-radius:12px;
padding:24px;max-width:420px;width:100%;text-align:center;box-shadow:0 2px 12px rgba(0,0,0,.08)}
img{width:100%;max-width:320px}.ok{color:#128c3e;font-size:20px}.muted{color:#666;font-size:14px}</style>
</head><body><div class="card"><h2>WhatsApp — RehubPro</h2>{body}</div>
<script>setTimeout(function(){location.reload()},{refresh})</script></body></html>"""


@app.get("/login", response_class=HTMLResponse)
def login_page(request: Request):
    if request.query_params:
        raise HTTPException(403)
    if not check_login_token(request.cookies.get("wa_login")):
        return HTMLResponse(
            '<form method="post"><label>Ключ доступа <input type="password" name="token" required></label><button>Войти</button></form>'
        )
    try:
        response = waha_request("GET", f"/api/sessions/{WAHA_SESSION}")
        if response.status_code == 404:
            waha_request(
                "POST",
                "/api/sessions",
                json={
                    "name": WAHA_SESSION,
                    "start": True,
                    "config": {
                        "noweb": {"store": {"enabled": True, "fullSync": False}}
                    },
                },
            )
            status = "STARTING"
        else:
            status = response.json().get("status")
    except Exception:
        status = None

    if status == "WORKING":
        body = '<p class="ok">✅ Подключено, всё работает</p><p class="muted">Эту страницу можно закрыть.</p>'
        refresh = 60000
    elif status == "SCAN_QR_CODE":
        body = (
            '<img src="/login/qr.png" alt="QR">'
            "<p>WhatsApp на телефоне → Настройки → Связанные устройства → Привязка устройства.</p>"
            '<p class="muted">QR обновляется автоматически.</p>'
        )
        refresh = 15000
    else:
        if status in ("FAILED", "STOPPED"):
            try:
                action = "start" if status == "STOPPED" else "restart"
                waha_request("POST", f"/api/sessions/{WAHA_SESSION}/{action}")
            except Exception:
                pass
        body = f'<p>Запускаю сессию… ({html.escape(str(status or "WAHA недоступна"))})</p><p class="muted">Страница обновится сама.</p>'
        refresh = 5000
    return LOGIN_PAGE.replace("{body}", body).replace("{refresh}", str(refresh))


@app.get("/login/qr.png")
def login_qr(request: Request):
    token = request.cookies.get("wa_login")
    if not check_login_token(token):
        return Response(status_code=403)
    try:
        r = waha_request(
            "GET", f"/api/{WAHA_SESSION}/auth/qr", params={"format": "image"}
        )
    except Exception:
        return Response(status_code=502)
    if r.status_code != 200:
        return Response(status_code=404)
    return Response(
        r.content, media_type="image/png", headers={"Cache-Control": "no-store"}
    )


@app.post("/send")
def send(request: Request, data: dict):
    domain = str(data.get("domain", ""))
    authorize(request, KEYS.get(domain))
    phone = normalize_phone(data.get("phone"))
    text = data.get("text")
    try:
        operation = str(UUID(str(data.get("operation"))))
    except ValueError:
        raise HTTPException(400)
    if not phone or not isinstance(text, str) or not 0 < len(text) <= 4096:
        raise HTTPException(400)
    if not WAHA_API_KEY:
        raise HTTPException(503)
    try:
        info = waha_request("GET", f"/api/sessions/{WAHA_SESSION}").json()
        if not correct_owner(info) or info.get("status") != "WORKING":
            raise HTTPException(503, "consent_sync_pending")
    except (requests.RequestException, ValueError):
        raise HTTPException(503, "consent_sync_pending")
    if not history_ready():
        raise HTTPException(503, "consent_sync_pending")
    state = routes.reserve_send(domain, phone, operation, text)
    if state == "consent_sync_pending":
        raise HTTPException(503, state)
    if state == "sent":
        return {"status": "sent"}
    if state != "new":
        raise HTTPException(409, state)
    try:
        response = waha_request(
            "POST",
            "/api/sendText",
            json={
                "session": WAHA_SESSION,
                "chatId": phone + "@c.us",
                "text": text,
                "linkPreview": False,
            },
        )
        if response.status_code not in (200, 201) or not response.json().get("id"):
            raise HTTPException(502)
    except (requests.RequestException, ValueError, AttributeError):
        raise HTTPException(502)
    routes.sent(domain, operation)
    return {"status": "sent"}
