import os, secrets, hashlib, hmac, string, logging
from datetime import datetime, timedelta, timezone
from decimal import Decimal
from pathlib import Path
from typing import Optional

import httpx
import psycopg
from psycopg.rows import dict_row
from fastapi import FastAPI, HTTPException, Request, UploadFile, File, Form
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from fastapi.middleware.cors import CORSMiddleware
from starlette.middleware.sessions import SessionMiddleware
from telegram import Update, InlineKeyboardButton, InlineKeyboardMarkup
from telegram.ext import Application, CommandHandler, CallbackQueryHandler, ContextTypes

logging.basicConfig(level=logging.INFO)
log = logging.getLogger("cherv")

BOT_TOKEN = os.getenv("BOT_TOKEN", "").strip()
ADMIN_ID = int(os.getenv("ADMIN_ID", "0") or "0")
DATABASE_URL = os.getenv("DATABASE_URL", "").strip()
SESSION_SECRET = os.getenv("SESSION_SECRET", "").strip()
EROS_API_KEY = os.getenv("EROS_API_KEY", "").strip()
EROS_BASE_URL = os.getenv("EROS_BASE_URL", "https://eros-ai.onrender.com").rstrip("/")
EROS_MODEL = os.getenv("EROS_MODEL", "").strip()
USDT_WALLET = os.getenv("USDT_BEP20_WALLET", "").strip()
LEMON_QR_URL = os.getenv("LEMON_QR_URL", "").strip()
USD_TO_PEN = Decimal(os.getenv("USD_TO_PEN", "3.47"))
SUPPORT_USERNAME = os.getenv("SUPPORT_USERNAME", "").strip().lstrip("@")
APP_URL = os.getenv("APP_URL", "").rstrip("/")
STATIC_DIR = Path(__file__).parent / "static"

if not DATABASE_URL:
    raise RuntimeError("Falta DATABASE_URL en las variables de entorno.")
if not SESSION_SECRET:
    raise RuntimeError("Falta SESSION_SECRET. Genera una clave larga y aleatoria.")
if not BOT_TOKEN or not ADMIN_ID:
    log.warning("BOT_TOKEN o ADMIN_ID no configurados: las funciones Telegram quedan desactivadas.")

PLANS = {
    "unlimited_15": {"name": "Ilimitado 15 días", "price": Decimal("20"), "days": 15, "messages": None},
    "unlimited_30": {"name": "Ilimitado 30 días", "price": Decimal("40"), "days": 30, "messages": None},
    "unlimited_offer": {"name": "Oferta ilimitada 30 días", "price": Decimal("80"), "days": 30, "messages": None},
    "msg_30": {"name": "30 mensajes", "price": Decimal("5"), "days": 0, "messages": 30},
    "msg_70": {"name": "70 mensajes", "price": Decimal("10"), "days": 0, "messages": 70},
    "msg_300": {"name": "300 mensajes", "price": Decimal("20"), "days": 0, "messages": 300},
}

def db():
    return psycopg.connect(DATABASE_URL, row_factory=dict_row, connect_timeout=10)

def init_db():
    with db() as con:
        con.execute("""
        CREATE TABLE IF NOT EXISTS users(
          id BIGSERIAL PRIMARY KEY, username TEXT NOT NULL, invite_code TEXT UNIQUE NOT NULL,
          device_hash TEXT NOT NULL, created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
          is_blocked BOOLEAN NOT NULL DEFAULT FALSE
        );
        CREATE TABLE IF NOT EXISTS invites(
          code TEXT PRIMARY KEY, status TEXT NOT NULL DEFAULT 'available',
          created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(), used_by BIGINT REFERENCES users(id),
          revoked_at TIMESTAMPTZ
        );
        CREATE TABLE IF NOT EXISTS memberships(
          id BIGSERIAL PRIMARY KEY, user_id BIGINT REFERENCES users(id) ON DELETE CASCADE,
          plan_code TEXT NOT NULL, starts_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
          ends_at TIMESTAMPTZ, messages_left INTEGER, active BOOLEAN NOT NULL DEFAULT TRUE
        );
        CREATE TABLE IF NOT EXISTS payments(
          id BIGSERIAL PRIMARY KEY, user_id BIGINT REFERENCES users(id),
          plan_code TEXT NOT NULL, method TEXT NOT NULL, proof_name TEXT,
          status TEXT NOT NULL DEFAULT 'pending', created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
          reviewed_at TIMESTAMPTZ, reviewed_by BIGINT
        );
        CREATE TABLE IF NOT EXISTS chat_logs(
          id BIGSERIAL PRIMARY KEY, user_id BIGINT REFERENCES users(id),
          question TEXT NOT NULL, answer TEXT NOT NULL, created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
        );
        """)
        con.commit()

app = FastAPI(title="ЧЕРВЬ_ИЯ Private Network")
app.add_middleware(SessionMiddleware, secret_key=SESSION_SECRET, https_only=True, same_site="lax", max_age=60*60*24*14)
app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")

telegram_app: Optional[Application] = None

def current_user(request: Request):
    uid = request.session.get("uid")
    if not uid:
        raise HTTPException(401, "Inicia sesión.")
    with db() as con:
        user = con.execute("SELECT * FROM users WHERE id=%s AND is_blocked=FALSE", (uid,)).fetchone()
    if not user:
        request.session.clear()
        raise HTTPException(401, "Sesión no válida.")
    return user

def device_fingerprint(request: Request) -> str:
    # No se puede identificar físicamente un equipo desde un navegador.
    # Se usa una cookie persistente aleatoria como identificador de instalación.
    token = request.cookies.get("cherv_device")
    if not token:
        token = secrets.token_urlsafe(32)
        request.state.new_device_token = token
    return hashlib.sha256(token.encode()).hexdigest()

def set_device_cookie(response, request):
    token = getattr(request.state, "new_device_token", None)
    if token:
        response.set_cookie("cherv_device", token, max_age=60*60*24*365, httponly=True, secure=True, samesite="lax")

@app.on_event("startup")
async def startup():
    global telegram_app
    init_db()
    if BOT_TOKEN and ADMIN_ID:
        telegram_app = Application.builder().token(BOT_TOKEN).build()
        telegram_app.add_handler(CommandHandler("start", cmd_start))
        telegram_app.add_handler(CommandHandler("generar", cmd_generate))
        telegram_app.add_handler(CommandHandler("claves", cmd_keys))
        telegram_app.add_handler(CommandHandler("revocar", cmd_revoke))
        telegram_app.add_handler(CommandHandler("usuarios", cmd_users))
        telegram_app.add_handler(CommandHandler("liberar", cmd_release))
        telegram_app.add_handler(CallbackQueryHandler(payment_review, pattern=r"^pay:(approve|reject):\d+$"))
        await telegram_app.initialize()
        await telegram_app.start()
        await telegram_app.updater.start_polling(drop_pending_updates=True)
        log.info("Bot de Telegram iniciado.")
    else:
        log.warning("Telegram no iniciado: configura BOT_TOKEN y ADMIN_ID.")

@app.on_event("shutdown")
async def shutdown():
    if telegram_app:
        await telegram_app.updater.stop()
        await telegram_app.stop()
        await telegram_app.shutdown()

async def is_admin(update: Update) -> bool:
    return bool(update.effective_user and update.effective_user.id == ADMIN_ID)

async def cmd_start(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if await is_admin(update):
        await update.message.reply_text("Panel ЧЕРВЬ_ИЯ listo.\n/generar 5\n/claves\n/usuarios\n/revocar CODIGO\n/liberar ID")
    else:
        await update.message.reply_text("Bot privado de administración.")

async def cmd_generate(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if not await is_admin(update): return
    try:
        qty = int(context.args[0]) if context.args else 1
        if not 1 <= qty <= 50: raise ValueError()
    except ValueError:
        await update.message.reply_text("Uso: /generar 1-50"); return
    made = []
    alphabet = string.ascii_uppercase + string.digits
    with db() as con:
        for _ in range(qty):
            code = "CH-" + "".join(secrets.choice(alphabet) for _ in range(4)) + "-" + "".join(secrets.choice(alphabet) for _ in range(4))
            con.execute("INSERT INTO invites(code) VALUES(%s) ON CONFLICT DO NOTHING", (code,))
            made.append(code)
        con.commit()
    await update.message.reply_text("Invitaciones creadas:\n" + "\n".join(made))

async def cmd_keys(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if not await is_admin(update): return
    with db() as con:
        rows = con.execute("SELECT code,status FROM invites ORDER BY created_at DESC LIMIT 50").fetchall()
    await update.message.reply_text("\n".join(f"{r['code']} — {r['status']}" for r in rows) or "No hay claves.")

async def cmd_revoke(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if not await is_admin(update): return
    if not context.args:
        await update.message.reply_text("Uso: /revocar CODIGO"); return
    code = context.args[0].upper()
    with db() as con:
        cur = con.execute("UPDATE invites SET status='revoked',revoked_at=NOW() WHERE code=%s AND status='available'", (code,))
        con.commit()
    await update.message.reply_text("Clave revocada." if cur.rowcount else "No se encontró una clave disponible.")

async def cmd_users(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if not await is_admin(update): return
    with db() as con:
        rows = con.execute("SELECT id,username,created_at FROM users ORDER BY id DESC LIMIT 30").fetchall()
    await update.message.reply_text("\n".join(f"#{r['id']} {r['username']} · {r['created_at']:%Y-%m-%d}" for r in rows) or "Sin usuarios.")

async def cmd_release(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if not await is_admin(update): return
    if not context.args:
        await update.message.reply_text("Uso: /liberar ID_USUARIO"); return
    try: uid = int(context.args[0])
    except ValueError:
        await update.message.reply_text("ID inválido."); return
    with db() as con:
        con.execute("UPDATE users SET device_hash='RESET' WHERE id=%s", (uid,))
        con.commit()
    await update.message.reply_text("Vinculación restablecida. El usuario podrá vincular un nuevo navegador al iniciar sesión.")

async def payment_review(update: Update, context: ContextTypes.DEFAULT_TYPE):
    q = update.callback_query
    if not q or not await is_admin(update): return
    _, action, raw_id = q.data.split(":")
    pid = int(raw_id)
    status = "approved" if action == "approve" else "rejected"
    with db() as con:
        payment = con.execute("SELECT * FROM payments WHERE id=%s AND status='pending'", (pid,)).fetchone()
        if not payment:
            await q.answer("Solicitud ya revisada.", show_alert=True); return
        con.execute("UPDATE payments SET status=%s,reviewed_at=NOW(),reviewed_by=%s WHERE id=%s", (status, ADMIN_ID, pid))
        if status == "approved":
            p = PLANS[payment["plan_code"]]
            ends = datetime.now(timezone.utc) + timedelta(days=p["days"]) if p["days"] else None
            con.execute("UPDATE memberships SET active=FALSE WHERE user_id=%s", (payment["user_id"],))
            con.execute("INSERT INTO memberships(user_id,plan_code,ends_at,messages_left) VALUES(%s,%s,%s,%s)",
                        (payment["user_id"], payment["plan_code"], ends, p["messages"]))
        con.commit()
    await q.edit_message_text(f"Pago #{pid}: {status.upper()}")
    if telegram_app:
        with db() as con:
            u = con.execute("SELECT id FROM users WHERE id=%s", (payment["user_id"],)).fetchone()
        # La web no conoce el chat privado del usuario; la notificación al usuario se muestra al consultar su cuenta.
        await q.answer("Revisado.")

@app.get("/", response_class=HTMLResponse)
async def home():
    return (STATIC_DIR / "index.html").read_text(encoding="utf-8")

@app.get("/api/config")
async def config():
    return {"plans":[{"code":k,"name":v["name"],"price":str(v["price"])} for k,v in PLANS.items()],
            "lemon_qr_available":bool(LEMON_QR_URL),"usdt_available":bool(USDT_WALLET),
            "support":SUPPORT_USERNAME}

@app.post("/api/register")
async def register(request: Request, username: str = Form(...), invite_code: str = Form(...)):
    username = username.strip()[:40]
    code = invite_code.strip().upper()
    if not username or len(username) < 2:
        raise HTTPException(400, "Alias demasiado corto.")
    fingerprint = device_fingerprint(request)
    with db() as con:
        invite = con.execute("SELECT * FROM invites WHERE code=%s FOR UPDATE", (code,)).fetchone()
        if not invite or invite["status"] != "available":
            raise HTTPException(403, "Invitación inválida, usada o revocada.")
        cur = con.execute("INSERT INTO users(username,invite_code,device_hash) VALUES(%s,%s,%s) RETURNING id",
                          (username, code, fingerprint))
        uid = cur.fetchone()["id"]
        con.execute("UPDATE invites SET status='used',used_by=%s WHERE code=%s", (uid, code))
        con.commit()
    request.session["uid"] = uid
    response = JSONResponse({"ok":True,"username":username})
    set_device_cookie(response, request)
    return response

@app.post("/api/login")
async def login(request: Request, username: str = Form(...), invite_code: str = Form(...)):
    fingerprint = device_fingerprint(request)
    with db() as con:
        user = con.execute("SELECT * FROM users WHERE username=%s AND invite_code=%s AND is_blocked=FALSE", (username.strip(), invite_code.strip().upper())).fetchone()
    if not user:
        raise HTTPException(401, "Datos de acceso incorrectos.")
    if user["device_hash"] == "RESET":
        with db() as con:
            con.execute("UPDATE users SET device_hash=%s WHERE id=%s", (fingerprint,user["id"]))
            con.commit()
    elif not hmac.compare_digest(user["device_hash"], fingerprint):
        raise HTTPException(403, "Esta cuenta está vinculada a otro dispositivo. Contacta al administrador.")
    request.session["uid"] = user["id"]
    response = JSONResponse({"ok":True,"username":user["username"]})
    set_device_cookie(response, request)
    return response

@app.post("/api/logout")
async def logout(request: Request):
    request.session.clear()
    return {"ok":True}

@app.get("/api/me")
async def me(request: Request):
    user = current_user(request)
    with db() as con:
        membership = con.execute("SELECT * FROM memberships WHERE user_id=%s AND active=TRUE ORDER BY id DESC LIMIT 1", (user["id"],)).fetchone()
    return {"username":user["username"],"membership":membership}

@app.post("/api/chat")
async def chat(request: Request):
    user = current_user(request)
    body = await request.json()
    question = str(body.get("message","")).strip()
    if not question or len(question)>4000: raise HTTPException(400,"Mensaje inválido.")
    if not EROS_API_KEY: raise HTTPException(503,"El servicio de IA todavía no está configurado.")
    headers={"Authorization":f"Bearer {EROS_API_KEY}","Content-Type":"application/json"}
    payload={"messages":[{"role":"user","content":question}]}
    if EROS_MODEL: payload["model"]=EROS_MODEL
    url=EROS_BASE_URL + "/v1/chat/completions"
    async with httpx.AsyncClient(timeout=60) as client:
        r=await client.post(url,headers=headers,json=payload)
    if r.status_code>=400:
        log.error("Proveedor IA respondió %s: %s",r.status_code,r.text[:500])
        raise HTTPException(502,"No se pudo obtener respuesta de la IA.")
    data=r.json()
    answer=data.get("choices",[{}])[0].get("message",{}).get("content","No llegó respuesta.")
    with db() as con:
        con.execute("INSERT INTO chat_logs(user_id,question,answer) VALUES(%s,%s,%s)",(user["id"],question,answer))
        con.commit()
    return {"answer":answer}

@app.post("/api/payment")
async def create_payment(request: Request):
    user=current_user(request)
    body=await request.json()
    code=str(body.get("plan_code",""))
    method=str(body.get("method",""))
    if code not in PLANS: raise HTTPException(400,"Plan inválido.")
    if method not in ("LemonCash","USDT BEP20"): raise HTTPException(400,"Método inválido.")
    if method=="LemonCash" and not LEMON_QR_URL: raise HTTPException(503,"QR LemonCash no configurado.")
    if method=="USDT BEP20" and not USDT_WALLET: raise HTTPException(503,"Billetera USDT no configurada.")
    with db() as con:
        cur=con.execute("INSERT INTO payments(user_id,plan_code,method) VALUES(%s,%s,%s) RETURNING id",(user["id"],code,method))
        pid=cur.fetchone()["id"]; con.commit()
    details={"payment_id":pid,"plan":PLANS[code]["name"],"price_usd":str(PLANS[code]["price"]),
             "method":method,"lemon_qr_url":LEMON_QR_URL if method=="LemonCash" else None,
             "usdt_wallet":USDT_WALLET if method=="USDT BEP20" else None}
    if telegram_app and ADMIN_ID:
        keyboard=InlineKeyboardMarkup([[
            InlineKeyboardButton("Aprobar",callback_data=f"pay:approve:{pid}"),
            InlineKeyboardButton("Rechazar",callback_data=f"pay:reject:{pid}")
        ]])
        await telegram_app.bot.send_message(ADMIN_ID,
            f"Nuevo pago #{pid}\nUsuario: {user['username']} (ID {user['id']})\nPlan: {details['plan']} · ${details['price_usd']}\nMétodo: {method}\nPendiente de comprobante y revisión.",
            reply_markup=keyboard)
    return details

@app.post("/api/payment/{payment_id}/proof")
async def upload_proof(request: Request, payment_id:int, file:UploadFile=File(...)):
    user=current_user(request)
    if file.content_type not in ("image/jpeg","image/png","image/webp","application/pdf"):
        raise HTTPException(400,"Formato permitido: JPG, PNG, WEBP o PDF.")
    content=await file.read()
    if len(content)>5*1024*1024: raise HTTPException(400,"El archivo supera 5 MB.")
    name=Path(file.filename or "comprobante").name[:120]
    with db() as con:
        payment=con.execute("SELECT * FROM payments WHERE id=%s AND user_id=%s AND status='pending'",(payment_id,user["id"])).fetchone()
        if not payment: raise HTTPException(404,"Pago pendiente no encontrado.")
        con.execute("UPDATE payments SET proof_name=%s WHERE id=%s",(name,payment_id)); con.commit()
    if telegram_app and ADMIN_ID:
        await telegram_app.bot.send_document(ADMIN_ID,document=content,filename=name,
          caption=f"Comprobante pago #{payment_id}\nUsuario: {user['username']}\nMétodo: {payment['method']}")
    return {"ok":True,"message":"Comprobante recibido para revisión."}

@app.get("/api/history")
async def history(request:Request):
    user=current_user(request)
    with db() as con:
        rows=con.execute("SELECT id,plan_code,method,status,created_at,proof_name FROM payments WHERE user_id=%s ORDER BY id DESC LIMIT 30",(user["id"],)).fetchall()
    return {"payments":rows}
