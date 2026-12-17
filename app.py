import os
import http.server
import socketserver
import sqlite3
import urllib.parse
import urllib.request
import webbrowser
import threading
import json
import hashlib
import shutil
import zipfile
import io
import base64
import socket
import secrets
import hmac
import struct
import time
from http import cookies

BASE_DIR = os.environ.get("DATA_DIR", os.path.dirname(os.path.abspath(__file__)))
DB_FILE = os.path.join(BASE_DIR, "juegos_coleccion.db")
CARATULAS_DIR = os.path.join(BASE_DIR, "caratulas")
TICKETS_DIR = os.path.join(BASE_DIR, "tickets")

os.makedirs(CARATULAS_DIR, exist_ok=True)
os.makedirs(TICKETS_DIR, exist_ok=True)

HEADERS_WEB = {
    "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"
}

def obtener_puerto_libre(puerto_inicial=49215):
    return 49215


AUTH_FILE = os.path.join(BASE_DIR, "admin_auth.json")
SESSION_SECRET_FILE = os.path.join(BASE_DIR, ".admin_session.key")
SESSIONS = {}
SESSION_TTL = 60 * 60 * 24 * 7

def _get_or_create_secret(path_file, length=32):
    try:
        if os.path.exists(path_file):
            with open(path_file, "rb") as f:
                data = f.read()
                if len(data) >= length:
                    return data[:length]
    except Exception:
        pass
    raw = secrets.token_bytes(length)
    try:
        with open(path_file, "wb") as f:
            f.write(raw)
        try:
            os.chmod(path_file, 0o600)
        except Exception:
            pass
    except Exception:
        pass
    return raw

def _b32_decode_loose(secret_b32):
    cleaned = "".join((secret_b32 or "").strip().upper().split())
    if not cleaned:
        return b""
    pad = "=" * ((8 - (len(cleaned) % 8)) % 8)
    return base64.b32decode(cleaned + pad, casefold=True)

def generar_totp_secret():
    return base64.b32encode(secrets.token_bytes(20)).decode("ascii").rstrip("=")

def calcular_totp(secret_b32, for_time=None, step=30, digits=6):
    key = _b32_decode_loose(secret_b32)
    if not key:
        return None
    if for_time is None:
        for_time = int(time.time())
    counter = int(for_time // step)
    msg = struct.pack(">Q", counter)
    h = hmac.new(key, msg, hashlib.sha1).digest()
    offset = h[-1] & 0x0F
    code_int = struct.unpack(">I", h[offset:offset + 4])[0] & 0x7FFFFFFF
    return str(code_int % (10 ** digits)).zfill(digits)

def verificar_totp(secret_b32, code_str, window=1):
    cleaned = "".join((code_str or "").strip().split())
    if not cleaned.isdigit() or len(cleaned) != 6:
        return False
    now = int(time.time())
    for offset_step in range(-window, window + 1):
        candidate = calcular_totp(secret_b32, for_time=now + (offset_step * 30))
        if candidate and hmac.compare_digest(candidate, cleaned):
            return True
    return False

def cargar_admin_config():
    if not os.path.exists(AUTH_FILE):
        return None
    try:
        with open(AUTH_FILE, "r", encoding="utf-8") as f:
            data = json.load(f)
        if isinstance(data, dict) and data.get("username") and data.get("password_hash") and data.get("salt"):
            return data
    except Exception:
        pass
    return None

def guardar_admin_config(data):
    with open(AUTH_FILE, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, indent=2)
    try:
        os.chmod(AUTH_FILE, 0o600)
    except Exception:
        pass

def hash_password_pbkdf2(password, salt_hex=None):
    if not salt_hex:
        salt_hex = secrets.token_hex(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), bytes.fromhex(salt_hex), 200000)
    return salt_hex, dk.hex()

def verificar_password_pbkdf2(password, salt_hex, expected_hex):
    if not salt_hex or not expected_hex:
        return False
    _, actual_hex = hash_password_pbkdf2(password, salt_hex)
    return hmac.compare_digest(actual_hex, expected_hex)

def crear_sesion_admin(username):
    sid = secrets.token_urlsafe(32)
    exp = int(time.time()) + SESSION_TTL
    payload = f"{sid}.{exp}"
    secret = _get_or_create_secret(SESSION_SECRET_FILE, 32)
    sig = hmac.new(secret, payload.encode("utf-8"), hashlib.sha256).hexdigest()
    SESSIONS[sid] = {"username": username, "exp": exp}
    return f"{payload}.{sig}"

def obtener_sesion_admin(headers):
    cookie_header = headers.get("Cookie", "")
    if not cookie_header:
        return None
    c = cookies.SimpleCookie()
    try:
        c.load(cookie_header)
    except Exception:
        return None
    morsel = c.get("coleccion_admin_session")
    if not morsel:
        return None
    parts = morsel.value.split(".")
    if len(parts) != 3:
        return None
    sid, exp_str, sig = parts
    try:
        exp_int = int(exp_str)
    except ValueError:
        return None
    if int(time.time()) > exp_int:
        SESSIONS.pop(sid, None)
        return None
    secret = _get_or_create_secret(SESSION_SECRET_FILE, 32)
    payload = f"{sid}.{exp_int}"
    expected_sig = hmac.new(secret, payload.encode("utf-8"), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(sig, expected_sig):
        return None
    sess = SESSIONS.get(sid)
    if not sess or int(time.time()) > sess["exp"]:
        SESSIONS.pop(sid, None)
        return None
    cfg = cargar_admin_config()
    if not cfg or cfg.get("username") != sess.get("username"):
        return None
    return {"username": cfg["username"], "mfa_enabled": bool(cfg.get("mfa_enabled", False))}

def destruir_sesion_admin(headers):
    cookie_header = headers.get("Cookie", "")
    if not cookie_header:
        return
    c = cookies.SimpleCookie()
    try:
        c.load(cookie_header)
    except Exception:
        return
    morsel = c.get("coleccion_admin_session")
    if not morsel:
        return
    parts = morsel.value.split(".")
    if len(parts) >= 1:
        SESSIONS.pop(parts[0], None)

def init_db():
    conn = sqlite3.connect(DB_FILE)
    c = conn.cursor()
    c.execute("""
        CREATE TABLE IF NOT EXISTS juegos (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            titulo TEXT,
            plataforma TEXT,
            edicion TEXT,
            codigo TEXT,
            codigo_barras TEXT,
            tienda_ticket TEXT,
            ticket_archivo TEXT,
            completo INTEGER,
            precio INTEGER,
            imagen_url TEXT,
            discos TEXT,
            tipo_caja TEXT
        )
    """)
    for col, tipo in [("codigo_barras", "TEXT"), ("ticket_archivo", "TEXT"), ("discos", "TEXT"), ("tipo_caja", "TEXT")]:
        try:
            c.execute(f"ALTER TABLE juegos ADD COLUMN {col} {tipo}")
        except Exception:
            pass
    conn.commit()
    conn.close()

def guardar_base64_local(data_url, carpeta_destino, nombre_original="archivo.bin"):
    if not data_url:
        return ""
    if not data_url.startswith("data:"):
        return data_url
    try:
        header, encoded = data_url.split(",", 1)
        raw_bytes = base64.b64decode(encoded)
        ext = os.path.splitext(nombre_original)[1].lower()
        if not ext:
            if "png" in header: ext = ".png"
            elif "jpeg" in header or "jpg" in header: ext = ".jpg"
            elif "pdf" in header: ext = ".pdf"
            else: ext = ".bin"
        nombre_hash = hashlib.md5(raw_bytes).hexdigest() + ext
        ruta_local = os.path.join(carpeta_destino, nombre_hash)
        with open(ruta_local, "wb") as f:
            f.write(raw_bytes)
        return os.path.relpath(ruta_local, BASE_DIR).replace("\\", "/")
    except Exception:
        return ""

def descargar_y_guardar_imagen(url):
    if not url or not url.startswith("http"):
        return url
    try:
        req = urllib.request.Request(url, headers=HEADERS_WEB)
        with urllib.request.urlopen(req, timeout=8) as resp:
            if resp.status == 200:
                content = resp.read()
                ext = ".png" if ".png" in url.lower() else ".jpg"
                nombre_hash = hashlib.md5(url.encode()).hexdigest() + ext
                ruta_local = os.path.join(CARATULAS_DIR, nombre_hash)
                with open(ruta_local, "wb") as f:
                    f.write(content)
                return os.path.relpath(ruta_local, BASE_DIR).replace("\\", "/")
    except Exception:
        pass
    return url

def buscar_portadas_online(titulo, barcode):
    candidatas = []
    titulo_sugerido = titulo

    if barcode:
        try:
            url = f"https://api.upcitemdb.com/prod/trial/lookup?upc={urllib.parse.quote(barcode)}"
            req = urllib.request.Request(url, headers=HEADERS_WEB)
            with urllib.request.urlopen(req, timeout=5) as resp:
                data = json.loads(resp.read().decode("utf-8"))
                if data.get("items"):
                    item = data["items"][0]
                    if not titulo_sugerido:
                        titulo_sugerido = item.get("title", "")
                    imgs = item.get("images", [])
                    if imgs and imgs[0] not in candidatas:
                        candidatas.append(imgs[0])
        except Exception:
            pass

    if titulo_sugerido:
        for lang in ["en", "es"]:
            try:
                sufijo = "video game" if lang == "en" else "videojuego"
                q = urllib.parse.quote(f"{titulo_sugerido} {sufijo}")
                u_search = f"https://{lang}.wikipedia.org/w/api.php?action=query&list=search&srsearch={q}&format=json"
                req = urllib.request.Request(u_search, headers=HEADERS_WEB)
                with urllib.request.urlopen(req, timeout=5) as resp:
                    res_list = json.loads(resp.read().decode("utf-8")).get("query", {}).get("search", [])
                    for r in res_list[:6]:
                        pid = r["pageid"]
                        u_img = f"https://{lang}.wikipedia.org/w/api.php?action=query&prop=pageimages&pageids={pid}&pithumbsize=600&format=json"
                        req_i = urllib.request.Request(u_img, headers=HEADERS_WEB)
                        with urllib.request.urlopen(req_i, timeout=5) as resp_i:
                            pages = json.loads(resp_i.read().decode("utf-8")).get("query", {}).get("pages", {})
                            thumb = pages.get(str(pid), {}).get("thumbnail", {}).get("source", "")
                            if thumb and not thumb.lower().endswith(".svg") and thumb not in candidatas:
                                candidatas.append(thumb)
            except Exception:
                pass

        try:
            q_steam = urllib.parse.quote(titulo_sugerido)
            u_steam = f"https://store.steampowered.com/api/storesearch/?term={q_steam}&l=spanish&cc=ES"
            req = urllib.request.Request(u_steam, headers=HEADERS_WEB)
            with urllib.request.urlopen(req, timeout=5) as resp:
                items = json.loads(resp.read().decode("utf-8")).get("items", [])
                for item in items[:4]:
                    app_id = item.get("id")
                    if app_id:
                        s_url = f"https://cdn.akamai.steamstatic.com/steam/apps/{app_id}/library_600x900.jpg"
                        if s_url not in candidatas:
                            candidatas.append(s_url)
        except Exception:
            pass

    return {"titulo": titulo_sugerido, "candidatas": candidatas}

def eliminar_archivo_huerfano(ruta_rel, columna):
    if not ruta_rel or ruta_rel.startswith("http"):
        return
    ruta_abs = os.path.join(BASE_DIR, ruta_rel)
    if os.path.exists(ruta_abs):
        try:
            conn = sqlite3.connect(DB_FILE)
            c = conn.cursor()
            c.execute(f"SELECT COUNT(*) FROM juegos WHERE {columna} = ?", (ruta_rel,))
            cnt = c.fetchone()[0]
            conn.close()
            if cnt <= 1:
                os.remove(ruta_abs)
        except Exception:
            pass

HTML_APP = """<!DOCTYPE html>
<html lang="es">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Colección de Juegos</title>
<script src="https://unpkg.com/@zxing/library@0.21.3/umd/index.min.js"></script>
<style>
  :root {
    --bg-main: #1e1e2e;
    --bg-panel: #282a36;
    --bg-nav: #21222c;
    --bg-input: #44475a;
    --bg-disabled: #383a59;
    --fg-text: #f8f8f2;
    --accent-green: #50fa7b;
    --accent-purple: #bd93f9;
    --accent-cyan: #8be9fd;
    --accent-orange: #ffb86c;
    --accent-pink: #ff79c6;
    --accent-red: #ff5555;
  }
  * { box-sizing: border-box; font-family: 'Helvetica Neue', Helvetica, Arial, sans-serif; }
  body {  margin: 0; background: var(--bg-main); color: var(--fg-text); display: flex; flex-direction: column; min-height: 100vh;  height: 100vh; overflow: hidden; }

  header { background: var(--bg-panel); padding: 14px 20px; display: flex; align-items: center; justify-content: space-between; flex-wrap: wrap; gap: 12px; border-bottom: 1px solid #383a59; }
  .btn { border: none; border-radius: 5px; padding: 8px 14px; font-weight: bold; font-size: 13px; cursor: pointer; transition: opacity 0.15s; }
  .btn:hover { opacity: 0.88; }
  .btn-green { background: var(--accent-green); color: #282a36; }
  .btn-cyan { background: var(--accent-cyan); color: #282a36; }
  .btn-orange { background: var(--accent-orange); color: #282a36; }
  .btn-red { background: var(--accent-red); color: #fff; }
  .btn-white { background: #f8f8f2; color: #000; }

  .total-counter { font-size: 16px; font-weight: bold; }
  .search-box { display: flex; align-items: center; gap: 8px; color: var(--accent-purple); font-size: 14px; }
  .search-box input { background: var(--bg-input); border: none; border-radius: 4px; padding: 7px 10px; color: #fff; width: 220px; font-size: 14px; }

  nav { background: var(--bg-nav); padding: 10px 20px; display: flex; align-items: center; gap: 10px; }
  nav label { color: #6272a4; font-weight: bold; font-size: 13px; }
  nav select { background: var(--bg-input); color: #fff; border: none; border-radius: 4px; padding: 6px 12px; font-weight: bold; font-size: 13px; min-width: 200px; }

  main {  flex: 1; padding: 20px; display: flex; flex-wrap: wrap; gap: 22px; align-content: flex-start; justify-content: center;  overflow-y: auto; padding-bottom: 70px; }
  .empty-msg { color: #6272a4; font-size: 16px; margin-top: 80px; text-align: center; width: 100%; }

  .card { background: var(--bg-panel); width: 220px; height: 370px; border-radius: 6px; border: 1px solid var(--bg-input); padding: 10px; display: flex; flex-direction: column; align-items: center; justify-content: space-between; }
  .card-img { width: 170px; height: 205px; background: var(--bg-main); border-radius: 4px; object-fit: contain; display: flex; align-items: center; justify-content: center; color: #6272a4; font-size: 12px; overflow: hidden; }
  .card-img img { width: 100%; height: 100%; object-fit: contain; }
  .card-title { font-size: 13px; font-weight: bold; text-align: center; line-height: 1.25; height: 34px; overflow: hidden; display: -webkit-box; -webkit-line-clamp: 2; -webkit-box-orient: vertical; margin-top: 4px; }
  .card-sub { font-size: 11px; color: var(--accent-purple); text-align: center; }
  .card-status { font-size: 11px; font-weight: bold; }
  .card-btn { width: 100%; background: var(--accent-green); color: #282a36; font-weight: bold; font-size: 12px; border: none; border-radius: 4px; padding: 7px; cursor: pointer; }
  .card-btn:hover { background: #69ff94; }

  footer {  background: var(--bg-panel); padding: 10px 20px; display: flex; justify-content: flex-end; gap: 10px; border-top: 1px solid #383a59;  position: fixed; bottom: 0; left: 0; right: 0; z-index: 50; }

  .modal-backdrop { display: none; position: fixed; inset: 0; background: rgba(0,0,0,0.72); z-index: 100; align-items: center; justify-content: center; padding: 15px; }
  .modal-backdrop.active { display: flex; }
  .modal { background: var(--bg-panel); border: 1px solid var(--bg-input); border-radius: 8px; padding: 20px; width: 100%; max-width: 660px; max-height: 92vh; overflow-y: auto; position: relative; box-shadow: 0 10px 30px rgba(0,0,0,0.6); }
  .modal-close { position: absolute; top: 12px; right: 14px; background: none; border: none; color: #aaa; font-size: 20px; cursor: pointer; }
  .modal-close:hover { color: #fff; }
  .modal h2 { margin: 0 0 14px 0; font-size: 17px; color: var(--accent-pink); }

  .form-group { margin-bottom: 10px; }
  .form-group label { display: block; font-size: 12px; font-weight: bold; margin-bottom: 4px; }
  .form-group input, .form-group select { width: 100%; background: var(--bg-input); border: none; border-radius: 4px; padding: 7px 9px; color: #fff; font-size: 13px; }
  .form-group input:disabled, .form-group select:disabled { background: var(--bg-disabled); color: #777; }
  .form-cols { display: grid; grid-template-columns: 1fr 1fr; gap: 14px; }
  @media (max-width: 600px) { .form-cols { grid-template-columns: 1fr; } }
  .row-inline { display: flex; gap: 6px; align-items: center; }
  .checkbox-row { display: flex; align-items: center; justify-content: center; gap: 8px; margin: 12px 0; color: var(--accent-green); font-weight: bold; font-size: 13px; }
  .checkbox-row input { width: auto; }

  .details-layout { display: flex; gap: 20px; flex-wrap: wrap; }
  .details-left { width: 200px; flex-shrink: 0; text-align: center; }
  .details-left img { width: 190px; height: 230px; object-fit: contain; background: var(--bg-main); border-radius: 4px; }
  .details-right { flex: 1; min-width: 240px; font-size: 13px; line-height: 1.7; }
  .detail-item { margin-bottom: 4px; font-weight: bold; }
  .icon-action { display: inline-block; margin-left: 6px; cursor: default; user-select: none; padding: 0 4px; }
  .copied-toast { background: var(--accent-green); color: #282a36; font-size: 11px; padding: 2px 6px; border-radius: 3px; margin-left: 6px; font-weight: bold; }

  .covers-grid { display: grid; grid-template-columns: repeat(3, 1fr); gap: 12px; margin-top: 12px; }
  .cover-option { background: var(--bg-main); border: 2px solid var(--bg-input); border-radius: 6px; padding: 6px; text-align: center; cursor: pointer; }
  .cover-option:hover { border-color: var(--accent-green); }
  .cover-option img { width: 120px; height: 160px; object-fit: contain; }

  .card-img img, .details-left img { cursor: zoom-in; }
  #modal-foto { z-index: 200; background: rgba(0, 0, 0, 0.88); }
  .foto-modal-box { position: relative; max-width: 94vw; max-height: 92vh; display: flex; align-items: center; justify-content: center; }
  .foto-modal-box img { max-width: 92vw; max-height: 88vh; object-fit: contain; border-radius: 8px; box-shadow: 0 12px 35px rgba(0, 0, 0, 0.8); background: var(--bg-main); }
  .foto-modal-close { position: fixed; top: 16px; right: 20px; background: rgba(40, 42, 54, 0.85); border: 1px solid var(--bg-input); border-radius: 50%; width: 38px; height: 38px; color: #fff; font-size: 20px; cursor: pointer; display: flex; align-items: center; justify-content: center; z-index: 210; }
  .foto-modal-close:hover { background: var(--accent-red); }

  #modal-scanner { z-index: 250; background: rgba(0, 0, 0, 0.88); }
  .scanner-box { position: relative; width: 100%; max-width: 480px; height: 280px; margin: 0 auto; border-radius: 8px; overflow: hidden; background: #000; border: 2px solid var(--bg-input); }
  #scanner-video { width: 100%; height: 100%; object-fit: cover; display: block; }
  .scanner-laser { position: absolute; left: 8%; right: 8%; top: 50%; height: 2px; background: #ff1744; box-shadow: 0 0 8px 2px rgba(255, 23, 68, 0.85); transform: translateY(-50%); pointer-events: none; z-index: 5; animation: laserPulse 1.4s ease-in-out infinite; }
  .scanner-frame { position: absolute; left: 8%; right: 8%; top: 22%; bottom: 22%; border: 2px solid rgba(255, 255, 255, 0.35); border-radius: 6px; pointer-events: none; z-index: 4; }
  @keyframes laserPulse {
    0%, 100% { opacity: 1; }
    50% { opacity: 0.45; }
  }
  .btn-cam { background: var(--bg-input); color: #fff; border: 1px solid #6272a4; border-radius: 4px; padding: 6px 9px; font-size: 14px; cursor: pointer; flex-shrink: 0; line-height: 1; }
  .btn-cam:hover { background: var(--accent-purple); color: #282a36; }
  .btn-cam:disabled { opacity: 0.4; cursor: not-allowed; }

  /* Estilos adaptativos para móviles y tablets */
  @media (max-width: 1024px), (pointer: coarse) {
    body {
      height: 100dvh;
      min-height: 100dvh;
    }
    header {
      padding: 10px 12px;
      flex-direction: column;
      align-items: stretch;
      gap: 10px;
    }
    .total-counter {
      text-align: center;
    }
    .search-box {
      width: 100%;
      flex-wrap: wrap;
    }
    .search-box input[type="text"] {
      flex: 1;
      min-width: 140px;
      width: 100%;
      font-size: 16px;
    }
    nav {
      padding: 8px 12px;
      flex-direction: column;
      align-items: stretch;
    }
    nav select {
      width: 100%;
      min-width: unset;
      font-size: 16px;
    }
    main {
      padding: 12px;
      gap: 14px;
      padding-bottom: 95px;
    }
    .card {
      width: calc(50% - 10px);
      max-width: 280px;
      height: auto;
      min-height: 350px;
    }
    footer {
      padding: 10px 12px;
      justify-content: space-between;
      flex-wrap: wrap;
    }
    footer button {
      flex: 1;
      padding: 10px 6px;
      font-size: 12px;
    }
    .modal {
      padding: 14px;
      max-width: 100%;
      max-height: 92dvh;
    }
    .form-group input, .form-group select {
      font-size: 16px;
    }
    .details-layout {
      flex-direction: column;
      align-items: center;
    }
    .details-left img {
      width: 160px;
      height: 200px;
    }
  }
  @media (max-width: 480px) {
    .card {
      width: 100%;
      max-width: 320px;
    }
  }

  .auth-backdrop { display: none; position: fixed; inset: 0; background: var(--bg-main); z-index: 500; align-items: center; justify-content: center; padding: 16px; }
  .auth-backdrop.active { display: flex; }
  .auth-card { background: var(--bg-panel); border: 1px solid var(--bg-input); border-radius: 10px; padding: 24px; width: 100%; max-width: 420px; box-shadow: 0 12px 35px rgba(0,0,0,0.75); }
  .auth-card h2 { margin: 0 0 8px 0; color: var(--accent-pink); font-size: 20px; text-align: center; }
  .auth-sub { color: var(--accent-cyan); font-size: 12px; text-align: center; margin-bottom: 16px; line-height: 1.4; }
  .auth-err { color: var(--accent-red); font-size: 12px; font-weight: bold; margin-bottom: 10px; min-height: 16px; text-align: center; }
  .mfa-secret-box { background: var(--bg-main); border: 1px solid var(--bg-input); border-radius: 6px; padding: 10px; font-family: monospace; font-size: 13px; color: var(--accent-green); word-break: break-all; margin: 8px 0; text-align: center; }

  /* Bloque original conservado para compatibilidad */
  @media (max-width: 768px) {
    header {
      padding: 10px 12px;
      flex-direction: column;
      align-items: stretch;
      gap: 10px;
    }
    .search-box {
      width: 100%;
    }
    .search-box input {
      width: 100%;
    }
    nav {
      padding: 8px 12px;
      flex-direction: column;
      align-items: stretch;
    }
    nav select {
      width: 100%;
      min-width: unset;
    }
    main {
      padding: 10px;
      gap: 12px;
      padding-bottom: 90px;
    }
    .card {
      width: 100%;
      max-width: 280px;
      height: auto;
      min-height: 360px;
    }
    footer {
      padding: 10px 12px;
      justify-content: space-between;
      flex-wrap: wrap;
    }
    footer button {
      flex: 1;
      padding: 10px 6px;
      font-size: 12px;
    }
    .modal {
      padding: 14px;
      max-width: 100%;
      max-height: 95vh;
    }
    .details-layout {
      flex-direction: column;
      align-items: center;
    }
    .details-left img {
      width: 160px;
      height: 200px;
    }
  }

</style>
</head>
<body>

<header>
  <button class="btn btn-green" onclick="abrirModalFormulario()">+ Añadir Juego</button>
  <div class="total-counter" id="lbl-total">Juegos Totales: 0</div>
  <div class="search-box">
    <label style="display:flex; align-items:center; gap:5px; color:var(--accent-orange); font-weight:bold; font-size:13px; cursor:pointer; margin-right:10px;">
      <input type="checkbox" id="chk-incompletos" onchange="filtrarJuegos()" style="width:auto; cursor:pointer;"> Incompletos
    </label>
    <span>🔍 Buscar:</span>
    <input type="text" id="input-buscar" placeholder="Texto o código de barras..." oninput="filtrarJuegos()">
    <button type="button" class="btn-cam" title="Escanear código de barras" onclick="abrirScanner('buscar')">📷</button>
  </div>
</header>

<nav style="justify-content: space-between; flex-wrap: wrap;">
  <div style="display:flex; align-items:center; gap:10px; flex-wrap:wrap;">
    <label for="select-consola">Consola:</label>
    <select id="select-consola" onchange="cambiarPlataforma()"></select>
  </div>
  <div style="display:flex; align-items:center; gap:8px; flex-wrap:wrap;">
    <span id="lbl-admin-usuario" style="color:var(--accent-cyan); font-size:12px; font-weight:bold;"></span>
    <button type="button" class="btn btn-cyan" style="padding:6px 10px; font-size:12px;" onclick="abrirModalMfa()">🔐 MFA</button>
    <button type="button" class="btn btn-red" style="padding:6px 10px; font-size:12px;" onclick="cerrarSesionAdmin()">Salir</button>
  </div>
</nav>

<main id="grid-juegos"></main>

<footer>
  <button class="btn btn-cyan" onclick="exportarRespaldo()">📥 Exportar Respaldo (.zip)</button>
  <button class="btn btn-orange" onclick="document.getElementById('file-importar').click()">📤 Importar Respaldo (.zip)</button>
  <input type="file" id="file-importar" accept=".zip" style="display:none" onchange="importarRespaldo(this)">
</footer>

<div class="modal-backdrop" id="modal-detalles">
  <div class="modal">
    <button class="modal-close" onclick="cerrarModal('modal-detalles')">✕</button>
    <div id="detalles-contenido"></div>
  </div>
</div>

<div class="modal-backdrop" id="modal-form">
  <div class="modal">
    <button class="modal-close" onclick="cerrarModal('modal-form')">✕</button>
    <h2 id="form-titulo-modal">Añadir Nuevo Juego</h2>
    <input type="hidden" id="f-id">

    <div class="form-group">
      <label>Nombre del Juego:</label>
      <input type="text" id="f-titulo">
    </div>

    <div class="form-cols">
      <div>
        <div class="form-group">
          <label>Plataforma:</label>
          <select id="f-plataforma" onchange="actualizarCamposPlataforma()"></select>
        </div>
        <div class="form-group">
          <label>Edición:</label>
          <select id="f-edicion" onchange="actualizarCamposEdicion()"></select>
        </div>
        <div class="form-group">
          <label>Código de juego (Opcional):</label>
          <input type="text" id="f-codigo">
        </div>
        <div class="form-group">
          <label>Código de barras (Opcional):</label>
          <div class="row-inline">
            <input type="text" id="f-barras">
            <button type="button" id="btn-cam-barras" class="btn-cam" title="Escanear código de barras" onclick="abrirScanner('form')">📷</button>
          </div>
        </div>
        <div class="form-group">
          <label>Precio Pagado (€):</label>
          <input type="number" id="f-precio" step="1">
        </div>
      </div>

      <div>
        <div class="form-group" id="grupo-discos">
          <label id="lbl-discos">Nº de Discos:</label>
          <input type="text" id="f-discos" value="1">
          <select id="f-pila" style="display:none">
            <option value="">Seleccionar...</option>
            <option value="CR2032">CR2032</option>
            <option value="CR2025">CR2025</option>
            <option value="CR1616">CR1616</option>
            <option value="No">No</option>
          </select>
        </div>
        <div class="form-group">
          <label>Caja:</label>
          <select id="f-caja"></select>
        </div>
        <div class="form-group">
          <label>Tienda de Compra – Nº Ticket:</label>
          <div class="row-inline">
            <input type="text" id="f-tienda">
            <button type="button" class="btn btn-white" style="padding:7px 10px; font-size:12px" onclick="document.getElementById('file-ticket').click()">Examinar</button>
            <input type="file" id="file-ticket" style="display:none" onchange="cargarArchivoLocal(this, 'ticket')">
          </div>
          <small id="ticket-status" style="color:#8be9fd; font-size:11px;"></small>
        </div>
        <div class="form-group">
          <label>Carátula (URL o Archivo):</label>
          <div class="row-inline">
            <input type="text" id="f-imagen" placeholder="https://... o selecciona archivo">
            <button type="button" class="btn btn-cyan" style="padding:7px 10px; font-size:12px" onclick="document.getElementById('file-caratula').click()">Examinar...</button>
            <input type="file" id="file-caratula" accept="image/*" style="display:none" onchange="cargarArchivoLocal(this, 'caratula')">
          </div>
        </div>
      </div>
    </div>

    <button type="button" class="btn btn-green" style="width:100%; margin-top:4px;" onclick="buscarPortadaAuto()">🔍 Buscar Portada Automáticamente</button>

    <div class="checkbox-row">
      <input type="checkbox" id="f-completo" checked>
      <label for="f-completo">¿Juego completo (con caja y manual)?</label>
    </div>

    <button type="button" class="btn btn-green" style="width:100%; padding:10px; font-size:14px;" onclick="guardarJuego()">Guardar</button>
  </div>
</div>

<div class="modal-backdrop" id="modal-portadas">
  <div class="modal">
    <button class="modal-close" onclick="cerrarModal('modal-portadas')">✕</button>
    <h2>Haz clic sobre la carátula correcta para asignarla:</h2>
    <div id="portadas-estado" style="text-align:center; padding:20px;">Buscando carátulas...</div>
    <div class="covers-grid" id="covers-grid"></div>
  </div>
</div>

<div class="modal-backdrop" id="modal-foto" onclick="if(event.target === this) cerrarModal('modal-foto')">
  <button class="foto-modal-close" onclick="cerrarModal('modal-foto')">✕</button>
  <div class="foto-modal-box">
    <img id="foto-ampliada" src="" alt="Carátula ampliada">
  </div>
</div>

<div class="modal-backdrop" id="modal-scanner" onclick="if(event.target === this) cerrarScanner()">
  <div class="modal" style="max-width: 520px; text-align: center;">
    <button class="modal-close" onclick="cerrarScanner()">✕</button>
    <h2>Escanear Código de Barras</h2>
    <div class="scanner-box">
      <video id="scanner-video" autoplay muted playsinline></video>
      <div class="scanner-frame"></div>
      <div class="scanner-laser"></div>
    </div>
    <div id="scanner-estado" style="margin-top: 10px; font-size: 12px; color: var(--accent-cyan);">Alinea el código de barras con la línea roja...</div>
    <button type="button" class="btn btn-red" style="margin-top: 12px;" onclick="cerrarScanner()">Cancelar</button>
  </div>
</div>

<div class="auth-backdrop" id="modal-admin-auth">
  <div class="auth-card">
    <h2 id="admin-auth-titulo">Acceso Administrador</h2>
    <div class="auth-sub" id="admin-auth-subtitulo">Introduce tus credenciales para acceder.</div>
    <div class="auth-err" id="admin-auth-error"></div>
    <div class="form-group">
      <label>Usuario administrador:</label>
      <input type="text" id="auth-user" autocomplete="username" onkeydown="if(event.key==='Enter') enviarAdminAuth()">
    </div>
    <div class="form-group">
      <label>Contraseña:</label>
      <input type="password" id="auth-pass" autocomplete="current-password" onkeydown="if(event.key==='Enter') enviarAdminAuth()">
    </div>
    <div class="form-group" id="grupo-auth-totp" style="display:none;">
      <label>Código MFA (6 dígitos de tu app autenticadora):</label>
      <input type="text" id="auth-totp" inputmode="numeric" maxlength="6" placeholder="123456" onkeydown="if(event.key==='Enter') enviarAdminAuth()">
    </div>
    <button type="button" class="btn btn-green" style="width:100%; padding:10px; margin-top:6px;" id="btn-admin-auth-submit" onclick="enviarAdminAuth()">Entrar</button>
  </div>
</div>

<div class="modal-backdrop" id="modal-mfa">
  <div class="modal" style="max-width: 480px;">
    <button class="modal-close" onclick="cerrarModal('modal-mfa')">✕</button>
    <h2>Autenticación en Dos Pasos (MFA / TOTP)</h2>
    <div id="mfa-estado-texto" style="font-size:13px; margin-bottom:10px; color:var(--accent-cyan);"></div>
    <div id="mfa-setup-panel" style="display:none;">
      <p style="font-size:12px; line-height:1.4; margin:0 0 8px 0;">Añade esta clave secreta en Google Authenticator, Authy o tu app TOTP favorita (o escanea el URI):</p>
      <div class="mfa-secret-box" id="mfa-secret-val"></div>
      <div style="font-size:11px; color:#bd93f9; word-break:break-all; margin-bottom:10px;" id="mfa-uri-val"></div>
      <div class="form-group">
        <label>Introduce un código de 6 dígitos generado por tu app para activar MFA:</label>
        <input type="text" id="mfa-codigo-activar" inputmode="numeric" maxlength="6" placeholder="123456">
      </div>
      <button type="button" class="btn btn-green" style="width:100%;" onclick="confirmarActivarMfa()">Activar MFA</button>
    </div>
    <div id="mfa-enabled-panel" style="display:none;">
      <p style="font-size:12px; color:var(--accent-green); margin:0 0 12px 0;">✅ MFA está activo en tu cuenta de administrador.</p>
      <div class="form-group">
        <label>Código MFA actual (6 dígitos) para desactivar:</label>
        <input type="text" id="mfa-codigo-desactivar" inputmode="numeric" maxlength="6" placeholder="123456">
      </div>
      <button type="button" class="btn btn-red" style="width:100%;" onclick="desactivarMfa()">Desactivar MFA</button>
    </div>
    <div id="mfa-msg" style="margin-top:10px; font-size:12px; color:var(--accent-orange);"></div>
  </div>
</div>

<script>
const PLATAFORMAS = ["", "XBOX", "XBOX 360", "XBOX ONE", "XBOX SERIES", "PC", "PS1", "PS2", "PS3", "PS4", "PS5", "PSP", "SNES", "GAME CUBE", "Wii", "Switch", "Switch 2", "Game Boy", "Game Boy Color", "GameBoy Advance", "DS", "3DS", "Other"];
const EDICIONES = ["", "Ed. Coleccionista", "Ed. Especial", "Ed. Estándar", "Solo Cartucho", "Solo Steelbook"];
const CAJAS = ["", "Plástico", "Steelbook", "Cartón", "Caja Cartuchos", "Caja Grande", "Other"];
const PILA_PLATS = ["SNES", "Game Boy", "Game Boy Color", "Game Boy Advance", "GameBoy Advance"];
const NULA_PLATS = ["DS", "3DS", "Switch", "Switch 2"];

function normalizar(str) {
  return (str || "").normalize("NFD").replace(/[\u0300-\u036f]/g, "").toLowerCase();
}

let todosLosJuegos = [];
let plataformaActiva = "TODAS";
let ticketBase64 = "";
let ticketNombre = "";
let caratulaBase64 = "";
let caratulaNombre = "";

function rellenarSelect(id, items) {
  const sel = document.getElementById(id);
  sel.innerHTML = items.map(v => `<option value="${v}">${v || '-- Seleccionar --'}</option>`).join('');
}

rellenarSelect('f-plataforma', PLATAFORMAS);
rellenarSelect('f-edicion', EDICIONES);
rellenarSelect('f-caja', CAJAS);

let modoSetupAdmin = false;
let requiereTotpLogin = false;
let estadoAdminActual = null;

async function verificarAuthAdmin() {
  const res = await fetch('/api/auth/status');
  const data = await res.json();
  if (!data.authenticated) {
    estadoAdminActual = null;
    modoSetupAdmin = !!data.needs_setup;
    requiereTotpLogin = false;
    mostrarModalAdminAuth();
    return false;
  }
  estadoAdminActual = data.user;
  ocultarModalAdminAuth();
  actualizarCabeceraAdmin();
  return true;
}

function mostrarModalAdminAuth() {
  document.getElementById('admin-auth-error').textContent = '';
  document.getElementById('auth-pass').value = '';
  document.getElementById('auth-totp').value = '';
  if (modoSetupAdmin) {
    document.getElementById('admin-auth-titulo').textContent = 'Crear Administrador';
    document.getElementById('admin-auth-subtitulo').textContent = 'No existe usuario administrador. Créalo ahora para proteger tu acceso.';
    document.getElementById('grupo-auth-totp').style.display = 'none';
    document.getElementById('btn-admin-auth-submit').textContent = 'Crear Usuario y Entrar';
  } else {
    document.getElementById('admin-auth-titulo').textContent = 'Iniciar Sesión';
    document.getElementById('admin-auth-subtitulo').textContent = 'Acceso restringido al administrador.';
    document.getElementById('grupo-auth-totp').style.display = requiereTotpLogin ? 'block' : 'none';
    document.getElementById('btn-admin-auth-submit').textContent = 'Entrar';
  }
  document.getElementById('modal-admin-auth').classList.add('active');
}

function ocultarModalAdminAuth() {
  document.getElementById('modal-admin-auth').classList.remove('active');
}

async function enviarAdminAuth() {
  const username = document.getElementById('auth-user').value.trim();
  const password = document.getElementById('auth-pass').value;
  const totp = document.getElementById('auth-totp').value.trim();
  const errEl = document.getElementById('admin-auth-error');
  errEl.textContent = '';
  if (!username || !password) {
    errEl.textContent = 'Introduce usuario y contraseña.';
    return;
  }
  const endpoint = modoSetupAdmin ? '/api/auth/setup' : '/api/auth/login';
  const res = await fetch(endpoint, {
    method: 'POST',
    headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({username, password, totp})
  });
  const data = await res.json();
  if (!res.ok || !data.ok) {
    if (data.mfa_required) {
      requiereTotpLogin = true;
      document.getElementById('grupo-auth-totp').style.display = 'block';
      document.getElementById('auth-totp').focus();
    }
    errEl.textContent = data.error || 'Credenciales incorrectas.';
    return;
  }
  estadoAdminActual = data.user;
  modoSetupAdmin = false;
  requiereTotpLogin = false;
  ocultarModalAdminAuth();
  actualizarCabeceraAdmin();
  cargarDatos();
}

async function cerrarSesionAdmin() {
  await fetch('/api/auth/logout', {method: 'POST'});
  todosLosJuegos = [];
  document.getElementById('grid-juegos').innerHTML = '';
  verificarAuthAdmin();
}

function actualizarCabeceraAdmin() {
  if (!estadoAdminActual) return;
  const mfaTag = estadoAdminActual.mfa_enabled ? 'MFA ON' : 'MFA OFF';
  document.getElementById('lbl-admin-usuario').textContent = `👤 ${estadoAdminActual.username} (${mfaTag})`;
}

async function abrirModalMfa() {
  document.getElementById('mfa-msg').textContent = '';
  document.getElementById('mfa-codigo-activar').value = '';
  document.getElementById('mfa-codigo-desactivar').value = '';
  abrirModal('modal-mfa');
  const res = await fetch('/api/auth/status');
  const data = await res.json();
  if (!data.authenticated || !data.user) return;
  estadoAdminActual = data.user;
  actualizarCabeceraAdmin();
  if (data.user.mfa_enabled) {
    document.getElementById('mfa-estado-texto').textContent = 'Estado actual: MFA activado.';
    document.getElementById('mfa-setup-panel').style.display = 'none';
    document.getElementById('mfa-enabled-panel').style.display = 'block';
  } else {
    document.getElementById('mfa-estado-texto').textContent = 'Estado actual: MFA desactivado.';
    document.getElementById('mfa-enabled-panel').style.display = 'none';
    document.getElementById('mfa-setup-panel').style.display = 'block';
    const r2 = await fetch('/api/auth/mfa/setup', {method: 'POST'});
    const d2 = await r2.json();
    if (d2.ok) {
      document.getElementById('mfa-secret-val').textContent = d2.secret;
      document.getElementById('mfa-uri-val').textContent = d2.otpauth_uri;
    }
  }
}

async function confirmarActivarMfa() {
  const code = document.getElementById('mfa-codigo-activar').value.trim();
  const res = await fetch('/api/auth/mfa/enable', {
    method: 'POST',
    headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({code})
  });
  const data = await res.json();
  if (!res.ok || !data.ok) {
    document.getElementById('mfa-msg').textContent = data.error || 'Código MFA no válido.';
    return;
  }
  document.getElementById('mfa-msg').textContent = 'MFA activado correctamente.';
  abrirModalMfa();
}

async function desactivarMfa() {
  const code = document.getElementById('mfa-codigo-desactivar').value.trim();
  const res = await fetch('/api/auth/mfa/disable', {
    method: 'POST',
    headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({code})
  });
  const data = await res.json();
  if (!res.ok || !data.ok) {
    document.getElementById('mfa-msg').textContent = data.error || 'Código MFA no válido.';
    return;
  }
  document.getElementById('mfa-msg').textContent = 'MFA desactivado.';
  abrirModalMfa();
}

async function cargarDatos() {
  const ok = await verificarAuthAdmin();
  if (!ok) return;
  const res = await fetch('/api/juegos');
  if (res.status === 401) {
    verificarAuthAdmin();
    return;
  }
  todosLosJuegos = await res.json();
  actualizarSelectorConsolas();
  renderizarJuegos();
}

function actualizarSelectorConsolas() {
  const sel = document.getElementById('select-consola');
  const plats = [...new Set(todosLosJuegos.map(j => j.plataforma).filter(p => p))].sort();
  const haySteelbook = todosLosJuegos.some(j => j.edicion === 'Solo Steelbook');

  let opciones = `<option value="TODAS">TODAS</option>`;
  plats.forEach(p => {
    opciones += `<option value="${p}">${p.toUpperCase()}</option>`;
  });
  if (haySteelbook) {
    opciones += `<option value="Steelbook">Steelbook</option>`;
  }
  sel.innerHTML = opciones;
  if ([...sel.options].some(o => o.value === plataformaActiva)) {
    sel.value = plataformaActiva;
  } else {
    plataformaActiva = "TODAS";
    sel.value = "TODAS";
  }
}

function cambiarPlataforma() {
  plataformaActiva = document.getElementById('select-consola').value;
  document.getElementById('input-buscar').value = '';
  renderizarJuegos();
}

function filtrarJuegos() {
  renderizarJuegos();
}

function renderizarJuegos() {
  const filtro = document.getElementById('input-buscar').value.trim().toLowerCase();
  const grid = document.getElementById('grid-juegos');
  const lblTotal = document.getElementById('lbl-total');

  if (plataformaActiva === "TODAS") {
    const cnt = todosLosJuegos.filter(j => j.edicion !== 'Solo Steelbook').length;
    lblTotal.textContent = `Juegos Totales: ${cnt}`;
  } else if (plataformaActiva === "Steelbook") {
    const cnt = todosLosJuegos.filter(j => j.edicion === 'Solo Steelbook').length;
    lblTotal.textContent = `Juegos Steelbook: ${cnt}`;
  } else {
    const cnt = todosLosJuegos.filter(j => j.plataforma === plataformaActiva).length;
    lblTotal.textContent = `Juegos ${plataformaActiva}: ${cnt}`;
  }

  const soloIncompletos = document.getElementById('chk-incompletos').checked;

  const filtroNorm = normalizar(filtro);

  let filtrados = todosLosJuegos.filter(j => {
    if (plataformaActiva === "Steelbook") {
      if (j.edicion !== 'Solo Steelbook') return false;
    } else if (plataformaActiva !== "TODAS") {
      if (j.plataforma !== plataformaActiva) return false;
    }

    if (soloIncompletos) {
      if (j.completo || j.edicion === 'Solo Steelbook') return false;
    }

    if (filtroNorm) {
      if (/^\d+$/.test(filtro)) {
        return (j.codigo_barras || '').toLowerCase().includes(filtro);
      } else {
        return normalizar(j.titulo).includes(filtroNorm) ||
               normalizar(j.edicion).includes(filtroNorm) ||
               normalizar(j.codigo).includes(filtroNorm) ||
               normalizar(j.codigo_barras).includes(filtroNorm) ||
               normalizar(j.tienda_ticket).includes(filtroNorm);
      }
    }
    return true;
  });

  if (filtrados.length === 0) {
    grid.innerHTML = `<div class="empty-msg">No hay juegos en esta sección. ¡Pulsa '+ Añadir Juego' arriba!</div>`;
    return;
  }

  grid.innerHTML = filtrados.map(j => {
    let imgHtml = `<span>Sin Carátula</span>`;
    if (j.imagen_url) {
      const src = j.imagen_url.startsWith('http') ? j.imagen_url : '/' + j.imagen_url;
      imgHtml = `<img src="${src}" onclick="event.stopPropagation(); ampliarFoto('${src}')" onerror="this.parentElement.innerHTML='<span>Sin Carátula</span>'">`;
    }

    let estadoHtml = '';
    if (j.edicion === 'Solo Steelbook') {
      estadoHtml = `<span style="color:#ff79c6">📦 Solo Steelbook</span>`;
    } else if (j.edicion === 'Solo Cartucho') {
      estadoHtml = `<span style="color:#ffb86c">💾 Solo Cartucho</span>`;
    } else if (j.completo) {
      estadoHtml = `<span style="color:#50fa7b">✅ Completo (CIB)</span>`;
    } else {
      estadoHtml = `<span style="color:#ffb86c">⚠️ Incompleto</span>`;
    }

    const platStr = j.plataforma ? `${j.plataforma} • ` : '';
    return `
      <div class="card">
        <div class="card-img">${imgHtml}</div>
        <div class="card-title" title="${j.titulo}">${j.titulo}</div>
        <div class="card-sub">${platStr}${j.edicion}</div>
        <div class="card-status">${estadoHtml}</div>
        <button class="card-btn" onclick="verDetalles(${j.id})">VER DETALLES</button>
      </div>
    `;
  }).join('');
}

function verDetalles(id) {
  const j = todosLosJuegos.find(x => x.id === id);
  if (!j) return;

  const src = j.imagen_url ? (j.imagen_url.startsWith('http') ? j.imagen_url : '/' + j.imagen_url) : '';
  const imgTag = src ? `<img src="${src}" onclick="ampliarFoto('${src}')">` : `<div style="width:190px;height:230px;background:#44475a;margin:0 auto;display:flex;align-items:center;justify-content:center;">Sin Imagen</div>`;

  let extraHtml = '';
  if (j.discos) {
    const labelDiscos = PILA_PLATS.includes(j.plataforma) ? 'PILA' : 'Nº DE DISCOS';
    extraHtml += `<div class="detail-item">${labelDiscos}: ${j.discos}</div>`;
  }
  if (j.tipo_caja) {
    extraHtml += `<div class="detail-item">CAJA: ${j.tipo_caja}</div>`;
  }
  if (j.codigo) {
    extraHtml += `<div class="detail-item" style="color:#8be9fd">CÓDIGO DE JUEGO: ${j.codigo} <span class="icon-action" data-copy="${j.codigo.replace(/"/g, '&quot;')}" onclick="copiarTexto(this.dataset.copy, this)">📋</span></div>`;
  }
  if (j.codigo_barras) {
    extraHtml += `<div class="detail-item" style="color:#50fa7b">CÓDIGO DE BARRAS: ${j.codigo_barras} <span class="icon-action" data-copy="${j.codigo_barras.replace(/"/g, '&quot;')}" onclick="copiarTexto(this.dataset.copy, this)">📋</span></div>`;
  }
  if (j.tienda_ticket || j.ticket_archivo) {
    const txtTienda = j.tienda_ticket ? `TIENDA / TICKET: ${j.tienda_ticket}` : `TICKET ASOCIADO:`;
    const btnCopiar = j.tienda_ticket ? `<span class="icon-action" data-copy="${j.tienda_ticket.replace(/"/g, '&quot;')}" onclick="copiarTexto(this.dataset.copy, this)">📋</span>` : '';
    const btnDescargar = j.ticket_archivo ? `<a href="/${j.ticket_archivo}" download style="text-decoration:none; color:#8be9fd; margin-left:6px; cursor:default;">📥</a>` : '';
    extraHtml += `<div class="detail-item" style="color:#50fa7b">${txtTienda} ${btnCopiar} ${btnDescargar}</div>`;
  }

  let estadoTxt = '';
  if (j.edicion === 'Solo Steelbook') estadoTxt = `<span style="color:#ff79c6">📦 Solo Steelbook</span>`;
  else if (j.edicion === 'Solo Cartucho') estadoTxt = `<span style="color:#ffb86c">💾 Solo Cartucho</span>`;
  else estadoTxt = j.completo ? `<span style="color:#50fa7b">✅ Completo (CIB)</span>` : `<span style="color:#ffb86c">⚠️ Incompleto</span>`;

  document.getElementById('detalles-contenido').innerHTML = `
    <div class="details-layout">
      <div class="details-left">
        ${imgTag}
        <h3 style="margin:8px 0 4px 0; font-size:15px;">${j.titulo}</h3>
        <div style="color:#bd93f9; font-size:12px; font-weight:bold;">PLATAFORMA: ${j.plataforma || 'N/A'}</div>
        <div style="color:#bd93f9; font-size:12px; font-weight:bold;">EDICIÓN: ${j.edicion}</div>
      </div>
      <div class="details-right">
        <h2 style="margin-top:0;">DETALLES COMPLETOS</h2>
        ${extraHtml}
        <div class="detail-item" style="margin-top:12px;">ESTADO: ${estadoTxt}</div>
        <div class="detail-item">PRECIO PAGADO: ${j.precio || 0} €</div>
      </div>
    </div>
    <div style="display:flex; justify-content:center; gap:12px; margin-top:18px;">
      <button class="btn btn-cyan" onclick="cerrarModal('modal-detalles'); abrirModalFormulario(${j.id})">Editar</button>
      <button class="btn btn-red" onclick="eliminarJuego(${j.id})">Eliminar</button>
    </div>
  `;
  abrirModal('modal-detalles');
}

function copiarTexto(texto, el) {
  const mostrarToast = () => {
    const toast = document.createElement('span');
    toast.className = 'copied-toast';
    toast.textContent = '¡Copiado!';
    el.after(toast);
    setTimeout(() => toast.remove(), 1200);
  };
  const fallbackCopiar = () => {
    const ta = document.createElement('textarea');
    ta.value = texto;
    ta.style.position = 'fixed';
    ta.style.opacity = '0';
    document.body.appendChild(ta);
    ta.focus();
    ta.select();
    try { document.execCommand('copy'); } catch (e) {}
    document.body.removeChild(ta);
    mostrarToast();
  };
  if (navigator.clipboard && window.isSecureContext) {
    navigator.clipboard.writeText(texto).then(mostrarToast).catch(fallbackCopiar);
  } else {
    fallbackCopiar();
  }
}

function abrirModalFormulario(id = null) {
  ticketBase64 = ""; ticketNombre = "";
  caratulaBase64 = ""; caratulaNombre = "";
  document.getElementById('ticket-status').textContent = "";
  document.getElementById('file-ticket').value = "";
  document.getElementById('file-caratula').value = "";

  if (id) {
    const j = todosLosJuegos.find(x => x.id === id);
    document.getElementById('form-titulo-modal').textContent = "Editar Juego";
    document.getElementById('f-id').value = j.id;
    document.getElementById('f-titulo').value = j.titulo || "";
    document.getElementById('f-plataforma').value = j.plataforma || "";
    document.getElementById('f-edicion').value = j.edicion || "";
    document.getElementById('f-codigo').value = j.codigo || "";
    document.getElementById('f-barras').value = j.codigo_barras || "";
    document.getElementById('f-precio').value = j.precio || "";
    document.getElementById('f-caja').disabled = false;
    document.getElementById('f-caja').value = j.tipo_caja || "";
    document.getElementById('f-tienda').value = j.tienda_ticket || "";
    document.getElementById('f-imagen').value = j.imagen_url || "";
    document.getElementById('f-completo').checked = !!j.completo;
    if (j.ticket_archivo) {
      document.getElementById('ticket-status').textContent = "Ticket adjunto actual guardado.";
    }
    actualizarCamposEdicion();
    if (j.edicion !== "Solo Steelbook") {
      if (PILA_PLATS.includes(j.plataforma)) {
        document.getElementById('f-pila').value = j.discos || "";
      } else if (!NULA_PLATS.includes(j.plataforma)) {
        document.getElementById('f-discos').value = j.discos || "1";
      }
    }
  } else {
    document.getElementById('form-titulo-modal').textContent = "Añadir Nuevo Juego";
    document.getElementById('f-id').value = "";
    document.getElementById('f-titulo').value = "";
    document.getElementById('f-plataforma').value = (plataformaActiva !== "TODAS" && plataformaActiva !== "Steelbook") ? plataformaActiva : "";
    document.getElementById('f-edicion').value = "";
    document.getElementById('f-codigo').value = "";
    document.getElementById('f-barras').value = "";
    document.getElementById('f-precio').value = "";
    document.getElementById('f-discos').value = "1";
    document.getElementById('f-pila').value = "";
    document.getElementById('f-caja').disabled = false;
    document.getElementById('f-caja').value = "";
    document.getElementById('f-tienda').value = "";
    document.getElementById('f-imagen').value = "";
    document.getElementById('f-completo').checked = true;
    actualizarCamposEdicion();
  }
  abrirModal('modal-form');
}

function actualizarCamposPlataforma() {
  const ed = document.getElementById('f-edicion').value;
  const plat = document.getElementById('f-plataforma').value;
  const lbl = document.getElementById('lbl-discos');
  const inpDiscos = document.getElementById('f-discos');
  const selPila = document.getElementById('f-pila');

  if (ed === "Solo Steelbook") {
    lbl.textContent = "Nº de Discos:";
    selPila.style.display = "none";
    selPila.disabled = true;
    inpDiscos.style.display = "block";
    inpDiscos.value = "";
    inpDiscos.disabled = true;
    return;
  }

  if (PILA_PLATS.includes(plat)) {
    lbl.textContent = "Pila:";
    inpDiscos.style.display = "none";
    inpDiscos.disabled = true;
    selPila.style.display = "block";
    selPila.disabled = false;
  } else if (NULA_PLATS.includes(plat)) {
    lbl.textContent = "Nº de Discos:";
    selPila.style.display = "none";
    selPila.disabled = true;
    inpDiscos.style.display = "block";
    inpDiscos.value = "";
    inpDiscos.disabled = true;
  } else {
    lbl.textContent = "Nº de Discos:";
    selPila.style.display = "none";
    selPila.disabled = true;
    inpDiscos.style.display = "block";
    inpDiscos.disabled = false;
    if (!inpDiscos.value) inpDiscos.value = "1";
  }
}

function actualizarCamposEdicion() {
  const ed = document.getElementById('f-edicion').value;
  const chk = document.getElementById('f-completo');
  const plat = document.getElementById('f-plataforma');
  const cod = document.getElementById('f-codigo');
  const bar = document.getElementById('f-barras');
  const caja = document.getElementById('f-caja');
  const lbl = document.getElementById('lbl-discos');
  const inpDiscos = document.getElementById('f-discos');
  const selPila = document.getElementById('f-pila');

  if (ed === "Solo Steelbook") {
    chk.checked = false; chk.disabled = true;
    plat.value = ""; plat.disabled = true;
    cod.value = ""; cod.disabled = true;
    bar.value = ""; bar.disabled = true;
    const btnCam = document.getElementById('btn-cam-barras'); if (btnCam) btnCam.disabled = true;
    caja.value = "Steelbook"; caja.disabled = true;
    lbl.textContent = "Nº de Discos:";
    selPila.style.display = "none"; selPila.value = ""; selPila.disabled = true;
    inpDiscos.style.display = "block"; inpDiscos.value = ""; inpDiscos.disabled = true;
  } else {
    if (caja.disabled) {
      caja.disabled = false;
      caja.value = "";
    }
    if (ed === "Solo Cartucho") {
      chk.checked = false; chk.disabled = true;
      plat.disabled = false;
      cod.disabled = false;
      bar.disabled = false;
      const btnCam = document.getElementById('btn-cam-barras'); if (btnCam) btnCam.disabled = false;
    } else {
      chk.disabled = false;
      plat.disabled = false;
      cod.disabled = false;
      bar.disabled = false;
      const btnCam = document.getElementById('btn-cam-barras'); if (btnCam) btnCam.disabled = false;
    }
    actualizarCamposPlataforma();
  }
}

function cargarArchivoLocal(input, tipo) {
  const file = input.files[0];
  if (!file) return;
  const reader = new FileReader();
  reader.onload = function(e) {
    if (tipo === 'ticket') {
      ticketBase64 = e.target.result;
      ticketNombre = file.name;
      document.getElementById('ticket-status').textContent = `Seleccionado: ${file.name}`;
    } else {
      caratulaBase64 = e.target.result;
      caratulaNombre = file.name;
      document.getElementById('f-imagen').value = `[Archivo local: ${file.name}]`;
    }
  };
  reader.readAsDataURL(file);
}

async function buscarPortadaAuto() {
  const titulo = document.getElementById('f-titulo').value.trim();
  const barras = document.getElementById('f-barras').value.trim();
  if (!titulo && !barras) {
    alert("Introduce al menos el nombre del juego o el código de barras.");
    return;
  }

  abrirModal('modal-portadas');
  document.getElementById('portadas-estado').style.display = 'block';
  document.getElementById('covers-grid').innerHTML = '';

  const res = await fetch('/api/buscar_portada', {
    method: 'POST',
    headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({titulo, barcode: barras})
  });
  const data = await res.json();
  document.getElementById('portadas-estado').style.display = 'none';

  if (data.titulo && !document.getElementById('f-titulo').value.trim()) {
    document.getElementById('f-titulo').value = data.titulo;
  }

  if (!data.candidatas || data.candidatas.length === 0) {
    document.getElementById('covers-grid').innerHTML = '<p style="grid-column:span 3; text-align:center;">No se encontraron carátulas válidas.</p>';
    return;
  }

  document.getElementById('covers-grid').innerHTML = data.candidatas.map(url => `
    <div class="cover-option" onclick="seleccionarPortada('${url}')">
      <img src="${url}">
    </div>
  `).join('');
}

function seleccionarPortada(url) {
  caratulaBase64 = "";
  document.getElementById('f-imagen').value = url;
  cerrarModal('modal-portadas');
}

async function guardarJuego() {
  const id = document.getElementById('f-id').value;
  const titulo = document.getElementById('f-titulo').value.trim();
  const edicion = document.getElementById('f-edicion').value;
  const plataforma = edicion === "Solo Steelbook" ? "" : document.getElementById('f-plataforma').value;
  const tipo_caja = document.getElementById('f-caja').value;

  if (!titulo) return alert("El nombre del juego es obligatorio.");
  if (!edicion) return alert("Debes seleccionar una Edición.");
  if (edicion !== "Solo Steelbook" && !plataforma) return alert("Debes seleccionar una Plataforma.");
  if (!tipo_caja) return alert("Debes seleccionar un tipo de Caja.");

  let discos = null;
  if (edicion === "Solo Steelbook" || NULA_PLATS.includes(plataforma)) {
    discos = null;
  } else if (PILA_PLATS.includes(plataforma)) {
    discos = document.getElementById('f-pila').value;
    if (!discos) return alert("Debes seleccionar el tipo de Pila.");
  } else {
    discos = document.getElementById('f-discos').value.trim() || "1";
  }

  const payload = {
    id: id ? parseInt(id) : null,
    titulo,
    plataforma,
    edicion,
    codigo: edicion === "Solo Steelbook" ? "" : document.getElementById('f-codigo').value.trim(),
    codigo_barras: edicion === "Solo Steelbook" ? "" : document.getElementById('f-barras').value.trim(),
    precio: parseInt(document.getElementById('f-precio').value) || 0,
    discos,
    tipo_caja,
    tienda_ticket: document.getElementById('f-tienda').value.trim(),
    completo: (edicion === "Solo Cartucho" || edicion === "Solo Steelbook") ? 0 : (document.getElementById('f-completo').checked ? 1 : 0),
    imagen_url: document.getElementById('f-imagen').value.trim(),
    caratula_b64: caratulaBase64,
    caratula_nombre: caratulaNombre,
    ticket_b64: ticketBase64,
    ticket_nombre: ticketNombre
  };

  await fetch('/api/guardar', {
    method: 'POST',
    headers: {'Content-Type': 'application/json'},
    body: JSON.stringify(payload)
  });

  cerrarModal('modal-form');
  cargarDatos();
}

async function eliminarJuego(id) {
  if (!confirm("¿Seguro que quieres borrar este juego de tu colección?")) return;
  await fetch('/api/eliminar', {
    method: 'POST',
    headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({id})
  });
  cerrarModal('modal-detalles');
  cargarDatos();
}

function exportarRespaldo() {
  window.location.href = '/api/exportar';
}

function importarRespaldo(input) {
  const file = input.files[0];
  if (!file) return;
  if (!confirm("¡Atención! Importar una copia de seguridad sobrescribirá los datos actuales de juegos, carátulas y tickets. ¿Deseas continuar?")) {
    input.value = "";
    return;
  }
  const reader = new FileReader();
  reader.onload = async function(e) {
    const res = await fetch('/api/importar', {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({zip_b64: e.target.result})
    });
    const data = await res.json();
    if (data.ok) {
      alert("¡Los datos se han importado correctamente!");
      cargarDatos();
    } else {
      alert("Error al importar el archivo ZIP.");
    }
    input.value = "";
  };
  reader.readAsDataURL(file);
}

function ampliarFoto(src) {
  if (!src) return;
  document.getElementById('foto-ampliada').src = src;
  abrirModal('modal-foto');
}

function abrirModal(id) { document.getElementById(id).classList.add('active'); }
function cerrarModal(id) { document.getElementById(id).classList.remove('active'); }

let zxingReader = null;
let scannerDestino = 'form';
let scannerActivo = false;

function aplicarCodigoEscaneado(decodedText) {
  if (!scannerActivo) return;
  scannerActivo = false;
  if (scannerDestino === 'buscar') {
    document.getElementById('input-buscar').value = decodedText;
    filtrarJuegos();
  } else {
    document.getElementById('f-barras').value = decodedText;
  }
  cerrarScanner();
}

async function abrirScanner(destino) {
  scannerDestino = destino;
  scannerActivo = true;
  const estado = document.getElementById('scanner-estado');
  const videoEl = document.getElementById('scanner-video');

  if (typeof ZXing === 'undefined' || !ZXing.BrowserMultiFormatReader) {
    alert("No se pudo cargar el lector de códigos de barras. Verifica tu conexión a internet.");
    return;
  }

  abrirModal('modal-scanner');

  if (!navigator.mediaDevices || !navigator.mediaDevices.getUserMedia) {
    estado.textContent = "No se puede acceder a la cámara en este contexto (requiere HTTPS o localhost y permisos de cámara).";
    return;
  }

  estado.textContent = "Iniciando cámara...";

  if (!zxingReader) {
    const hints = new Map();
    const formats = [
      ZXing.BarcodeFormat.EAN_13,
      ZXing.BarcodeFormat.EAN_8,
      ZXing.BarcodeFormat.UPC_A,
      ZXing.BarcodeFormat.UPC_E,
      ZXing.BarcodeFormat.CODE_128,
      ZXing.BarcodeFormat.CODE_39,
      ZXing.BarcodeFormat.CODE_93,
      ZXing.BarcodeFormat.CODABAR,
      ZXing.BarcodeFormat.ITF
    ];
    hints.set(ZXing.DecodeHintType.POSSIBLE_FORMATS, formats);
    zxingReader = new ZXing.BrowserMultiFormatReader(hints, 80);
  }

  try {
    await zxingReader.decodeFromConstraints(
      {
        video: {
          facingMode: { ideal: "environment" },
          width: { ideal: 1280 },
          height: { ideal: 720 }
        },
        audio: false
      },
      videoEl,
      (result, err) => {
        if (!scannerActivo) return;
        if (result && result.getText) {
          aplicarCodigoEscaneado(result.getText());
        }
      }
    );
    if (scannerActivo) {
      estado.textContent = "Alinea el código de barras con la línea roja...";
    }
  } catch (err) {
    if (scannerActivo) {
      estado.textContent = "No se pudo acceder a la cámara. Revisa los permisos del navegador y el uso de HTTPS o localhost.";
      console.error(err);
    }
  }
}

function cerrarScanner() {
  scannerActivo = false;
  if (zxingReader) {
    try {
      zxingReader.reset();
    } catch (e) {}
  }
  cerrarModal('modal-scanner');
}

document.addEventListener('keydown', e => {
  if (e.key === 'Escape') {
    if (document.getElementById('modal-scanner').classList.contains('active')) {
      cerrarScanner();
      return;
    }
    if (document.getElementById('modal-foto').classList.contains('active')) {
      cerrarModal('modal-foto');
      return;
    }
    const modalesAbiertos = ['modal-portadas', 'modal-form', 'modal-detalles'].some(id => document.getElementById(id).classList.contains('active'));
    if (modalesAbiertos) {
      ['modal-portadas', 'modal-form', 'modal-detalles'].forEach(cerrarModal);
    } else {
      const inpBuscar = document.getElementById('input-buscar');
      if (inpBuscar && inpBuscar.value !== '') {
        inpBuscar.value = '';
        filtrarJuegos();
      }
    }
  }
});

cargarDatos();
</script>
</body>
</html>
"""

class ColeccionHandler(http.server.SimpleHTTPRequestHandler):
    def log_message(self, format, *args):
        pass

    def _send_json(self, data, status=200):
        raw = json.dumps(data).encode('utf-8')
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def _send_json_session(self, data, cookie_val=None, clear_cookie=False, status=200):
        raw = json.dumps(data).encode('utf-8')
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        if cookie_val:
            self.send_header("Set-Cookie", f"coleccion_admin_session={cookie_val}; Path=/; HttpOnly; SameSite=Lax; Max-Age={SESSION_TTL}")
        elif clear_cookie:
            self.send_header("Set-Cookie", "coleccion_admin_session=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self):
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path

        if path == '/api/auth/status':
            cfg = cargar_admin_config()
            sess = obtener_sesion_admin(self.headers)
            if sess:
                self._send_json({"authenticated": True, "needs_setup": False, "user": sess})
            else:
                self._send_json({"authenticated": False, "needs_setup": cfg is None, "user": None})
            return

        if path == '/':
            raw = HTML_APP.encode('utf-8')
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)
            return

        sess = obtener_sesion_admin(self.headers)
        if not sess:
            self._send_json({"error": "No autorizado"}, 401)
            return

        if path == '/api/juegos':
            conn = sqlite3.connect(DB_FILE)
            conn.row_factory = sqlite3.Row
            c = conn.cursor()
            c.execute("SELECT * FROM juegos ORDER BY id DESC")
            rows = [dict(r) for r in c.fetchall()]
            conn.close()
            self._send_json(rows)

        elif path == '/api/exportar':
            mem_zip = io.BytesIO()
            with zipfile.ZipFile(mem_zip, 'w', zipfile.ZIP_DEFLATED) as zipf:
                if os.path.exists(DB_FILE):
                    zipf.write(DB_FILE, os.path.basename(DB_FILE))
                for carpeta in [CARATULAS_DIR, TICKETS_DIR]:
                    if os.path.exists(carpeta):
                        for r_dir, _, files in os.walk(carpeta):
                            for f in files:
                                abs_p = os.path.join(r_dir, f)
                                rel_p = os.path.relpath(abs_p, BASE_DIR)
                                zipf.write(abs_p, rel_p)
            mem_zip.seek(0)
            data_bytes = mem_zip.read()
            self.send_response(200)
            self.send_header("Content-Type", "application/zip")
            self.send_header("Content-Disposition", 'attachment; filename="Respaldo_Coleccion_Juegos.zip"')
            self.send_header("Content-Length", str(len(data_bytes)))
            self.end_headers()
            self.wfile.write(data_bytes)

        elif path.startswith('/caratulas/') or path.startswith('/tickets/'):
            rel = path.lstrip('/')
            abs_p = os.path.abspath(os.path.join(BASE_DIR, rel))
            base_abs = os.path.abspath(BASE_DIR)
            if not abs_p.startswith(base_abs + os.sep):
                self.send_error(403)
                return
            if os.path.exists(abs_p) and os.path.isfile(abs_p):
                with open(abs_p, 'rb') as f:
                    content = f.read()
                self.send_response(200)
                ext = os.path.splitext(abs_p)[1].lower()
                ctype = "application/octet-stream"
                if ext == ".png": ctype = "image/png"
                elif ext in (".jpg", ".jpeg"): ctype = "image/jpeg"
                elif ext == ".pdf": ctype = "application/pdf"
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(content)))
                self.end_headers()
                self.wfile.write(content)
            else:
                self.send_error(404)
        else:
            self.send_error(404)

    def do_POST(self):
        length = int(self.headers.get('Content-Length', 0))
        body = self.rfile.read(length).decode('utf-8') if length > 0 else "{}"
        data = json.loads(body)
        path = urllib.parse.urlparse(self.path).path

        if path == '/api/auth/setup':
            if cargar_admin_config() is not None:
                self._send_json_session({"ok": False, "error": "Ya existe un usuario administrador."}, status=400)
                return
            username = (data.get("username") or "").strip()
            password = data.get("password") or ""
            if not username or not password:
                self._send_json_session({"ok": False, "error": "Usuario y contraseña obligatorios."}, status=400)
                return
            salt_hex, pw_hash = hash_password_pbkdf2(password)
            cfg = {
                "username": username,
                "salt": salt_hex,
                "password_hash": pw_hash,
                "mfa_enabled": False,
                "totp_secret": "",
                "pending_totp_secret": ""
            }
            guardar_admin_config(cfg)
            cookie_val = crear_sesion_admin(username)
            self._send_json_session({
                "ok": True,
                "user": {"username": username, "mfa_enabled": False}
            }, cookie_val=cookie_val)
            return

        if path == '/api/auth/login':
            cfg = cargar_admin_config()
            if not cfg:
                self._send_json_session({"ok": False, "error": "Debe configurarse primero el administrador."}, status=400)
                return
            username = (data.get("username") or "").strip()
            password = data.get("password") or ""
            totp = (data.get("totp") or "").strip()
            if username.lower() != cfg["username"].lower() or not verificar_password_pbkdf2(password, cfg["salt"], cfg["password_hash"]):
                self._send_json_session({"ok": False, "error": "Usuario o contraseña incorrectos."}, status=401)
                return
            if cfg.get("mfa_enabled"):
                if not totp:
                    self._send_json_session({"ok": False, "mfa_required": True, "error": "Introduce el código MFA de 6 dígitos."}, status=401)
                    return
                if not verificar_totp(cfg.get("totp_secret", ""), totp):
                    self._send_json_session({"ok": False, "mfa_required": True, "error": "Código MFA incorrecto o caducado."}, status=401)
                    return
            cookie_val = crear_sesion_admin(cfg["username"])
            self._send_json_session({
                "ok": True,
                "user": {"username": cfg["username"], "mfa_enabled": bool(cfg.get("mfa_enabled", False))}
            }, cookie_val=cookie_val)
            return

        if path == '/api/auth/logout':
            destruir_sesion_admin(self.headers)
            self._send_json_session({"ok": True}, clear_cookie=True)
            return

        sess = obtener_sesion_admin(self.headers)
        if not sess:
            self._send_json({"error": "No autorizado"}, 401)
            return

        if path == '/api/auth/mfa/setup':
            cfg = cargar_admin_config()
            if not cfg:
                self._send_json({"ok": False, "error": "No configurado"}, 400)
                return
            secret = generar_totp_secret()
            cfg["pending_totp_secret"] = secret
            guardar_admin_config(cfg)
            label = urllib.parse.quote(f"ColeccionJuegos:{cfg['username']}")
            issuer = urllib.parse.quote("ColeccionJuegos")
            uri = f"otpauth://totp/{label}?secret={secret}&issuer={issuer}&algorithm=SHA1&digits=6&period=30"
            self._send_json({"ok": True, "secret": secret, "otpauth_uri": uri})
            return

        elif path == '/api/auth/mfa/enable':
            cfg = cargar_admin_config()
            code = (data.get("code") or "").strip()
            pending = (cfg or {}).get("pending_totp_secret") or ""
            if not pending:
                self._send_json({"ok": False, "error": "Primero genera una clave MFA."}, 400)
                return
            if not verificar_totp(pending, code):
                self._send_json({"ok": False, "error": "Código MFA no válido."}, 400)
                return
            cfg["totp_secret"] = pending
            cfg["pending_totp_secret"] = ""
            cfg["mfa_enabled"] = True
            guardar_admin_config(cfg)
            self._send_json({"ok": True})
            return

        elif path == '/api/auth/mfa/disable':
            cfg = cargar_admin_config()
            code = (data.get("code") or "").strip()
            if not cfg or not cfg.get("mfa_enabled"):
                self._send_json({"ok": False, "error": "MFA ya está desactivado."}, 400)
                return
            if not verificar_totp(cfg.get("totp_secret", ""), code):
                self._send_json({"ok": False, "error": "Código MFA incorrecto."}, 400)
                return
            cfg["mfa_enabled"] = False
            cfg["totp_secret"] = ""
            cfg["pending_totp_secret"] = ""
            guardar_admin_config(cfg)
            self._send_json({"ok": True})
            return

        elif path == '/api/buscar_portada':
            res = buscar_portadas_online(data.get("titulo", ""), data.get("barcode", ""))
            self._send_json(res)

        elif path == '/api/guardar':
            j_id = data.get("id")
            conn = sqlite3.connect(DB_FILE)
            c = conn.cursor()

            img_ant, ticket_ant = "", ""
            if j_id:
                c.execute("SELECT imagen_url, ticket_archivo FROM juegos WHERE id = ?", (j_id,))
                row = c.fetchone()
                if row:
                    img_ant, ticket_ant = row[0] or "", row[1] or ""

            if data.get("caratula_b64"):
                imagen_final = guardar_base64_local(data["caratula_b64"], CARATULAS_DIR, data.get("caratula_nombre", "cover.jpg"))
                if img_ant and imagen_final != img_ant:
                    eliminar_archivo_huerfano(img_ant, "imagen_url")
            else:
                img_inp = data.get("imagen_url", "")
                if img_inp.startswith("[Archivo local:"):
                    imagen_final = img_ant
                elif img_inp != img_ant:
                    imagen_final = descargar_y_guardar_imagen(img_inp)
                    if img_ant and imagen_final != img_ant:
                        eliminar_archivo_huerfano(img_ant, "imagen_url")
                else:
                    imagen_final = img_ant

            if data.get("ticket_b64"):
                ticket_final = guardar_base64_local(data["ticket_b64"], TICKETS_DIR, data.get("ticket_nombre", "ticket.pdf"))
                if ticket_ant and ticket_final != ticket_ant:
                    eliminar_archivo_huerfano(ticket_ant, "ticket_archivo")
            else:
                ticket_final = ticket_ant

            vals = (
                data["titulo"],
                data["plataforma"] or None,
                data["edicion"],
                data["codigo"] or None,
                data["codigo_barras"] or None,
                data["tienda_ticket"],
                ticket_final or None,
                data["completo"],
                data["precio"],
                imagen_final,
                data["discos"],
                data["tipo_caja"]
            )

            if j_id:
                c.execute("""UPDATE juegos SET titulo=?, plataforma=?, edicion=?, codigo=?, codigo_barras=?, 
                             tienda_ticket=?, ticket_archivo=?, completo=?, precio=?, imagen_url=?, discos=?, tipo_caja=? WHERE id=?""",
                          vals + (j_id,))
            else:
                c.execute("""INSERT INTO juegos (titulo, plataforma, edicion, codigo, codigo_barras, tienda_ticket, 
                             ticket_archivo, completo, precio, imagen_url, discos, tipo_caja) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)""",
                          vals)

            conn.commit()
            conn.close()
            self._send_json({"ok": True})

        elif path == '/api/eliminar':
            j_id = data.get("id")
            conn = sqlite3.connect(DB_FILE)
            c = conn.cursor()
            c.execute("SELECT imagen_url, ticket_archivo FROM juegos WHERE id = ?", (j_id,))
            row = c.fetchone()
            if row:
                eliminar_archivo_huerfano(row[0], "imagen_url")
                eliminar_archivo_huerfano(row[1], "ticket_archivo")
            c.execute("DELETE FROM juegos WHERE id = ?", (j_id,))
            conn.commit()
            conn.close()
            self._send_json({"ok": True})

        elif path == '/api/importar':
            try:
                b64 = data.get("zip_b64", "")
                _, encoded = b64.split(",", 1)
                raw_zip = base64.b64decode(encoded)
                with zipfile.ZipFile(io.BytesIO(raw_zip), 'r') as zipf:
                    zipf.extractall(BASE_DIR)
                init_db()
                self._send_json({"ok": True})
            except Exception as e:
                self._send_json({"ok": False, "error": str(e)}, 400)

class ThreadedHTTPServer(socketserver.ThreadingMixIn, socketserver.TCPServer):
    allow_reuse_address = True
    daemon_threads = True

if __name__ == '__main__':
    init_db()
    puerto = obtener_puerto_libre(5050)
    url = f"http://0.0.0.0:{puerto}"
    print(f"Iniciando Colección de Juegos en {url} ...")
    with ThreadedHTTPServer(("0.0.0.0", puerto), ColeccionHandler) as httpd:
        httpd.serve_forever()
