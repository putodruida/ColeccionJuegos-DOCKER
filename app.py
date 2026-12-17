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
import time
from http import cookies
try:
    from cryptography.fernet import Fernet
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
    HAS_CRYPTOGRAPHY = True
except ImportError:
    HAS_CRYPTOGRAPHY = False

BASE_DIR = os.environ.get("DATA_DIR", os.path.dirname(os.path.abspath(__file__)))
DB_FILE = os.path.join(BASE_DIR, "juegos_coleccion.db")
CARATULAS_DIR = os.path.join(BASE_DIR, "caratulas")
TICKETS_DIR = os.path.join(BASE_DIR, "tickets")

try:
    os.makedirs(CARATULAS_DIR, exist_ok=True)
    os.makedirs(TICKETS_DIR, exist_ok=True)
except Exception:
    pass

HEADERS_WEB = {
    "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"
}

def obtener_puerto_libre(puerto_inicial=49215):
    return 49215


USUARIOS_ENC_FILE = os.path.join(BASE_DIR, "usuarios.enc")
KEY_FILE = os.path.join(BASE_DIR, ".usuarios.key")
SESSION_SECRET_FILE = os.path.join(BASE_DIR, ".session.secret")
SESSIONS = {}
SESSION_TTL = 60 * 60 * 24 * 7

_MEM_KEYS = {}

def _get_or_create_key_bytes(path_file, length=32):
    if path_file in _MEM_KEYS:
        return _MEM_KEYS[path_file]
    try:
        if os.path.exists(path_file):
            with open(path_file, "rb") as f:
                data = f.read()
                if len(data) >= length:
                    _MEM_KEYS[path_file] = data[:length]
                    return data[:length]
    except Exception:
        pass
    raw = secrets.token_bytes(length)
    try:
        os.makedirs(os.path.dirname(path_file), exist_ok=True)
        with open(path_file, "wb") as f:
            f.write(raw)
        try:
            os.chmod(path_file, 0o600)
        except Exception:
            pass
    except Exception:
        pass
    _MEM_KEYS[path_file] = raw
    return raw

class _FallbackCipher:
    def __init__(self, key_bytes):
        self.key_bytes = key_bytes

    def _xor_stream(self, data_bytes, nonce_bytes):
        out = bytearray()
        counter = 0
        while len(out) < len(data_bytes):
            block = hashlib.sha256(self.key_bytes + nonce_bytes + counter.to_bytes(8, "big")).digest()
            out.extend(block)
            counter += 1
        return bytes(out[:len(data_bytes)])

    def encrypt(self, plain_bytes):
        nonce = secrets.token_bytes(16)
        ct = self._xor_stream(plain_bytes, nonce)
        mac = hmac.new(self.key_bytes, b"FB1:" + nonce + ct, hashlib.sha256).digest()
        return b"FB1:" + nonce + ct + mac

    def decrypt(self, token_bytes):
        if not token_bytes.startswith(b"FB1:") or len(token_bytes) < 4 + 16 + 32:
            raise ValueError("Token cifrado inválido")
        body = token_bytes[4:-32]
        mac = token_bytes[-32:]
        expected_mac = hmac.new(self.key_bytes, b"FB1:" + body, hashlib.sha256).digest()
        if not hmac.compare_digest(mac, expected_mac):
            raise ValueError("Firma HMAC inválida")
        nonce = body[:16]
        ct = body[16:]
        return self._xor_stream(ct, nonce)

def _get_fernet():
    master = _get_or_create_key_bytes(KEY_FILE, 32)
    salt = b"coleccion_juegos_usuarios_salt_v1"
    if HAS_CRYPTOGRAPHY:
        kdf = PBKDF2HMAC(
            algorithm=hashes.SHA256(),
            length=32,
            salt=salt,
            iterations=200000,
        )
        key = base64.urlsafe_b64encode(kdf.derive(master))
        return Fernet(key)
    derived = hashlib.pbkdf2_hmac("sha256", master, salt, 200000, dklen=32)
    return _FallbackCipher(derived)

def _get_session_secret():
    return _get_or_create_key_bytes(SESSION_SECRET_FILE, 32)

def cargar_usuarios_cifrados():
    if not os.path.exists(USUARIOS_ENC_FILE):
        return {"next_id": 1, "users": []}
    try:
        with open(USUARIOS_ENC_FILE, "rb") as f:
            token = f.read()
        if not token:
            return {"next_id": 1, "users": []}
        fernet = _get_fernet()
        plain = fernet.decrypt(token)
        data = json.loads(plain.decode("utf-8"))
        if not isinstance(data, dict) or "users" not in data:
            return {"next_id": 1, "users": []}
        return data
    except Exception:
        return {"next_id": 1, "users": []}

def guardar_usuarios_cifrados(data):
    fernet = _get_fernet()
    plain = json.dumps(data, ensure_ascii=False).encode("utf-8")
    token = fernet.encrypt(plain)
    try:
        os.makedirs(os.path.dirname(USUARIOS_ENC_FILE), exist_ok=True)
        with open(USUARIOS_ENC_FILE, "wb") as f:
            f.write(token)
        try:
            os.chmod(USUARIOS_ENC_FILE, 0o600)
        except Exception:
            pass
    except Exception:
        pass

def hash_password(password, salt_hex=None):
    if not salt_hex:
        salt_hex = secrets.token_hex(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), bytes.fromhex(salt_hex), 200000)
    return salt_hex, dk.hex()

def verificar_password(password, salt_hex, expected_hex):
    if not salt_hex or not expected_hex:
        return False
    _, actual_hex = hash_password(password, salt_hex)
    return hmac.compare_digest(actual_hex, expected_hex)

def crear_sesion(user):
    sid = secrets.token_urlsafe(32)
    exp = time.time() + SESSION_TTL
    payload = f"{sid}.{int(exp)}"
    sig = hmac.new(_get_session_secret(), payload.encode("utf-8"), hashlib.sha256).hexdigest()
    cookie_val = f"{payload}.{sig}"
    SESSIONS[sid] = {
        "user_id": user["id"],
        "username": user["username"],
        "is_admin": bool(user.get("is_admin", False)),
        "exp": exp
    }
    return cookie_val

def obtener_sesion_desde_headers(headers):
    cookie_header = headers.get("Cookie", "")
    if not cookie_header:
        return None
    c = cookies.SimpleCookie()
    try:
        c.load(cookie_header)
    except Exception:
        return None
    morsel = c.get("coleccion_session")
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
    if time.time() > exp_int:
        SESSIONS.pop(sid, None)
        return None
    payload = f"{sid}.{exp_int}"
    expected_sig = hmac.new(_get_session_secret(), payload.encode("utf-8"), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(sig, expected_sig):
        return None
    sess = SESSIONS.get(sid)
    if not sess or time.time() > sess["exp"]:
        SESSIONS.pop(sid, None)
        return None
    data = cargar_usuarios_cifrados()
    u = next((x for x in data.get("users", []) if x["id"] == sess["user_id"]), None)
    if not u:
        return None
    return {
        "user_id": u["id"],
        "username": u["username"],
        "is_admin": bool(u.get("is_admin", False))
    }

def destruir_sesion_desde_headers(headers):
    cookie_header = headers.get("Cookie", "")
    if not cookie_header:
        return
    c = cookies.SimpleCookie()
    try:
        c.load(cookie_header)
    except Exception:
        return
    morsel = c.get("coleccion_session")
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
    for col, tipo in [("codigo_barras", "TEXT"), ("ticket_archivo", "TEXT"), ("discos", "TEXT"), ("tipo_caja", "TEXT"), ("user_id", "INTEGER")]:
        try:
            c.execute(f"ALTER TABLE juegos ADD COLUMN {col} {tipo}")
        except Exception:
            pass
    conn.commit()
    conn.close()
    if not os.path.exists(USUARIOS_ENC_FILE):
        guardar_usuarios_cifrados({"next_id": 1, "users": []})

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
  .user-bar { display: flex; align-items: center; gap: 8px; font-size: 12px; flex-wrap: wrap; }
  .user-badge { background: var(--bg-input); color: var(--accent-cyan); padding: 5px 10px; border-radius: 4px; font-weight: bold; }
  .users-table { width: 100%; border-collapse: collapse; margin-top: 12px; font-size: 12px; }
  .users-table th, .users-table td { border-bottom: 1px solid var(--bg-input); padding: 8px 6px; text-align: left; }
  .users-table th { color: var(--accent-purple); }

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
  <div class="user-bar" id="user-bar">
    <span class="user-badge" id="lbl-usuario-actual">Usuario</span>
    <button type="button" class="btn btn-cyan" id="btn-gestion-usuarios" style="display:none; padding:6px 10px; font-size:12px;" onclick="abrirModalUsuarios()">👥 Usuarios</button>
    <button type="button" class="btn btn-red" style="padding:6px 10px; font-size:12px;" onclick="cerrarSesion()">Salir</button>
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

<div class="auth-backdrop" id="modal-auth">
  <div class="auth-card">
    <h2 id="auth-titulo">Iniciar Sesión</h2>
    <div class="auth-sub" id="auth-subtitulo">Introduce tus credenciales para acceder a tu colección privada.</div>
    <div class="auth-err" id="auth-error"></div>
    <div class="form-group">
      <label>Usuario:</label>
      <input type="text" id="auth-usuario" autocomplete="username" onkeydown="if(event.key==='Enter') enviarAuth()">
    </div>
    <div class="form-group">
      <label>Contraseña:</label>
      <input type="password" id="auth-password" autocomplete="current-password" onkeydown="if(event.key==='Enter') enviarAuth()">
    </div>
    <button type="button" class="btn btn-green" style="width:100%; padding:10px; margin-top:6px;" id="btn-auth-submit" onclick="enviarAuth()">Entrar</button>
  </div>
</div>

<div class="modal-backdrop" id="modal-usuarios">
  <div class="modal">
    <button class="modal-close" onclick="cerrarModal('modal-usuarios')">✕</button>
    <h2>Gestión de Usuarios (Administrador)</h2>
    <div class="form-cols">
      <div class="form-group">
        <label>Nuevo Usuario:</label>
        <input type="text" id="nu-username" placeholder="Nombre de usuario">
      </div>
      <div class="form-group">
        <label>Contraseña:</label>
        <input type="password" id="nu-password" placeholder="Contraseña">
      </div>
    </div>
    <div class="checkbox-row" style="justify-content:flex-start; margin: 6px 0 12px 0;">
      <input type="checkbox" id="nu-admin">
      <label for="nu-admin">Otorgar privilegios de Administrador</label>
    </div>
    <button type="button" class="btn btn-green" style="width:100%;" onclick="crearUsuarioAdmin()">+ Crear Usuario</button>
    <div id="usuarios-msg" style="margin-top:8px; font-size:12px; color:var(--accent-cyan);"></div>
    <table class="users-table">
      <thead>
        <tr>
          <th>Usuario</th>
          <th>Rol</th>
          <th>Acciones</th>
        </tr>
      </thead>
      <tbody id="lista-usuarios-body"></tbody>
    </table>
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

let usuarioActual = null;
let modoSetupAdmin = false;

async function verificarEstadoAuth() {
  const res = await fetch('/api/auth/status');
  const data = await res.json();
  if (!data.authenticated) {
    usuarioActual = null;
    modoSetupAdmin = !!data.needs_admin_setup;
    mostrarPantallaAuth(modoSetupAdmin);
    return false;
  }
  usuarioActual = data.user;
  ocultarPantallaAuth();
  actualizarBarraUsuario();
  return true;
}

function mostrarPantallaAuth(esSetup) {
  document.getElementById('auth-error').textContent = '';
  document.getElementById('auth-usuario').value = '';
  document.getElementById('auth-password').value = '';
  if (esSetup) {
    document.getElementById('auth-titulo').textContent = 'Crear Usuario Administrador';
    document.getElementById('auth-subtitulo').textContent = 'Primer inicio detectado. Crea la cuenta de administrador con control total.';
    document.getElementById('btn-auth-submit').textContent = 'Crear Administrador y Entrar';
  } else {
    document.getElementById('auth-titulo').textContent = 'Iniciar Sesión';
    document.getElementById('auth-subtitulo').textContent = 'Acceso restringido. Introduce un usuario registrado.';
    document.getElementById('btn-auth-submit').textContent = 'Entrar';
  }
  document.getElementById('modal-auth').classList.add('active');
}

function ocultarPantallaAuth() {
  document.getElementById('modal-auth').classList.remove('active');
}

async function enviarAuth() {
  const username = document.getElementById('auth-usuario').value.trim();
  const password = document.getElementById('auth-password').value;
  const errEl = document.getElementById('auth-error');
  errEl.textContent = '';
  if (!username || !password) {
    errEl.textContent = 'Introduce usuario y contraseña.';
    return;
  }
  const endpoint = modoSetupAdmin ? '/api/auth/setup_admin' : '/api/auth/login';
  const res = await fetch(endpoint, {
    method: 'POST',
    headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({username, password})
  });
  const data = await res.json();
  if (!res.ok || !data.ok) {
    errEl.textContent = data.error || 'Credenciales no válidas.';
    return;
  }
  usuarioActual = data.user;
  modoSetupAdmin = false;
  ocultarPantallaAuth();
  actualizarBarraUsuario();
  cargarDatos();
}

async function cerrarSesion() {
  await fetch('/api/auth/logout', {method: 'POST'});
  todosLosJuegos = [];
  usuarioActual = null;
  document.getElementById('grid-juegos').innerHTML = '';
  verificarEstadoAuth();
}

function actualizarBarraUsuario() {
  if (!usuarioActual) return;
  const rolTxt = usuarioActual.is_admin ? 'Admin' : 'Usuario';
  document.getElementById('lbl-usuario-actual').textContent = `${usuarioActual.username} (${rolTxt})`;
  document.getElementById('btn-gestion-usuarios').style.display = usuarioActual.is_admin ? 'inline-block' : 'none';
}

async function abrirModalUsuarios() {
  document.getElementById('usuarios-msg').textContent = '';
  document.getElementById('nu-username').value = '';
  document.getElementById('nu-password').value = '';
  document.getElementById('nu-admin').checked = false;
  abrirModal('modal-usuarios');
  await cargarListaUsuarios();
}

async function cargarListaUsuarios() {
  const res = await fetch('/api/usuarios');
  if (res.status === 401) { verificarEstadoAuth(); return; }
  const data = await res.json();
  const tbody = document.getElementById('lista-usuarios-body');
  if (!data.users) {
    tbody.innerHTML = '';
    return;
  }
  tbody.innerHTML = data.users.map(u => {
    const esYo = usuarioActual && u.id === usuarioActual.id;
    const btnPriv = `<button type="button" class="btn btn-cyan" style="padding:4px 8px; font-size:11px;" onclick="toggleAdminUsuario(${u.id}, ${!u.is_admin})">${u.is_admin ? 'Quitar Admin' : 'Hacer Admin'}</button>`;
    const btnDel = esYo ? '' : `<button type="button" class="btn btn-red" style="padding:4px 8px; font-size:11px; margin-left:4px;" onclick="eliminarUsuario(${u.id})">Borrar</button>`;
    return `
      <tr>
        <td><strong>${u.username}</strong>${esYo ? ' (tú)' : ''}</td>
        <td>${u.is_admin ? '<span style="color:var(--accent-green);font-weight:bold;">Administrador</span>' : 'Estándar'}</td>
        <td>${btnPriv}${btnDel}</td>
      </tr>
    `;
  }).join('');
}

async function crearUsuarioAdmin() {
  const username = document.getElementById('nu-username').value.trim();
  const password = document.getElementById('nu-password').value;
  const is_admin = document.getElementById('nu-admin').checked;
  const msgEl = document.getElementById('usuarios-msg');
  msgEl.textContent = '';
  if (!username || !password) {
    msgEl.textContent = 'Completa usuario y contraseña.';
    return;
  }
  const res = await fetch('/api/usuarios', {
    method: 'POST',
    headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({username, password, is_admin})
  });
  const data = await res.json();
  if (!res.ok || !data.ok) {
    msgEl.textContent = data.error || 'No se pudo crear el usuario.';
    return;
  }
  document.getElementById('nu-username').value = '';
  document.getElementById('nu-password').value = '';
  document.getElementById('nu-admin').checked = false;
  msgEl.textContent = 'Usuario creado correctamente.';
  await cargarListaUsuarios();
}

async function toggleAdminUsuario(id, makeAdmin) {
  const res = await fetch('/api/usuarios/privilegios', {
    method: 'POST',
    headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({id, is_admin: makeAdmin})
  });
  const data = await res.json();
  if (data.ok) {
    if (usuarioActual && usuarioActual.id === id) {
      usuarioActual.is_admin = !!makeAdmin;
      actualizarBarraUsuario();
    }
    await cargarListaUsuarios();
  }
}

async function eliminarUsuario(id) {
  if (!confirm("¿Eliminar este usuario y toda su biblioteca?")) return;
  const res = await fetch('/api/usuarios/eliminar', {
    method: 'POST',
    headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({id})
  });
  const data = await res.json();
  if (data.ok) {
    await cargarListaUsuarios();
  }
}

async function cargarDatos() {
  const ok = await verificarEstadoAuth();
  if (!ok) return;
  const res = await fetch('/api/juegos');
  if (res.status === 401) {
    verificarEstadoAuth();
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

    def _send_json_with_cookie(self, data, cookie_val, status=200):
        raw = json.dumps(data).encode('utf-8')
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        if cookie_val:
            self.send_header("Set-Cookie", f"coleccion_session={cookie_val}; Path=/; HttpOnly; SameSite=Lax; Max-Age={SESSION_TTL}")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self):
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path

        if path == '/api/auth/status':
            udata = cargar_usuarios_cifrados()
            has_users = len(udata.get("users", [])) > 0
            sess = obtener_sesion_desde_headers(self.headers)
            if sess:
                self._send_json({"authenticated": True, "needs_admin_setup": False, "user": sess})
            else:
                self._send_json({"authenticated": False, "needs_admin_setup": not has_users, "user": None})
            return

        if path == '/':
            raw = HTML_APP.encode('utf-8')
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)
            return

        sess = obtener_sesion_desde_headers(self.headers)
        if not sess:
            self._send_json({"error": "No autorizado"}, 401)
            return

        uid = sess["user_id"]

        if path == '/api/usuarios':
            if not sess.get("is_admin"):
                self._send_json({"error": "Acceso denegado"}, 403)
                return
            udata = cargar_usuarios_cifrados()
            safe_users = [
                {"id": u["id"], "username": u["username"], "is_admin": bool(u.get("is_admin", False))}
                for u in udata.get("users", [])
            ]
            self._send_json({"users": safe_users})

        elif path == '/api/juegos':
            conn = sqlite3.connect(DB_FILE)
            conn.row_factory = sqlite3.Row
            c = conn.cursor()
            c.execute("SELECT * FROM juegos WHERE user_id = ? ORDER BY id DESC", (uid,))
            rows = [dict(r) for r in c.fetchall()]
            conn.close()
            self._send_json(rows)

        elif path == '/api/exportar':
            conn = sqlite3.connect(DB_FILE)
            conn.row_factory = sqlite3.Row
            c = conn.cursor()
            c.execute("SELECT * FROM juegos WHERE user_id = ? ORDER BY id DESC", (uid,))
            user_games = [dict(r) for r in c.fetchall()]
            conn.close()

            mem_zip = io.BytesIO()
            with zipfile.ZipFile(mem_zip, 'w', zipfile.ZIP_DEFLATED) as zipf:
                zipf.writestr("juegos_usuario.json", json.dumps(user_games, ensure_ascii=False, indent=2))
                for g in user_games:
                    for col in ("imagen_url", "ticket_archivo"):
                        rel_f = g.get(col)
                        if rel_f and not rel_f.startswith("http"):
                            abs_p = os.path.join(BASE_DIR, rel_f)
                            if os.path.exists(abs_p) and os.path.isfile(abs_p):
                                try:
                                    zipf.write(abs_p, rel_f)
                                except Exception:
                                    pass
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
            conn = sqlite3.connect(DB_FILE)
            c = conn.cursor()
            c.execute("SELECT COUNT(*) FROM juegos WHERE user_id = ? AND (imagen_url = ? OR ticket_archivo = ?)", (uid, rel, rel))
            owned = c.fetchone()[0] > 0
            conn.close()
            if not owned:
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

        if path == '/api/auth/setup_admin':
            udata = cargar_usuarios_cifrados()
            if len(udata.get("users", [])) > 0:
                self._send_json({"ok": False, "error": "Ya existe un usuario administrador."}, 400)
                return
            username = (data.get("username") or "").strip()
            password = data.get("password") or ""
            if not username or not password:
                self._send_json({"ok": False, "error": "Usuario y contraseña obligatorios."}, 400)
                return
            salt_hex, pw_hash = hash_password(password)
            new_u = {
                "id": udata.get("next_id", 1),
                "username": username,
                "salt": salt_hex,
                "password_hash": pw_hash,
                "is_admin": True
            }
            udata["next_id"] = new_u["id"] + 1
            udata["users"].append(new_u)
            guardar_usuarios_cifrados(udata)
            cookie_val = crear_sesion(new_u)
            self._send_json_with_cookie({
                "ok": True,
                "user": {"user_id": new_u["id"], "username": new_u["username"], "is_admin": True}
            }, cookie_val)
            return

        if path == '/api/auth/login':
            username = (data.get("username") or "").strip()
            password = data.get("password") or ""
            udata = cargar_usuarios_cifrados()
            u = next((x for x in udata.get("users", []) if x["username"].lower() == username.lower()), None)
            if not u or not verificar_password(password, u.get("salt", ""), u.get("password_hash", "")):
                self._send_json({"ok": False, "error": "Usuario o contraseña incorrectos."}, 401)
                return
            cookie_val = crear_sesion(u)
            self._send_json_with_cookie({
                "ok": True,
                "user": {"user_id": u["id"], "username": u["username"], "is_admin": bool(u.get("is_admin", False))}
            }, cookie_val)
            return

        if path == '/api/auth/logout':
            destruir_sesion_desde_headers(self.headers)
            raw = json.dumps({"ok": True}).encode('utf-8')
            self.send_response(200)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Set-Cookie", "coleccion_session=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)
            return

        sess = obtener_sesion_desde_headers(self.headers)
        if not sess:
            self._send_json({"error": "No autorizado"}, 401)
            return

        uid = sess["user_id"]

        if path == '/api/usuarios':
            if not sess.get("is_admin"):
                self._send_json({"ok": False, "error": "Acceso denegado"}, 403)
                return
            username = (data.get("username") or "").strip()
            password = data.get("password") or ""
            is_admin = bool(data.get("is_admin", False))
            if not username or not password:
                self._send_json({"ok": False, "error": "Usuario y contraseña obligatorios."}, 400)
                return
            udata = cargar_usuarios_cifrados()
            if any(x["username"].lower() == username.lower() for x in udata.get("users", [])):
                self._send_json({"ok": False, "error": "Ese nombre de usuario ya existe."}, 400)
                return
            salt_hex, pw_hash = hash_password(password)
            new_u = {
                "id": udata.get("next_id", 1),
                "username": username,
                "salt": salt_hex,
                "password_hash": pw_hash,
                "is_admin": is_admin
            }
            udata["next_id"] = new_u["id"] + 1
            udata["users"].append(new_u)
            guardar_usuarios_cifrados(udata)
            self._send_json({"ok": True})

        elif path == '/api/usuarios/privilegios':
            if not sess.get("is_admin"):
                self._send_json({"ok": False, "error": "Acceso denegado"}, 403)
                return
            target_id = data.get("id")
            make_admin = bool(data.get("is_admin", False))
            udata = cargar_usuarios_cifrados()
            for u in udata.get("users", []):
                if u["id"] == target_id:
                    u["is_admin"] = make_admin
                    break
            guardar_usuarios_cifrados(udata)
            for s in SESSIONS.values():
                if s.get("user_id") == target_id:
                    s["is_admin"] = make_admin
            self._send_json({"ok": True})

        elif path == '/api/usuarios/eliminar':
            if not sess.get("is_admin"):
                self._send_json({"ok": False, "error": "Acceso denegado"}, 403)
                return
            target_id = data.get("id")
            if target_id == uid:
                self._send_json({"ok": False, "error": "No puedes eliminar tu propio usuario activo."}, 400)
                return
            udata = cargar_usuarios_cifrados()
            udata["users"] = [u for u in udata.get("users", []) if u["id"] != target_id]
            guardar_usuarios_cifrados(udata)
            conn = sqlite3.connect(DB_FILE)
            c = conn.cursor()
            c.execute("SELECT imagen_url, ticket_archivo FROM juegos WHERE user_id = ?", (target_id,))
            rows = c.fetchall()
            c.execute("DELETE FROM juegos WHERE user_id = ?", (target_id,))
            conn.commit()
            for r_img, r_tic in rows:
                eliminar_archivo_huerfano(r_img, "imagen_url")
                eliminar_archivo_huerfano(r_tic, "ticket_archivo")
            conn.close()
            self._send_json({"ok": True})

        elif path == '/api/buscar_portada':
            res = buscar_portadas_online(data.get("titulo", ""), data.get("barcode", ""))
            self._send_json(res)

        elif path == '/api/guardar':
            j_id = data.get("id")
            conn = sqlite3.connect(DB_FILE)
            c = conn.cursor()

            img_ant, ticket_ant = "", ""
            if j_id:
                c.execute("SELECT imagen_url, ticket_archivo FROM juegos WHERE id = ? AND user_id = ?", (j_id, uid))
                row = c.fetchone()
                if not row:
                    conn.close()
                    self._send_json({"ok": False, "error": "Juego no encontrado"}, 404)
                    return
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
                             tienda_ticket=?, ticket_archivo=?, completo=?, precio=?, imagen_url=?, discos=?, tipo_caja=? WHERE id=? AND user_id=?""",
                          vals + (j_id, uid))
            else:
                c.execute("""INSERT INTO juegos (titulo, plataforma, edicion, codigo, codigo_barras, tienda_ticket, 
                             ticket_archivo, completo, precio, imagen_url, discos, tipo_caja, user_id) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                          vals + (uid,))

            conn.commit()
            conn.close()
            self._send_json({"ok": True})

        elif path == '/api/eliminar':
            j_id = data.get("id")
            conn = sqlite3.connect(DB_FILE)
            c = conn.cursor()
            c.execute("SELECT imagen_url, ticket_archivo FROM juegos WHERE id = ? AND user_id = ?", (j_id, uid))
            row = c.fetchone()
            if not row:
                conn.close()
                self._send_json({"ok": False, "error": "Juego no encontrado"}, 404)
                return
            c.execute("DELETE FROM juegos WHERE id = ? AND user_id = ?", (j_id, uid))
            conn.commit()
            eliminar_archivo_huerfano(row[0], "imagen_url")
            eliminar_archivo_huerfano(row[1], "ticket_archivo")
            conn.close()
            self._send_json({"ok": True})

        elif path == '/api/importar':
            try:
                b64 = data.get("zip_b64", "")
                _, encoded = b64.split(",", 1)
                raw_zip = base64.b64decode(encoded)
                with zipfile.ZipFile(io.BytesIO(raw_zip), 'r') as zipf:
                    names = zipf.namelist()
                    if "juegos_usuario.json" in names:
                        juegos_imp = json.loads(zipf.read("juegos_usuario.json").decode("utf-8"))
                        conn = sqlite3.connect(DB_FILE)
                        c = conn.cursor()
                        c.execute("SELECT imagen_url, ticket_archivo FROM juegos WHERE user_id = ?", (uid,))
                        prev_files = c.fetchall()
                        c.execute("DELETE FROM juegos WHERE user_id = ?", (uid,))
                        for p_img, p_tic in prev_files:
                            eliminar_archivo_huerfano(p_img, "imagen_url")
                            eliminar_archivo_huerfano(p_tic, "ticket_archivo")
                        for name in names:
                            if name.startswith("caratulas/") or name.startswith("tickets/"):
                                target_dir = CARATULAS_DIR if name.startswith("caratulas/") else TICKETS_DIR
                                fname = os.path.basename(name)
                                if fname:
                                    with open(os.path.join(target_dir, fname), "wb") as out_f:
                                        out_f.write(zipf.read(name))
                        for g in juegos_imp:
                            c.execute("""INSERT INTO juegos (titulo, plataforma, edicion, codigo, codigo_barras, tienda_ticket, 
                                         ticket_archivo, completo, precio, imagen_url, discos, tipo_caja, user_id) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                                      (
                                          g.get("titulo"),
                                          g.get("plataforma"),
                                          g.get("edicion"),
                                          g.get("codigo"),
                                          g.get("codigo_barras"),
                                          g.get("tienda_ticket"),
                                          g.get("ticket_archivo"),
                                          g.get("completo", 0),
                                          g.get("precio", 0),
                                          g.get("imagen_url", ""),
                                          g.get("discos"),
                                          g.get("tipo_caja"),
                                          uid
                                      ))
                        conn.commit()
                        conn.close()
                    else:
                        zipf.extractall(BASE_DIR)
                        init_db()
                        conn = sqlite3.connect(DB_FILE)
                        c = conn.cursor()
                        c.execute("UPDATE juegos SET user_id = ? WHERE user_id IS NULL", (uid,))
                        conn.commit()
                        conn.close()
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
