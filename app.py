import py_compile, tempfile, shutil, os, importlib.util, base64, hashlib, hmac, struct, time

with open("app_7.py", "r", encoding="utf-8") as f:
    src = f.read()

# Verify existing pieces
assert "def init_db():" in src
assert "class ColeccionHandler(http.server.SimpleHTTPRequestHandler):" in src
assert "def cargarDatos()" in src

# Add single-admin auth + TOTP MFA support cleanly without altering existing game/UI logic
old_imports = """import hashlib
import shutil
import zipfile
import io
import base64
import socket"""

new_imports = """import hashlib
import shutil
import zipfile
import io
import base64
import socket
import secrets
import hmac
import struct
import time
from http import cookies"""

assert old_imports in src
src = src.replace(old_imports, new_imports, 1)

auth_mfa_backend = """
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
"""

src = src.replace("def init_db():", auth_mfa_backend + "\ndef init_db():", 1)

# Add single-admin login, first-time setup, and TOTP MFA modal/controls to HTML_APP
auth_css = """  .auth-backdrop { display: none; position: fixed; inset: 0; background: var(--bg-main); z-index: 500; align-items: center; justify-content: center; padding: 16px; }
  .auth-backdrop.active { display: flex; }
  .auth-card { background: var(--bg-panel); border: 1px solid var(--bg-input); border-radius: 10px; padding: 24px; width: 100%; max-width: 420px; box-shadow: 0 12px 35px rgba(0,0,0,0.75); }
  .auth-card h2 { margin: 0 0 8px 0; color: var(--accent-pink); font-size: 20px; text-align: center; }
  .auth-sub { color: var(--accent-cyan); font-size: 12px; text-align: center; margin-bottom: 16px; line-height: 1.4; }
  .auth-err { color: var(--accent-red); font-size: 12px; font-weight: bold; margin-bottom: 10px; min-height: 16px; text-align: center; }
  .mfa-secret-box { background: var(--bg-main); border: 1px solid var(--bg-input); border-radius: 6px; padding: 10px; font-family: monospace; font-size: 13px; color: var(--accent-green); word-break: break-all; margin: 8px 0; text-align: center; }

  /* Bloque original conservado para compatibilidad */"""

assert "  /* Bloque original conservado para compatibilidad */" in src
src = src.replace("  /* Bloque original conservado para compatibilidad */", auth_css, 1)

old_nav = """<nav>
  <label for="select-consola">Consola:</label>
  <select id="select-consola" onchange="cambiarPlataforma()"></select>
</nav>"""

new_nav = """<nav style="justify-content: space-between; flex-wrap: wrap;">
  <div style="display:flex; align-items:center; gap:10px; flex-wrap:wrap;">
    <label for="select-consola">Consola:</label>
    <select id="select-consola" onchange="cambiarPlataforma()"></select>
  </div>
  <div style="display:flex; align-items:center; gap:8px; flex-wrap:wrap;">
    <span id="lbl-admin-usuario" style="color:var(--accent-cyan); font-size:12px; font-weight:bold;"></span>
    <button type="button" class="btn btn-cyan" style="padding:6px 10px; font-size:12px;" onclick="abrirModalMfa()">🔐 MFA</button>
    <button type="button" class="btn btn-red" style="padding:6px 10px; font-size:12px;" onclick="cerrarSesionAdmin()">Salir</button>
  </div>
</nav>"""

assert old_nav in src
src = src.replace(old_nav, new_nav, 1)

auth_modals = """<div class="auth-backdrop" id="modal-admin-auth">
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

<script>"""

assert "<script>" in src
src = src.replace("<script>", auth_modals, 1)

old_cargar_datos = """async function cargarDatos() {
  const res = await fetch('/api/juegos');
  todosLosJuegos = await res.json();
  actualizarSelectorConsolas();
  renderizarJuegos();
}"""

new_cargar_datos = """let modoSetupAdmin = false;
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
}"""

assert old_cargar_datos in src
src = src.replace(old_cargar_datos, new_cargar_datos, 1)

# Protect all data/media/action endpoints in ColeccionHandler
old_handler = """class ColeccionHandler(http.server.SimpleHTTPRequestHandler):
    def log_message(self, format, *args):
        pass

    def _send_json(self, data, status=200):
        raw = json.dumps(data).encode('utf-8')
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self):
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path

        if path == '/':
            raw = HTML_APP.encode('utf-8')
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        elif path == '/api/juegos':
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
            abs_p = os.path.join(BASE_DIR, rel)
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

        if path == '/api/buscar_portada':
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
                c.execute(\"\"\"UPDATE juegos SET titulo=?, plataforma=?, edicion=?, codigo=?, codigo_barras=?, 
                             tienda_ticket=?, ticket_archivo=?, completo=?, precio=?, imagen_url=?, discos=?, tipo_caja=? WHERE id=?\"\"\",
                          vals + (j_id,))
            else:
                c.execute(\"\"\"INSERT INTO juegos (titulo, plataforma, edicion, codigo, codigo_barras, tienda_ticket, 
                             ticket_archivo, completo, precio, imagen_url, discos, tipo_caja) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)\"\"\",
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
                self._send_json({"ok": False, "error": str(e)}, 400)"""

new_handler = """class ColeccionHandler(http.server.SimpleHTTPRequestHandler):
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
                c.execute(\"\"\"UPDATE juegos SET titulo=?, plataforma=?, edicion=?, codigo=?, codigo_barras=?, 
                             tienda_ticket=?, ticket_archivo=?, completo=?, precio=?, imagen_url=?, discos=?, tipo_caja=? WHERE id=?\"\"\",
                          vals + (j_id,))
            else:
                c.execute(\"\"\"INSERT INTO juegos (titulo, plataforma, edicion, codigo, codigo_barras, tienda_ticket, 
                             ticket_archivo, completo, precio, imagen_url, discos, tipo_caja) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)\"\"\",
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
                self._send_json({"ok": False, "error": str(e)}, 400)"""

assert old_handler in src
src = src.replace(old_handler, new_handler, 1)

with open("app_7.py", "w", encoding="utf-8") as f:
    f.write(src)

py_compile.compile("app_7.py", doraise=True)

tmp_dir = tempfile.mkdtemp(prefix="test_mfa_")
try:
    os.environ["DATA_DIR"] = tmp_dir
    spec = importlib.util.spec_from_file_location("app_7", "app_7.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    mod.init_db()
    sec = mod.generar_totp_secret()
    code_now = mod.calcular_totp(sec)
    assert mod.verificar_totp(sec, code_now)
    assert not mod.verificar_totp(sec, "000000" if code_now != "000000" else "111111")
    print("Compilación y prueba TOTP OK.")
finally:
    shutil.rmtree(tmp_dir, ignore_errors=True)
