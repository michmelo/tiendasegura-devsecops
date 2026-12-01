"""
TiendaSegura - Aplicación web CORREGIDA (DevSecOps)
OCY1102 Ciberseguridad en Desarrollo - Evaluación Parcial 3 - Duoc UC

Versión remediada: corrige SQLi, XSS, Command Injection, Path Traversal,
Deserialización insegura, SSRF, IDOR, Bypass de autorización, exposición de
secretos, hashing débil MD5, logging de contraseñas, CSRF, modo DEBUG y
cabeceras HTTP de seguridad.
"""
import base64
import ipaddress
import json
import logging
import os
import re
import secrets
import shutil
import socket
import sqlite3
import subprocess
from urllib.parse import urlparse

import requests
from flask import Flask, g, make_response, redirect, render_template_string, request, session
from markupsafe import escape
from prometheus_client import Counter
from prometheus_flask_exporter import PrometheusMetrics
from werkzeug.security import check_password_hash, generate_password_hash
from werkzeug.serving import WSGIRequestHandler

app = Flask(__name__)

# ---------------------------------------------------------------------------
# Configuración segura (sin secretos hardcodeados, DEBUG=False, cookies seguras)
# ---------------------------------------------------------------------------
app.config["SECRET_KEY"] = os.environ.get("SECRET_KEY") or secrets.token_hex(32)
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
app.config["DEBUG"] = False

DB_PATH = os.path.join(os.path.dirname(__file__), "data", "tienda.db")
FACTURAS_DIR = os.path.join(os.path.dirname(__file__), "data", "facturas")

ADMIN_USER = os.environ.get("ADMIN_USER", "admin")
API_KEY_PAGOS = os.environ.get("API_KEY_PAGOS", "")

ALLOWED_IMAGE_HOSTS = {"images.unsplash.com", "cdn.tiendasegura.cl"}
HOST_REGEX = re.compile(r"^[a-zA-Z0-9.-]{1,64}$")
FACTURA_REGEX = re.compile(r"^factura_(\d+)\.txt$")

# Ocultar versión del servidor Werkzeug en la cabecera HTTP Server
WSGIRequestHandler.server_version = "TiendaSegura"
WSGIRequestHandler.sys_version = ""

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(message)s",
)
log = logging.getLogger("tiendasegura")

# Métricas para Prometheus / Grafana (endpoint /metrics)
metrics = PrometheusMetrics(app)
metrics.info("tiendasegura_info", "Información de la aplicación", version="2.0.0")
LOGIN_OK = Counter("tiendasegura_login_exitoso_total", "Logins exitosos")
LOGIN_FAIL = Counter("tiendasegura_login_fallido_total", "Logins fallidos")


# ---------------------------------------------------------------------------
# Cabeceras HTTP de seguridad y protección CSRF
# ---------------------------------------------------------------------------
@app.after_request
def aplicar_cabeceras_seguridad(response):
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; script-src 'self'; style-src 'self'; "
        "img-src 'self'; object-src 'none'; base-uri 'self'; "
        "form-action 'self'; frame-ancestors 'none'"
    )
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=()"
    response.headers["Cross-Origin-Embedder-Policy"] = "require-corp"
    response.headers["Cross-Origin-Opener-Policy"] = "same-origin"
    response.headers["Cross-Origin-Resource-Policy"] = "same-origin"
    response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, private"
    response.headers["Pragma"] = "no-cache"
    return response


def obtener_csrf_token():
    if "csrf_token" not in session:
        session["csrf_token"] = secrets.token_hex(32)
    return session["csrf_token"]


def validar_csrf_token():
    esperado = session.get("csrf_token")
    recibido = request.form.get("csrf_token", "")
    return bool(esperado and recibido and secrets.compare_digest(esperado, recibido))


def enmascarar_tarjeta(numero):
    if not numero or len(numero) < 4:
        return "****"
    return "*" * (len(numero) - 4) + numero[-4:]


def url_externa_segura(url):
    try:
        parsed = urlparse(url)
    except ValueError:
        return False
    if parsed.scheme != "https" or not parsed.hostname:
        return False
    if parsed.hostname.lower() not in ALLOWED_IMAGE_HOSTS:
        return False
    try:
        infos = socket.getaddrinfo(parsed.hostname, parsed.port or 443)
        for info in infos:
            ip = ipaddress.ip_address(info[4][0])
            if (
                ip.is_private
                or ip.is_loopback
                or ip.is_link_local
                or ip.is_multicast
                or ip.is_reserved
                or ip.is_unspecified
            ):
                return False
    except (socket.gaierror, ValueError):
        return False
    return True


# ---------------------------------------------------------------------------
# Manejo seguro de errores (evita fuga de stack traces / información interna)
# ---------------------------------------------------------------------------
@app.errorhandler(400)
def error_400(_err):
    return pagina("<p>Solicitud inválida.</p>"), 400


@app.errorhandler(403)
def error_403(_err):
    return pagina("<p>Acceso denegado.</p>"), 403


@app.errorhandler(404)
def error_404(_err):
    return pagina("<p>Recurso no encontrado.</p>"), 404


@app.errorhandler(500)
def error_500(_err):
    log.error("Error interno controlado en el servidor")
    return pagina("<p>Ocurrió un error interno. Intente nuevamente.</p>"), 500


# ---------------------------------------------------------------------------
# Base de datos
# ---------------------------------------------------------------------------
def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(DB_PATH)
        g.db.row_factory = sqlite3.Row
    return g.db


@app.teardown_appcontext
def close_db(_exc):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def init_db():
    os.makedirs(FACTURAS_DIR, exist_ok=True)
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    c.executescript(
        """
        DROP TABLE IF EXISTS usuarios;
        DROP TABLE IF EXISTS productos;
        DROP TABLE IF EXISTS comentarios;
        CREATE TABLE usuarios (id INTEGER PRIMARY KEY, usuario TEXT, password TEXT,
                               email TEXT, rut TEXT, tarjeta TEXT, rol TEXT);
        CREATE TABLE productos (id INTEGER PRIMARY KEY, nombre TEXT, precio INTEGER);
        CREATE TABLE comentarios (id INTEGER PRIMARY KEY, autor TEXT, texto TEXT);
        """
    )
    # Credenciales iniciales leídas desde entorno (o valores de prueba) con hash seguro PBKDF2/scrypt
    clave_admin = os.environ.get("ADMIN_INITIAL_CREDENTIAL") or secrets.token_urlsafe(16)
    clave_jperez = os.environ.get("DEMO_USER1_CREDENTIAL", "123456")
    clave_mgonzalez = os.environ.get("DEMO_USER2_CREDENTIAL", "password")

    usuarios = [
        (
            1,
            ADMIN_USER,
            generate_password_hash(clave_admin),
            "admin@tiendasegura.cl",
            "11.111.111-1",
            "4111111111111111",
            "admin",
        ),
        (
            2,
            "jperez",
            generate_password_hash(clave_jperez),
            "jperez@correo.cl",
            "12.345.678-9",
            "5500000000000004",
            "cliente",
        ),
        (
            3,
            "mgonzalez",
            generate_password_hash(clave_mgonzalez),
            "mgonzalez@correo.cl",
            "9.876.543-2",
            "340000000000009",
            "cliente",
        ),
    ]
    c.executemany("INSERT INTO usuarios VALUES (?,?,?,?,?,?,?)", usuarios)
    productos = [
        (1, "Zapatilla Running", 49990),
        (2, "Zapato Formal", 59990),
        (3, "Sandalia Verano", 19990),
        (4, "Bota Trekking", 89990),
    ]
    c.executemany("INSERT INTO productos VALUES (?,?,?)", productos)
    conn.commit()
    conn.close()
    for i in (1, 2, 3):
        with open(os.path.join(FACTURAS_DIR, f"factura_{i}.txt"), "w", encoding="utf-8") as f:
            f.write(f"Factura N° {1000 + i} - TiendaSegura\n")


# ---------------------------------------------------------------------------
# Plantillas (toda entrada de usuario se escapa explícitamente con escape())
# ---------------------------------------------------------------------------
BASE = """
<!doctype html><html lang="es"><head><meta charset="utf-8"><title>TiendaSegura</title></head>
<body>
<h1>TiendaSegura</h1>
<nav><a href="/">Inicio</a> | <a href="/buscar">Buscar</a> | <a href="/comentarios">Comentarios</a> |
<a href="/diagnostico">Diagnóstico</a> | <a href="/preferencias">Preferencias</a> |
<a href="/vista-previa">Vista previa</a> | <a href="/login">Login</a> | <a href="/logout">Salir</a></nav>
<hr>
{{ contenido | safe }}
</body></html>
"""


def pagina(html):
    return render_template_string(BASE, contenido=html)


# ---------------------------------------------------------------------------
# Rutas
# ---------------------------------------------------------------------------
@app.route("/")
def inicio():
    usuario = escape(session.get("usuario", "visitante"))
    return pagina(f"<p>Bienvenido, {usuario}.</p><p>Tu tienda de calzado favorita.</p>")


@app.route("/health")
def health():
    return {"status": "ok"}


@app.route("/login", methods=["GET", "POST"])
def login():
    csrf = obtener_csrf_token()
    if request.method == "GET":
        return pagina(
            f"""<form method="post">
            <input type="hidden" name="csrf_token" value="{csrf}">
            Usuario: <input name="usuario" maxlength="64"><br>
            Contraseña: <input name="password" type="password" maxlength="128"><br>
            <button>Ingresar</button></form>"""
        )

    if not validar_csrf_token():
        LOGIN_FAIL.inc()
        return pagina("<p>Token CSRF inválido.</p>"), 403

    usuario = request.form.get("usuario", "").strip()
    password = request.form.get("password", "")

    # Consulta parametrizada (mitiga SQL Injection) + verificación hash seguro
    fila = get_db().execute(
        "SELECT * FROM usuarios WHERE usuario = ?",
        (usuario,),
    ).fetchone()

    if fila and check_password_hash(fila["password"], password):
        LOGIN_OK.inc()
        log.info("Login exitoso usuario=%s ip=%s", usuario, request.remote_addr)
        session.clear()
        session["usuario"] = fila["usuario"]
        session["id"] = fila["id"]
        session["rol"] = fila["rol"]
        session["csrf_token"] = secrets.token_hex(32)
        resp = make_response(redirect(f"/perfil/{fila['id']}"))
        resp.set_cookie(
            "recordar_usuario",
            fila["usuario"],
            httponly=True,
            samesite="Lax",
        )
        return resp

    LOGIN_FAIL.inc()
    # Nunca registrar contraseñas en logs (mitiga CWE-532)
    log.warning("Login fallido usuario=%s ip=%s", usuario, request.remote_addr)
    return pagina("<p>Usuario o contraseña incorrecta.</p>"), 401


@app.route("/logout")
def logout():
    session.clear()
    return redirect("/")


@app.route("/perfil/<int:user_id>")
def perfil(user_id):
    # Control de acceso para prevenir IDOR (CWE-639)
    if "id" not in session:
        return redirect("/login")
    if session["id"] != user_id and session.get("rol") != "admin":
        return pagina("<p>Acceso denegado.</p>"), 403

    fila = get_db().execute(
        "SELECT id, usuario, email, rut, tarjeta, rol FROM usuarios WHERE id = ?",
        (user_id,),
    ).fetchone()
    if not fila:
        return pagina("<p>No existe.</p>"), 404

    tarjeta_enmascarada = enmascarar_tarjeta(fila["tarjeta"])
    return pagina(
        f"<h2>Perfil de {escape(fila['usuario'])}</h2>"
        f"<p>Email: {escape(fila['email'])}</p><p>RUT: {escape(fila['rut'])}</p>"
        f"<p>Tarjeta: {escape(tarjeta_enmascarada)}</p><p>Rol: {escape(fila['rol'])}</p>"
        f"<p><a href='/factura?archivo=factura_{int(fila['id'])}.txt'>Ver factura</a></p>"
    )


@app.route("/buscar")
def buscar():
    q = request.args.get("q", "").strip()[:100]
    # Consulta parametrizada (mitiga SQL Injection)
    filas = get_db().execute(
        "SELECT nombre, precio FROM productos WHERE nombre LIKE ?",
        (f"%{q}%",),
    ).fetchall()
    items = "".join(
        f"<li>{escape(f['nombre'])} - ${int(f['precio'])}</li>" for f in filas
    )
    q_seguro = escape(q)
    return pagina(
        f"""<form method="get"><input name="q" value="{q_seguro}" maxlength="100"><button>Buscar</button></form>
        <p>Resultados para: {q_seguro}</p><ul>{items}</ul>"""
    )


@app.route("/comentarios", methods=["GET", "POST"])
def comentarios():
    db = get_db()
    csrf = obtener_csrf_token()
    if request.method == "POST":
        if not validar_csrf_token():
            return pagina("<p>Token CSRF inválido.</p>"), 403
        autor = request.form.get("autor", "anónimo").strip()[:60] or "anónimo"
        texto = request.form.get("texto", "").strip()[:500]
        if texto:
            db.execute("INSERT INTO comentarios (autor, texto) VALUES (?, ?)", (autor, texto))
            db.commit()
    filas = db.execute("SELECT autor, texto FROM comentarios").fetchall()
    # Escapado HTML estricto (mitiga XSS Almacenado)
    lista = "".join(
        f"<li><b>{escape(f['autor'])}</b>: {escape(f['texto'])}</li>" for f in filas
    )
    return pagina(
        f"""<form method="post">
        <input type="hidden" name="csrf_token" value="{csrf}">
        Nombre: <input name="autor" maxlength="60"><br>
        Comentario: <textarea name="texto" maxlength="500"></textarea><br><button>Publicar</button></form>
        <ul>{lista}</ul>"""
    )


@app.route("/diagnostico")
def diagnostico():
    if session.get("rol") != "admin":
        return pagina("<p>Acceso restringido a administradores.</p>"), 403

    host = request.args.get("host", "").strip()
    if not host:
        return pagina('<form method="get">Host a verificar: <input name="host" maxlength="64"><button>Ping</button></form>')

    # Validación estricta de entrada (mitiga Command Injection CWE-78)
    if not HOST_REGEX.match(host) or host.startswith("-"):
        return pagina("<p>Host inválido.</p>"), 400

    ping_bin = shutil.which("ping")
    if not ping_bin:
        return pagina("<p>Herramienta de diagnóstico no disponible.</p>"), 503

    opcion = "-n" if os.name == "nt" else "-c"
    try:
        resultado = subprocess.run(
            [ping_bin, opcion, "1", host],
            shell=False,
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        salida = resultado.stdout or resultado.stderr
    except subprocess.TimeoutExpired:
        salida = "Tiempo de espera agotado."

    return pagina(f"<pre>{escape(salida)}</pre>")


@app.route("/factura")
def factura():
    # Exige autenticación + autorización + validación anti Path Traversal (CWE-22)
    if "id" not in session:
        return redirect("/login")

    archivo = os.path.basename(request.args.get("archivo", "").strip())
    coincidencia = FACTURA_REGEX.match(archivo)
    if not coincidencia:
        return pagina("<p>Nombre de factura inválido.</p>"), 400

    factura_owner_id = int(coincidencia.group(1))
    if session["id"] != factura_owner_id and session.get("rol") != "admin":
        return pagina("<p>Acceso denegado a esta factura.</p>"), 403

    base_real = os.path.realpath(FACTURAS_DIR)
    ruta_real = os.path.realpath(os.path.join(base_real, archivo))
    if not ruta_real.startswith(base_real + os.sep) or not os.path.isfile(ruta_real):
        return pagina("<p>Factura no encontrada.</p>"), 404

    with open(ruta_real, encoding="utf-8") as f:
        contenido = f.read()
    return pagina(f"<pre>{escape(contenido)}</pre>")


@app.route("/preferencias", methods=["GET", "POST"])
def preferencias():
    csrf = obtener_csrf_token()
    if request.method == "POST":
        if not validar_csrf_token():
            return pagina("<p>Token CSRF inválido.</p>"), 403
        datos = request.form.get("datos", "").strip()
        try:
            # Deserialización segura con JSON (reemplaza pickle.loads - mitiga CWE-502)
            decodificado = base64.b64decode(datos, validate=True).decode("utf-8")
            prefs = json.loads(decodificado)
            if not isinstance(prefs, dict):
                raise ValueError("Formato inválido")
            tema = prefs.get("tema")
            idioma = prefs.get("idioma")
            if tema not in {"claro", "oscuro"} or idioma not in {"es", "en"}:
                raise ValueError("Valores no permitidos")
            prefs_limpias = {"tema": tema, "idioma": idioma}
        except Exception:
            return pagina("<p>Preferencias inválidas.</p>"), 400
        return pagina(f"<p>Preferencias importadas: {escape(json.dumps(prefs_limpias))}</p>")

    ejemplo = base64.b64encode(
        json.dumps({"tema": "oscuro", "idioma": "es"}).encode("utf-8")
    ).decode("ascii")
    return pagina(
        f"""<form method="post">
        <input type="hidden" name="csrf_token" value="{csrf}">
        Pega tus preferencias exportadas (JSON en Base64):<br>
        <textarea name="datos" cols="60">{escape(ejemplo)}</textarea><br><button>Importar</button></form>"""
    )


@app.route("/vista-previa")
def vista_previa():
    url = request.args.get("url", "").strip()
    if not url:
        return pagina('<form method="get">URL de imagen del producto: <input name="url" maxlength="256"><button>Ver</button></form>')

    # Validación anti-SSRF (allowlist de dominios + bloqueo de IPs privadas/internas)
    if not url_externa_segura(url):
        return pagina("<p>URL no permitida por política de seguridad.</p>"), 400

    try:
        r = requests.get(url, timeout=5, allow_redirects=False)
        return pagina(f"<p>Código {int(r.status_code)}</p><pre>{escape(r.text[:2000])}</pre>")
    except requests.RequestException:
        return pagina("<p>No fue posible obtener el recurso externo.</p>"), 502


@app.route("/admin/usuarios")
def admin_usuarios():
    # Solo se confía en la sesión autenticada (elimina bypass ?rol=admin) y se omite columna password
    if session.get("rol") == "admin":
        filas = get_db().execute("SELECT id, usuario, email, rol FROM usuarios").fetchall()
        lista = "".join(
            f"<li>ID: {int(f['id'])} | Usuario: {escape(f['usuario'])} | Email: {escape(f['email'])} | Rol: {escape(f['rol'])}</li>"
            for f in filas
        )
        return pagina(f"<h2>Usuarios</h2><ul>{lista}</ul>")
    return pagina("<p>Acceso denegado</p>"), 403


@app.route("/api/pagos/config")
def config_pagos():
    # Requiere rol admin y nunca expone la API key en texto plano
    if session.get("rol") != "admin":
        return {"error": "Acceso denegado"}, 403
    return {"api_key_configurada": bool(API_KEY_PAGOS), "ambiente": "produccion"}


if __name__ == "__main__":
    init_db()
    flask_host = os.environ.get("FLASK_HOST", "127.0.0.1")
    flask_port = int(os.environ.get("FLASK_PORT", "5000"))
    app.run(host=flask_host, port=flask_port, debug=False)
