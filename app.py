"""
TiendaSegura - Aplicación web INTENCIONALMENTE VULNERABLE
OCY1102 Ciberseguridad en Desarrollo - Evaluación Parcial 3 - Duoc UC

ADVERTENCIA: Este código contiene vulnerabilidades a propósito con fines
educativos. Ejecútalo solo en tu equipo o en un contenedor local.
NUNCA lo publiques en Internet ni lo uses como base de un sistema real.
"""
import base64
import hashlib
import logging
import os
import pickle
import sqlite3
import subprocess

import requests
from flask import Flask, g, make_response, redirect, render_template_string, request, session
from prometheus_client import Counter
from prometheus_flask_exporter import PrometheusMetrics

app = Flask(__name__)

# ---------------------------------------------------------------------------
# Configuración
# ---------------------------------------------------------------------------
app.config["SECRET_KEY"] = "duoc-super-secreto-123"
app.config["SESSION_COOKIE_HTTPONLY"] = False
app.config["DEBUG"] = True

DB_PATH = os.path.join(os.path.dirname(__file__), "data", "tienda.db")
FACTURAS_DIR = os.path.join(os.path.dirname(__file__), "data", "facturas")

ADMIN_USER = "admin"
ADMIN_PASS = "admin123"
API_KEY_PAGOS = "sk_live_51HxDuocFakeKey9f8e7d6c5b4a3"

logging.basicConfig(
    level=logging.DEBUG,
    format="%(asctime)s %(levelname)s %(message)s",
)
log = logging.getLogger("tiendasegura")

# Métricas para Prometheus / Grafana (endpoint /metrics)
metrics = PrometheusMetrics(app)
metrics.info("tiendasegura_info", "Información de la aplicación", version="1.0.0")
LOGIN_OK = Counter("tiendasegura_login_exitoso_total", "Logins exitosos")
LOGIN_FAIL = Counter("tiendasegura_login_fallido_total", "Logins fallidos")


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


def md5(texto):
    return hashlib.md5(texto.encode()).hexdigest()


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
    usuarios = [
        (1, ADMIN_USER, md5(ADMIN_PASS), "admin@tiendasegura.cl", "11.111.111-1", "4111111111111111", "admin"),
        (2, "jperez", md5("123456"), "jperez@correo.cl", "12.345.678-9", "5500000000000004", "cliente"),
        (3, "mgonzalez", md5("password"), "mgonzalez@correo.cl", "9.876.543-2", "340000000000009", "cliente"),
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
        with open(os.path.join(FACTURAS_DIR, f"factura_{i}.txt"), "w") as f:
            f.write(f"Factura N° {1000 + i} - TiendaSegura\n")


# ---------------------------------------------------------------------------
# Plantillas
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
    usuario = session.get("usuario", "visitante")
    return pagina(f"<p>Bienvenido, {usuario}.</p><p>Tu tienda de calzado favorita.</p>")


@app.route("/health")
def health():
    return {"status": "ok"}


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "GET":
        return pagina(
            """<form method="post">
            Usuario: <input name="usuario"><br>
            Contraseña: <input name="password" type="password"><br>
            <button>Ingresar</button></form>"""
        )

    usuario = request.form.get("usuario", "")
    password = request.form.get("password", "")
    log.debug(f"Intento de login usuario={usuario} password={password}")

    query = (
        "SELECT * FROM usuarios WHERE usuario = '" + usuario +
        "' AND password = '" + md5(password) + "'"
    )
    fila = get_db().execute(query).fetchone()

    if fila:
        LOGIN_OK.inc()
        session["usuario"] = fila["usuario"]
        session["id"] = fila["id"]
        session["rol"] = fila["rol"]
        resp = make_response(redirect(f"/perfil/{fila['id']}"))
        resp.set_cookie("recordar_usuario", fila["usuario"])
        return resp

    LOGIN_FAIL.inc()
    return pagina(f"<p>Usuario {usuario} o contraseña incorrecta.</p>"), 401


@app.route("/logout")
def logout():
    session.clear()
    return redirect("/")


@app.route("/perfil/<int:user_id>")
def perfil(user_id):
    fila = get_db().execute("SELECT * FROM usuarios WHERE id = ?", (user_id,)).fetchone()
    if not fila:
        return pagina("<p>No existe.</p>"), 404
    return pagina(
        f"<h2>Perfil de {fila['usuario']}</h2>"
        f"<p>Email: {fila['email']}</p><p>RUT: {fila['rut']}</p>"
        f"<p>Tarjeta: {fila['tarjeta']}</p><p>Rol: {fila['rol']}</p>"
        f"<p><a href='/factura?archivo=factura_{fila['id']}.txt'>Ver factura</a></p>"
    )


@app.route("/buscar")
def buscar():
    q = request.args.get("q", "")
    filas = get_db().execute(
        "SELECT nombre, precio FROM productos WHERE nombre LIKE '%" + q + "%'"
    ).fetchall()
    items = "".join(f"<li>{f['nombre']} - ${f['precio']}</li>" for f in filas)
    return pagina(
        f"""<form><input name="q" value="{q}"><button>Buscar</button></form>
        <p>Resultados para: {q}</p><ul>{items}</ul>"""
    )


@app.route("/comentarios", methods=["GET", "POST"])
def comentarios():
    db = get_db()
    if request.method == "POST":
        autor = request.form.get("autor", "anónimo")
        texto = request.form.get("texto", "")
        db.execute("INSERT INTO comentarios (autor, texto) VALUES (?, ?)", (autor, texto))
        db.commit()
    filas = db.execute("SELECT autor, texto FROM comentarios").fetchall()
    lista = "".join(f"<li><b>{f['autor']}</b>: {f['texto']}</li>" for f in filas)
    return pagina(
        f"""<form method="post">Nombre: <input name="autor"><br>
        Comentario: <textarea name="texto"></textarea><br><button>Publicar</button></form>
        <ul>{lista}</ul>"""
    )


@app.route("/diagnostico")
def diagnostico():
    host = request.args.get("host")
    if not host:
        return pagina('<form>Host a verificar: <input name="host"><button>Ping</button></form>')
    opcion = "-n" if os.name == "nt" else "-c"
    salida = subprocess.check_output(
        f"ping {opcion} 1 " + host, shell=True, stderr=subprocess.STDOUT, timeout=10
    ).decode(errors="ignore")
    return pagina(f"<pre>{salida}</pre>")


@app.route("/factura")
def factura():
    archivo = request.args.get("archivo", "")
    ruta = os.path.join(FACTURAS_DIR, archivo)
    with open(ruta) as f:
        return pagina(f"<pre>{f.read()}</pre>")


@app.route("/preferencias", methods=["GET", "POST"])
def preferencias():
    if request.method == "POST":
        datos = request.form.get("datos", "")
        prefs = pickle.loads(base64.b64decode(datos))
        return pagina(f"<p>Preferencias importadas: {prefs}</p>")
    ejemplo = base64.b64encode(pickle.dumps({"tema": "oscuro", "idioma": "es"})).decode()
    return pagina(
        f"""<form method="post">Pega tus preferencias exportadas:<br>
        <textarea name="datos" cols="60">{ejemplo}</textarea><br><button>Importar</button></form>"""
    )


@app.route("/vista-previa")
def vista_previa():
    url = request.args.get("url", "")
    if not url:
        return pagina('<form>URL de imagen del producto: <input name="url"><button>Ver</button></form>')
    r = requests.get(url, timeout=5)
    return pagina(f"<p>Código {r.status_code}</p><pre>{r.text[:2000]}</pre>")


@app.route("/admin/usuarios")
def admin_usuarios():
    if request.args.get("rol") == "admin" or session.get("rol") == "admin":
        filas = get_db().execute("SELECT id, usuario, password, email, rol FROM usuarios").fetchall()
        lista = "".join(f"<li>{dict(f)}</li>" for f in filas)
        return pagina(f"<h2>Usuarios</h2><ul>{lista}</ul>")
    return pagina("<p>Acceso denegado</p>"), 403


@app.route("/api/pagos/config")
def config_pagos():
    return {"api_key": API_KEY_PAGOS, "ambiente": "produccion"}


if __name__ == "__main__":
    init_db()
    app.run(host="0.0.0.0", port=5000, debug=True)
