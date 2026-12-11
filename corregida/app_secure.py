"""
Version CORREGIDA de la aplicacion SecureDev.
Cada correccion esta marcada con [FIX n] indicando la vulnerabilidad que cierra.
Auditoria de seguridad - Evaluacion Final Transversal OCY1102.
"""
import os
import sqlite3

from flask import (Flask, request, render_template_string, session,
                   redirect, url_for, abort)
from flask_wtf import CSRFProtect              # [FIX 4] proteccion CSRF
from flask_limiter import Limiter              # [FIX] fuerza bruta en login
from flask_limiter.util import get_remote_address
from flask_talisman import Talisman            # [FIX 5] cabeceras de seguridad
from werkzeug.security import check_password_hash  # [FIX 2] hash salado
from prometheus_flask_exporter import PrometheusMetrics  # monitoreo

app = Flask(__name__)

# [FIX] Clave secreta estable desde el entorno (no se regenera en cada reinicio,
# lo que invalidaba todas las sesiones). Si no hay variable, usa una de respaldo.
app.secret_key = os.environ.get('SECRET_KEY', os.urandom(32))

# [FIX 5] Flags seguras de la cookie de sesion.
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,   # no accesible desde JavaScript (anti-XSS)
    SESSION_COOKIE_SAMESITE='Lax',  # mitiga CSRF
    # Secure se activa por entorno: True en produccion (HTTPS), False en local.
    SESSION_COOKIE_SECURE=os.environ.get('COOKIE_SECURE', '0') == '1',
)

# [FIX 4] CSRF global: todos los formularios POST exigen token csrf_token().
csrf = CSRFProtect(app)

# [FIX] Limite de intentos: frena el bruteforce y abuso del login.
limiter = Limiter(get_remote_address, app=app,
                  default_limits=["200 per day", "50 per hour"])

# [FIX 5] Talisman agrega CSP, X-Frame-Options, X-Content-Type-Options,
# Referrer-Policy y (en HTTPS) HSTS. force_https=False para poder probar local.
# CSP endurecida: cada directiva sin fallback a default-src se declara
# explicitamente (cierra ZAP 10055).
csp = {
    'default-src': "'self'",
    'script-src': "'self'",
    'style-src': ["'self'", 'https://maxcdn.bootstrapcdn.com'],
    'img-src': ["'self'", 'data:'],
    'font-src': "'self'",
    'connect-src': "'self'",
    'object-src': "'none'",
    'base-uri': "'self'",
    'form-action': "'self'",
    'frame-ancestors': "'none'",
}
# session_cookie_secure sigue a COOKIE_SECURE: True en produccion (HTTPS),
# False en local (sobre HTTP el navegador no reenvia una cookie Secure).
Talisman(app, content_security_policy=csp, force_https=False,
         session_cookie_secure=(os.environ.get('COOKIE_SECURE', '0') == '1'))

# Monitoreo: expone /metrics para Prometheus.
metrics = PrometheusMetrics(app)


def get_db_connection():
    conn = sqlite3.connect('example_secure.db')
    conn.row_factory = sqlite3.Row
    return conn


@app.after_request
def cabeceras_extra(resp):
    # [FIX] No filtrar la version del servidor (ZAP 10036).
    resp.headers['Server'] = 'WebServer'
    # [FIX] Cabeceras de aislamiento de origen cruzado (ZAP 90004).
    # credentialless permite seguir cargando el CSS de Bootstrap por CDN.
    resp.headers['Cross-Origin-Embedder-Policy'] = 'credentialless'
    resp.headers['Cross-Origin-Opener-Policy'] = 'same-origin'
    resp.headers['Cross-Origin-Resource-Policy'] = 'same-origin'
    return resp


@app.route('/')
def index():
    return render_template_string('''
        <!doctype html><html lang="es"><head><meta charset="utf-8">
        <meta name="viewport" content="width=device-width, initial-scale=1">
        <link href="https://maxcdn.bootstrapcdn.com/bootstrap/4.0.0/css/bootstrap.min.css" rel="stylesheet"
              integrity="sha384-Gn5384xqQ1aoWXA+058RXPxPg6fy4IWvTNh0E263XmFcJlSAwiGgFAW/dAiS6JXm" crossorigin="anonymous">
        <title>Welcome</title></head><body><div class="container">
        <h1 class="mt-5">Welcome to the Example Application!</h1>
        <p class="lead">This is the home page. Please <a href="/login">login</a>.</p>
        </div></body></html>
    ''')


LOGIN_HTML = '''
    <!doctype html><html lang="es"><head><meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <link href="https://maxcdn.bootstrapcdn.com/bootstrap/4.0.0/css/bootstrap.min.css" rel="stylesheet" integrity="sha384-Gn5384xqQ1aoWXA+058RXPxPg6fy4IWvTNh0E263XmFcJlSAwiGgFAW/dAiS6JXm" crossorigin="anonymous">
    <title>Login</title></head><body><div class="container">
    <h1 class="mt-5">Login</h1>
    {% if error %}<div class="alert alert-danger" role="alert">Credenciales invalidas.</div>{% endif %}
    <form method="post">
        <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
        <div class="form-group"><label for="username">Username</label>
            <input type="text" class="form-control" id="username" name="username" maxlength="50" required></div>
        <div class="form-group"><label for="password">Password</label>
            <input type="password" class="form-control" id="password" name="password" required></div>
        <button type="submit" class="btn btn-primary">Login</button>
    </form></div></body></html>
'''


@app.route('/login', methods=['GET', 'POST'])
@limiter.limit("10 per minute", methods=['POST'])  # [FIX] anti fuerza bruta
def login():
    if request.method == 'POST':
        username = request.form.get('username', '').strip()
        password = request.form.get('password', '')

        # [FIX 1] Consulta SIEMPRE parametrizada. Se elimino por completo la
        # rama que concatenaba la contrasena con .format(): ya no hay SQLi.
        conn = get_db_connection()
        user = conn.execute(
            "SELECT * FROM users WHERE username = ?", (username,)).fetchone()
        conn.close()

        # [FIX 2] Verificacion con hash salado; evita ademas timing obvio.
        if user and check_password_hash(user['password'], password):
            session.clear()
            session['user_id'] = user['id']
            session['role'] = user['role']
            return redirect(url_for('dashboard'))
        return render_template_string(LOGIN_HTML, error=True), 401

    return render_template_string(LOGIN_HTML, error=False)


@app.route('/dashboard')
def dashboard():
    if 'user_id' not in session:
        return redirect(url_for('login'))

    user_id = session['user_id']
    conn = get_db_connection()
    comments = conn.execute(
        "SELECT comment FROM comments WHERE user_id = ?", (user_id,)).fetchall()
    conn.close()

    # Jinja autoescapa {{ comment }}: el XSS almacenado queda neutralizado.
    return render_template_string('''
        <!doctype html><html lang="es"><head><meta charset="utf-8">
        <meta name="viewport" content="width=device-width, initial-scale=1">
        <link href="https://maxcdn.bootstrapcdn.com/bootstrap/4.0.0/css/bootstrap.min.css" rel="stylesheet" integrity="sha384-Gn5384xqQ1aoWXA+058RXPxPg6fy4IWvTNh0E263XmFcJlSAwiGgFAW/dAiS6JXm" crossorigin="anonymous">
        <title>Dashboard</title></head><body><div class="container">
        <h1 class="mt-5">Welcome, user {{ user_id }}!</h1>
        <form action="/submit_comment" method="post">
            <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
            <div class="form-group"><label for="comment">Comment</label>
                <textarea class="form-control" id="comment" name="comment" rows="3" maxlength="500"></textarea></div>
            <button type="submit" class="btn btn-primary">Submit Comment</button>
        </form>
        <h2 class="mt-5">Your Comments</h2>
        <ul class="list-group">
            {% for comment in comments %}<li class="list-group-item">{{ comment['comment'] }}</li>{% endfor %}
        </ul></div></body></html>
    ''', user_id=user_id, comments=comments)


@app.route('/submit_comment', methods=['POST'])
def submit_comment():
    if 'user_id' not in session:
        return redirect(url_for('login'))

    # [FIX] Validacion de entrada: comentario no vacio y acotado.
    comment = request.form.get('comment', '').strip()
    if not comment or len(comment) > 500:
        abort(400)

    conn = get_db_connection()
    conn.execute("INSERT INTO comments (user_id, comment) VALUES (?, ?)",
                 (session['user_id'], comment))
    conn.commit()
    conn.close()
    return redirect(url_for('dashboard'))


@app.route('/admin')
def admin():
    # [FIX 3] Control de acceso por rol (sin cambios de logica, se mantiene).
    if 'user_id' not in session or session.get('role') != 'admin':
        return redirect(url_for('login'))
    return render_template_string('''
        <!doctype html><html lang="es"><head><meta charset="utf-8">
        <link href="https://maxcdn.bootstrapcdn.com/bootstrap/4.0.0/css/bootstrap.min.css" rel="stylesheet" integrity="sha384-Gn5384xqQ1aoWXA+058RXPxPg6fy4IWvTNh0E263XmFcJlSAwiGgFAW/dAiS6JXm" crossorigin="anonymous">
        <title>Admin Panel</title></head><body><div class="container">
        <h1 class="mt-5">Welcome to the admin panel!</h1></div></body></html>
    ''')


if __name__ == '__main__':
    # [FIX] El servidor de desarrollo tambien deja de filtrar su version
    # en el header Server (ZAP 10036). En produccion esto lo hace el WSGI real.
    from werkzeug.serving import WSGIRequestHandler
    WSGIRequestHandler.server_version = 'WebServer'
    WSGIRequestHandler.sys_version = ''
    # [FIX 6] debug=False: sin consola Werkzeug ni fuga de trazas.
    app.run(host='127.0.0.1', port=5000, debug=False)
