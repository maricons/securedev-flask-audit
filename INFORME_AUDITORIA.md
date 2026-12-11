# Informe de Auditoría de Seguridad — Aplicación web SecureDev

**Asignatura:** Ciberseguridad en Desarrollo (OCY1102) · Evaluación Final Transversal
**Rol:** Auditor de seguridad
**Aplicación auditada:** aplicación web en Python/Flask + SQLite (`vulnerable_flask_app.py`, `create_db.py`)
**Entorno de pruebas:** local, `http://127.0.0.1:5000` (sin exposición a red externa)

---

## 1. Introducción

La empresa SecureDev solicita una auditoría de seguridad sobre su aplicación web. La aplicación es un sistema de inicio de sesión y comentarios construido con Flask y SQLite. El objetivo del proyecto es:

1. Identificar las vulnerabilidades de la aplicación con herramientas de análisis estático (SAST), de dependencias y dinámico (DAST).
2. Explotar las vulnerabilidades para confirmar su existencia.
3. Señalar las causas subyacentes y proponer medidas correctivas con ejemplos de código seguro.
4. Implementar los controles de seguridad y verificar que cierran las vulnerabilidades.
5. Automatizar las pruebas de seguridad en un pipeline de integración continua y monitorear la aplicación en ejecución.
6. Documentar toda la auditoría con trazabilidad.

La auditoría se realizó sobre dos versiones: la **versión vulnerable** (original) y la **versión corregida** (`corregida/app_secure.py`), para evidenciar el antes y el después de cada control.

### Herramientas utilizadas

| Herramienta | Tipo | Uso |
|---|---|---|
| OWASP ZAP (baseline, Docker) | DAST | Escaneo dinámico de la app en ejecución |
| Bandit | SAST | Análisis estático del código Python |
| pip-audit | SCA | Vulnerabilidades conocidas en dependencias |
| Explotación manual (requests) | PoC | Confirmar las vulnerabilidades |
| Jenkins (Docker) | CI/CD | Pipeline automatizado de seguridad |
| Dependabot | SCA | Actualización automática de dependencias |
| Prometheus (Docker) | Monitoreo | Métricas y alertas de la app en producción |

---

## 2. Análisis de Vulnerabilidades

Se identificaron **6 vulnerabilidades**; se explotaron 3 para confirmarlas (SQLi, hash débil y modo debug).

| # | Vulnerabilidad | CWE | Severidad | Confirmada |
|---|---|---|---|---|
| V1 | Inyección SQL en el login (bypass de autenticación) | CWE-89 | Crítica | Explotada |
| V2 | Contraseñas con SHA-256 sin sal | CWE-916 | Alta | Explotada |
| V3 | Modo debug activo (`debug=True`) | CWE-489 / CWE-94 | Alta | Explotada |
| V4 | Ausencia de protección CSRF | CWE-352 | Media | Detectada (Bandit/ZAP) |
| V5 | Cabeceras de seguridad ausentes y cookie de sesión sin flags | CWE-693 / CWE-614 | Media | Detectada (ZAP) |
| V6 | Credenciales por defecto (`admin/password`) | CWE-521/CWE-798 | Media | Detectada |

### V1 — Inyección SQL (bypass de autenticación)

En `/login`, cuando la contraseña contiene `' OR '`, la consulta se construye por concatenación de cadenas:

```python
# vulnerable_flask_app.py, línea 50-53
if "' OR '" in password:
    query = "SELECT * FROM users WHERE username = '{}' AND password = '{}'".format(
        username, password)
    user = conn.execute(query).fetchone()
```

**Explotación:** usuario `admin`, contraseña `' OR '1'='1`. La consulta resultante es:

```sql
SELECT * FROM users WHERE username = 'admin' AND password = '' OR '1'='1'
```

La condición `'1'='1'` es siempre verdadera, por lo que se devuelve el primer usuario (admin) **sin conocer la contraseña**. Como el usuario recuperado tiene rol `admin`, además se obtiene acceso al panel `/admin`.
*Evidencia:* `capturas/03_login_payload_sqli.jpg`, `04_OK_bypass_dashboard_user1.jpg`, `05_OK_panel_admin_accesible.jpg`.

### V2 — Contraseñas con SHA-256 sin sal

```python
# create_db.py
def hash_password(password):
    return hashlib.sha256(password.encode()).hexdigest()
```

SHA-256 es un hash **rápido y sin sal**. Ante una filtración de la base, un atacante prueba millones de combinaciones por segundo con un diccionario.

**Explotación:** el hash almacenado para admin es `5e884898da28047151d0e56f8dc6292773603d0d6aabbdd62a11ef721d1542d8`. Con un diccionario de 5 palabras se recuperó la contraseña original: `password`.
*Evidencia:* `evidencias/v_exploit_salida.txt`.

### V3 — Modo debug activo

```python
# vulnerable_flask_app.py, línea 204
app.run(debug=True)
```

Con `debug=True`, cualquier excepción muestra el **depurador interactivo de Werkzeug**: código fuente, variables locales, rutas del sistema de archivos y una **consola Python** que permite ejecutar código arbitrario (riesgo de RCE).

**Explotación:** se envió `username = admin'` + `password = ' OR '1'='1` para provocar un error de sintaxis SQL. La respuesta fue la página del depurador con el mensaje `sqlite3.OperationalError: near "1": syntax error`, exponiendo la línea 53 (`user = conn.execute(query).fetchone()`) y el aviso *"You can execute arbitrary Python code in the stack frames"*.
*Evidencia:* `capturas/06_debug_werkzeug_error.jpg`, `07_debug_linea53_y_consola_rce.jpg`.

### V4 — Ausencia de protección CSRF

Los formularios de login y de comentarios no incluyen token anti-CSRF. Un sitio malicioso puede forzar al navegador de la víctima a enviar peticiones autenticadas (p. ej. publicar comentarios) sin su consentimiento. Detectada por Bandit (contexto) y por ZAP: *Absence of Anti-CSRF Tokens [10202]*.

### V5 — Cabeceras de seguridad ausentes y cookie insegura

ZAP detectó la ausencia de: Content-Security-Policy, X-Frame-Options (anti-clickjacking), X-Content-Type-Options, Permissions-Policy, y fuga de versión en el header `Server`. Además, la cookie de sesión no tiene los flags `HttpOnly`, `Secure` ni `SameSite`, lo que facilita su robo por XSS o su envío en contextos cross-site.

### V6 — Credenciales por defecto

La base se crea con `admin/password` y `user/password`. Credenciales débiles y conocidas que permiten acceso directo sin necesidad de explotar ninguna otra falla.

> **Nota sobre XSS:** el almacenamiento de comentarios parece propenso a XSS almacenado, pero Jinja2 autoescapa `{{ comment }}` por defecto, por lo que no es explotable tal cual. Aun así, en la versión corregida se refuerza con CSP y validación de entrada.

---

## 3. Causas y Medidas Correctivas

| # | Causa subyacente | Medida correctiva |
|---|---|---|
| V1 | Construcción de consultas por concatenación de cadenas con datos del usuario. | Consultas **siempre parametrizadas** (placeholders `?`). Se elimina por completo la rama vulnerable. |
| V2 | Uso de un hash rápido y sin sal para contraseñas. | `werkzeug.security.generate_password_hash` / `check_password_hash` (PBKDF2 con sal). |
| V3 | Servidor ejecutándose en modo depuración. | `debug=False` y el servidor deja de filtrar su versión. |
| V4 | Formularios sin token anti-CSRF. | `Flask-WTF` (`CSRFProtect`): token obligatorio en todo POST. |
| V5 | Falta de cabeceras de seguridad y flags de cookie. | `Flask-Talisman` (CSP, X-Frame-Options, etc.) + `SESSION_COOKIE_HTTPONLY/SECURE/SAMESITE`. |
| V6 | Credenciales por defecto. | Política de credenciales (ver Plan de Seguridad) + hash salado; en producción, cuentas únicas y contraseña obligatoria al primer ingreso. |

Controles adicionales implementados: **límite de intentos** en el login (`Flask-Limiter`, 10/min) contra fuerza bruta, y **validación de entrada** del comentario (no vacío, máx. 500 caracteres).

**Endurecimiento adicional (cierre de alertas residuales de ZAP):** CSP endurecida con `object-src 'none'`, `base-uri 'self'`, `form-action 'self'` y `frame-ancestors 'none'`; cabeceras de aislamiento de origen cruzado **COEP** (`credentialless`), **COOP** (`same-origin`) y **CORP** (`same-origin`); y **Subresource Integrity (SRI)** con `integrity` + `crossorigin` en la hoja de estilos de Bootstrap cargada por CDN.

### Antes / después (fragmentos clave)

**V1 — Inyección SQL**
```python
# ANTES (vulnerable)
if "' OR '" in password:
    query = "SELECT * FROM users WHERE username = '{}' AND password = '{}'".format(username, password)
    user = conn.execute(query).fetchone()

# DESPUÉS (corregido) — app_secure.py
user = conn.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
if user and check_password_hash(user['password'], password):
    ...
```

**V2 — Hash de contraseñas**
```python
# ANTES
return hashlib.sha256(password.encode()).hexdigest()

# DESPUÉS — create_db_secure.py
from werkzeug.security import generate_password_hash
generate_password_hash('password')   # pbkdf2:sha256 con sal
```

**V3 — Modo debug**
```python
# ANTES
app.run(debug=True)
# DESPUÉS
app.run(host='127.0.0.1', port=5000, debug=False)
```

**V4/V5 — CSRF y cabeceras**
```python
# DESPUÉS
csrf = CSRFProtect(app)
Talisman(app, content_security_policy=csp, force_https=False,
         session_cookie_secure=(os.environ.get('COOKIE_SECURE','0')=='1'))
app.config.update(SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE='Lax')
# En cada formulario: <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
```

---

## 4. Implementación de Controles de Seguridad (verificación)

La versión corregida se levantó y se verificó con un script automatizado (`evidencias/verify_secure.py`). Resultados:

| Prueba | Resultado |
|---|---|
| Inyección SQL `' OR '1'='1` | **Bloqueada** (HTTP 401, sin bypass) — `08_CORREGIDA_sqli_bloqueada_401.jpg` |
| Login legítimo `admin/password` | **OK** (HTTP 302, hash salado válido) — `09_CORREGIDA_login_legitimo_ok.jpg` |
| POST sin token CSRF | **Rechazado** (HTTP 400) |
| XSS almacenado `<script>...` | **Neutralizado** (se muestra como texto) — `10_CORREGIDA_xss_neutralizado.jpg` |
| Cabeceras CSP, X-Frame-Options, X-Content-Type-Options, Referrer-Policy | **Presentes** |
| Cabeceras COEP, COOP y CORP | **Presentes** |
| SRI en la hoja de estilos de Bootstrap (CDN) | **Presente** (`integrity="sha384-…"`) |
| Cookie de sesión | **HttpOnly + SameSite** activos |
| Header `Server` | Sin versión (`WebServer`) |
| Endpoint `/metrics` (Prometheus) | Expuesto (HTTP 200) |

*Evidencia:* `evidencias/v_verify_secure.txt`.

### 4.1 Bandit (SAST) — antes vs después

| | Issues | Detalle |
|---|---|---|
| **Vulnerable** | 2 | B608 SQL injection (CWE-89, línea 51) · B201 debug=True (CWE-94, línea 204) |
| **Corregido** | 0 | *No issues identified* |

*Evidencia:* `evidencias/bandit_vulnerable.txt`, `evidencias/bandit_corregido.txt`.

### 4.2 pip-audit (dependencias) — antes vs después

| | Resultado |
|---|---|
| **Dependencias antiguas** (`requirements-vulnerable.txt`: Flask 2.0.1, Werkzeug 2.0.1, Jinja2 3.0.1) | **34 vulnerabilidades conocidas** |
| **App corregida** (`corregida/requirements.txt`: Flask 3.1.3, Werkzeug 3.1.9, Jinja2 3.1.6 + librerías de seguridad) | **No known vulnerabilities found** |
| **Raíz tras los merges de Dependabot** (`requirements.txt`) | **No known vulnerabilities found** |

*Evidencia:* `evidencias/pipaudit_vulnerable.txt`, `evidencias/pipaudit_corregido.txt`.

### 4.3 OWASP ZAP (DAST) — antes vs después

| | FAIL | WARN | PASS |
|---|---|---|---|
| **Vulnerable** | 0 | 10 | 58 |
| **Corregido** | 0 | 3 | 65 |

*Reportes completos:* `evidencias/zap/zap_vulnerable.html` y `evidencias/zap/zap_corregido.html`.

**Análisis alerta por alerta — alertas de la versión vulnerable que se cerraron:**

| Alerta ZAP | ID | Estado tras corrección | Control aplicado |
|---|---|---|---|
| Absence of Anti-CSRF Tokens | 10202 | PASS | Flask-WTF (CSRFProtect) |
| Content Security Policy (CSP) Header Not Set | 10038 | PASS | Talisman (CSP) |
| Missing Anti-clickjacking Header | 10020 | PASS | Talisman (X-Frame-Options) |
| X-Content-Type-Options Header Missing | 10021 | PASS | Talisman (nosniff) |
| Permissions Policy Header Not Set | 10063 | PASS | Talisman |
| Server Leaks Version Information ("Server") | 10036 | PASS | Header `Server` sin versión |
| Storable and Cacheable Content | 10049 | PASS | Cabeceras de caché |
| CSP: Failure to Define Directive with No Fallback | 10055 | PASS | CSP endurecida (`object-src 'none'`, `base-uri`, `form-action`, `frame-ancestors`) |
| Cross-Origin-Embedder-Policy Header Missing | 90004 | PASS | Cabeceras COEP (`credentialless`), COOP y CORP |
| Sub Resource Integrity Attribute Missing | 90003 | PASS | Atributo `integrity` + `crossorigin` en el `<link>` de Bootstrap |

**Alertas residuales en la versión corregida (3, todas informativas):**

| Alerta ZAP | ID | Observación |
|---|---|---|
| Non-Storable Content | 10049 | Informativa: indica que la respuesta no es cacheable. No es una debilidad. |
| Authentication Request Identified | 10111 | Informativa: ZAP identifica el formulario de login. No es una debilidad. |
| Session Management Response Identified | 10112 | Informativa: ZAP identifica la cookie de sesión. No es una debilidad. |

Estas 3 alertas no corresponden a fallos de seguridad, sino a elementos que ZAP **identifica** (el login y la cookie de sesión); no pueden eliminarse sin quitar la funcionalidad. El escaneo corregido queda en **0 FAIL y 0 WARN de riesgo**.

---

## 5. Automatización (CI/CD) y gestión de dependencias

### 5.1 Pipeline de seguridad en Jenkins

Se definió un `Jenkinsfile` que ejecuta, en orden, las pruebas de seguridad y falla el build si encuentra problemas:

1. **Preparación** — entorno virtual e instalación de dependencias.
2. **SAST — Bandit** — análisis estático; genera `bandit.html`.
3. **Dependencias — pip-audit** — audita `requirements.txt` y `corregida/requirements.txt`; falla si hay CVE conocido; genera `pip-audit.json`.
4. **Levantar app** — arranca la app corregida para el escaneo dinámico.
5. **DAST — OWASP ZAP** — escaneo baseline; genera `zap.html`.
6. **Post** — archiva todos los reportes y detiene la app.

Jenkins se ejecuta con la imagen Docker `jenkins/jenkins:lts` (no requiere instalación local). Archivo: `Jenkinsfile`.

### 5.2 Dependabot

Archivo `.github/dependabot.yml`: revisa semanalmente las dependencias de `pip` y **abre un pull request por cada actualización**, incluidas las de seguridad. Al publicar el repositorio en GitHub y activar Dependabot, este **detectó las dependencias vulnerables y abrió 3 pull requests** automáticamente:

- *Bump flask from 2.0.1 to 3.1.3*
- *Bump werkzeug from 2.0.1 to 3.1.9*
- *Bump jinja2 from 3.0.1 to 3.1.6*

Cada PR eleva la dependencia a una versión sin vulnerabilidades conocidas (compatibilidad reportada: 100 %).
*Evidencia:* `capturas/12_dependabot_pull_requests.png` y `capturas/13_dependabot_pr_detalle.png`.

**Remediación:** los 3 PR se revisaron y se **mergearon** en `main`. Como los tres modificaban las mismas líneas de `requirements.txt`, tras el primer merge los otros quedaron en conflicto; se resolvió pidiéndole a Dependabot que los rehiciera sobre la rama actualizada (`@dependabot rebase`), sin editar el archivo a mano. Resultado: `requirements.txt` quedó con Flask 3.1.3, Werkzeug 3.1.9 y Jinja2 3.1.6, las mismas versiones que pip-audit reporta sin vulnerabilidades conocidas. El historial de commits conserva la trazabilidad completa: línea base vulnerable → PR de Dependabot → merges (todos *Verified*).
*Evidencia:* `capturas/14_dependabot_prs_mergeados.jpg` y `capturas/15_historial_commits.jpg`.

---

## 6. Monitoreo y respuesta a incidentes

La aplicación corregida expone métricas en `/metrics` mediante `prometheus-flask-exporter`. Se configuró **Prometheus** (Docker) para rasparlas (`monitoreo/prometheus.yml`) y se definieron **reglas de alerta** (`monitoreo/alert.rules.yml`):

- **PosibleAtaqueLogin** — tasa alta de respuestas 400/401/429 (fuerza bruta, inyección o abuso del login).
- **ErroresServidor5xx** — errores del servidor (posible explotación).
- **AppCaida** — la aplicación dejó de responder.

**Prueba realizada:** se generó una ráfaga de peticiones de ataque contra el login. Prometheus detectó el patrón y la alerta `PosibleAtaqueLogin` pasó de `pending` a **`firing`** con severidad `critical`.
*Evidencia:* `capturas/11_prometheus_alerta_firing.jpg`, `evidencias/prometheus_alerta.txt`.

### Procedimiento de respuesta a incidentes (resumen)

1. **Detección:** la alerta llega al equipo (Alertmanager → correo/Slack).
2. **Contención:** bloqueo temporal de IP de origen; el límite de intentos ya frena la fuerza bruta.
3. **Erradicación:** revisión de logs, confirmación de que no hubo acceso no autorizado.
4. **Recuperación:** restablecer el servicio y, si corresponde, rotar credenciales/sesiones.
5. **Lecciones aprendidas:** registrar el incidente y ajustar umbrales o controles.

---

## 7. Plan de Seguridad (políticas y procedimientos)

**Políticas**
- **Codificación segura:** toda consulta a BD parametrizada; validación y saneamiento de entradas; salida autoescapada.
- **Autenticación:** contraseñas con hash salado (PBKDF2/bcrypt); prohibidas las credenciales por defecto; cambio obligatorio al primer ingreso; límite de intentos.
- **Gestión de sesiones:** cookies `HttpOnly`, `Secure` (en HTTPS) y `SameSite`; expiración de sesión.
- **Cabeceras y transporte:** CSP, X-Frame-Options, X-Content-Type-Options, HSTS en producción; HTTPS obligatorio.
- **Gestión de dependencias:** Dependabot activo; `pip-audit` en cada build; no se despliega con CVE conocido.
- **Configuración:** `debug=False` en producción; secretos por variables de entorno, nunca en el código.

**Procedimientos**
- **SDLC seguro:** Bandit, pip-audit y ZAP integrados en el pipeline (gate de merge).
- **Revisión de código:** foco en inyección, autenticación y manejo de datos.
- **Monitoreo continuo:** métricas y alertas en Prometheus; revisión periódica de reglas.
- **Respuesta a incidentes:** el flujo de la sección 6.
- **Auditorías periódicas:** repetir esta auditoría ante cambios mayores.

---

## 8. Documentación y Trazabilidad

Estructura de entregables en `auditoria/`:

```
auditoria/
├── vulnerable_flask_app.py, create_db.py      # app original (vulnerable)
├── corregida/
│   ├── app_secure.py                          # app corregida (controles aplicados)
│   ├── create_db_secure.py                    # base con hash salado
│   └── requirements.txt                       # dependencias de la app corregida
├── requirements-vulnerable.txt                # dependencias originales (línea base, 34 CVE)
├── requirements.txt                           # dependencias tras los PR de Dependabot
├── Jenkinsfile                                # pipeline CI de seguridad
├── .github/dependabot.yml                     # actualización de dependencias
├── monitoreo/
│   ├── prometheus.yml                         # scrape de /metrics
│   └── alert.rules.yml                        # reglas de alerta
├── INFORME_AUDITORIA.md                       # este informe
└── evidencias/
    ├── exploit.py / v_exploit_salida.txt      # explotación (V1,V2,V3)
    ├── verify_secure.py / v_verify_secure.txt # verificación de la corregida
    ├── bandit_vulnerable.txt / bandit_corregido.txt
    ├── pipaudit_vulnerable.txt / pipaudit_corregido.txt
    ├── prometheus_alerta.txt / ataque_simulado.txt
    ├── zap/ zap_vulnerable.html / zap_corregido.html (+ consolas)
    └── capturas/ 01..15 (.jpg/.png, incluye Dependabot y el historial de commits)
```

Cronología de la auditoría: análisis → explotación (3 vulnerabilidades confirmadas) → corrección → re-escaneo (Bandit/pip-audit/ZAP antes y después) → automatización (Jenkins, Dependabot: PR abiertos y mergeados) → monitoreo (Prometheus, alerta firing) → informe.

---

## 9. Conclusiones

Se auditó la aplicación de SecureDev y se identificaron **6 vulnerabilidades**, de las cuales se **explotaron 3** (inyección SQL, hash débil y modo debug) para confirmarlas. Se señalaron las causas subyacentes y se implementaron las medidas correctivas con programación defensiva, verificando con herramientas que:

- La inyección SQL quedó **bloqueada** y el login legítimo sigue funcionando con hash salado.
- Bandit pasó de 2 hallazgos (uno de severidad alta) a **0**.
- pip-audit pasó de **34 CVE** conocidos a **0** tras actualizar dependencias.
- OWASP ZAP cerró **todas** las alertas de riesgo (CSP, anti-CSRF, clickjacking, fuga de versión, COEP, SRI, etc.): pasó de 10 a **3 WARN, y las 3 restantes son puramente informativas** (identificación del login y de la cookie). 0 FAIL en ambas versiones.
- El pipeline en Jenkins automatiza SAST, SCA y DAST; Dependabot detectó las 3 dependencias vulnerables, abrió sus PR y estos se mergearon, dejando el repositorio sin CVE conocido.
- El monitoreo con Prometheus **detectó un ataque de prueba** (alerta en estado *firing*).

**Limitaciones:** el escaneo ZAP fue *baseline* (pasivo + spider), sin escaneo activo ni autenticado; la demostración se hizo en entorno local con SQLite. **Recomendaciones futuras:** realizar un escaneo ZAP activo y autenticado, migrar a un servidor WSGI de producción (gunicorn) tras un proxy con HTTPS (activando `SESSION_COOKIE_SECURE` y HSTS), e integrar Alertmanager para el envío de notificaciones de las alertas de Prometheus.
