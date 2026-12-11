# SecureDev — Auditoría de seguridad (OCY1102)

Auditoría de seguridad de una aplicación web en **Python/Flask + SQLite**, para la
asignatura *Ciberseguridad en Desarrollo*. El repositorio contiene la aplicación
vulnerable auditada, la versión corregida, el pipeline de seguridad (Jenkins), la
configuración de Dependabot y el monitoreo con Prometheus.

> ⚠️ La aplicación de la raíz es **deliberadamente vulnerable**. Es material
> educativo para una auditoría; no debe desplegarse en producción.

## Estructura

```
.
├── vulnerable_flask_app.py      # App auditada (vulnerable)
├── create_db.py                 # Crea la base con contraseñas SHA-256 (insegura)
├── requirements.txt             # Dependencias actualizadas por Dependabot (PR #1-#3)
├── corregida/
│   ├── app_secure.py            # App corregida (controles de seguridad aplicados)
│   ├── create_db_secure.py      # Base con hash salado (werkzeug)
│   └── requirements.txt         # Dependencias sin CVE + librerías de seguridad
├── Jenkinsfile                  # Pipeline CI: Bandit + pip-audit + OWASP ZAP
├── .github/dependabot.yml       # Actualización automática de dependencias
├── monitoreo/
│   ├── prometheus.yml           # Scrape de /metrics
│   └── alert.rules.yml          # Reglas de alerta (ataques, errores, caída)
└── INFORME_AUDITORIA.md         # Informe completo de la auditoría
```

## Vulnerabilidades auditadas

1. Inyección SQL en el login (bypass de autenticación) — CWE-89
2. Contraseñas con SHA-256 sin sal — CWE-916
3. Modo debug activo (`debug=True`) — CWE-489 / CWE-94
4. Ausencia de protección CSRF — CWE-352
5. Cabeceras de seguridad ausentes y cookie de sesión sin flags — CWE-693 / CWE-614
6. Credenciales por defecto (`admin/password`) — CWE-521

El detalle, la explotación y las medidas correctivas están en
[`INFORME_AUDITORIA.md`](INFORME_AUDITORIA.md).

## Cómo ejecutar

**App vulnerable** (solo para pruebas locales):
```bash
pip install -r requirements.txt
python create_db.py
python vulnerable_flask_app.py        # http://127.0.0.1:5000
```

**App corregida**:
```bash
pip install -r corregida/requirements.txt
cd corregida
python create_db_secure.py
SECRET_KEY=una-clave-larga python app_secure.py   # http://127.0.0.1:5000
```

## Herramientas de seguridad

- **Bandit** (SAST): `bandit -r corregida`
- **pip-audit** (dependencias): `pip-audit -r requirements.txt`
- **OWASP ZAP** (DAST): escaneo baseline sobre la app en ejecución
- **Dependabot**: detectó Flask 2.0.1, Werkzeug 2.0.1 y Jinja2 3.0.1 y abrió los PR #1-#3, ya mergeados (ver *Pull requests → Closed*)
- **Prometheus**: métricas en `/metrics` y alertas de seguridad
