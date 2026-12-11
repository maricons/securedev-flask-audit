import sqlite3
from werkzeug.security import generate_password_hash

# Base de datos corregida: contrasenas con PBKDF2 + sal (werkzeug), no SHA-256 plano.
conn = sqlite3.connect('example_secure.db')
c = conn.cursor()

c.execute('''
    CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT NOT NULL UNIQUE,
        password TEXT NOT NULL,
        role TEXT NOT NULL
    )
''')

c.execute('''
    CREATE TABLE IF NOT EXISTS comments (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER NOT NULL,
        comment TEXT NOT NULL,
        FOREIGN KEY (user_id) REFERENCES users (id)
    )
''')

# Correccion: cada contrasena se guarda con hash salado (pbkdf2:sha256).
# La contrasena de prueba sigue siendo 'password' para poder demostrar el login,
# pero ya no se puede recuperar desde el hash por diccionario rapido.
usuarios = [
    ('admin', generate_password_hash('password'), 'admin'),
    ('user', generate_password_hash('password'), 'user'),
]
c.executemany(
    'INSERT OR IGNORE INTO users (username, password, role) VALUES (?, ?, ?)',
    usuarios)

conn.commit()
conn.close()
print("Base de datos segura creada con exito.")
