import sqlite3
import os
from datetime import datetime

DB_PATH = os.path.join('instance', 'vault.db')

def get_db_connection():
    os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    conn = get_db_connection()
    cursor = conn.cursor()
    
    cursor.execute("PRAGMA foreign_keys = ON;")
    
    # Adicionada a coluna 'name'
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            email TEXT UNIQUE NOT NULL,
            master_hash TEXT NOT NULL,
            kdf_salt TEXT NOT NULL
        )
    ''')
    
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS credentials (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            site TEXT NOT NULL,
            username TEXT NOT NULL,
            password TEXT NOT NULL,
            notes TEXT,
            created_at TEXT NOT NULL,
            FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE
        )
    ''')
    
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS login_attempts (
            email TEXT PRIMARY KEY,
            attempts INTEGER DEFAULT 0,
            last_attempt TEXT
        )
    ''')
    
    conn.commit()
    conn.close()

# Modificado para receber o 'name'
def create_user(name, email, master_hash, kdf_salt):
    conn = get_db_connection()
    cursor = conn.cursor()
    try:
        cursor.execute(
            "INSERT INTO users (name, email, master_hash, kdf_salt) VALUES (?, ?, ?, ?)",
            (name.strip(), email.strip().lower(), master_hash, kdf_salt)
        )
        conn.commit()
        return True
    except sqlite3.IntegrityError:
        return False
    finally:
        conn.close()

def get_user_by_email(email):
    conn = get_db_connection()
    cursor = conn.cursor()
    user = cursor.execute("SELECT * FROM users WHERE email = ?", (email.strip().lower(),)).fetchone()
    conn.close()
    return user

def add_credential(user_id, site, username, password, notes=""):
    conn = get_db_connection()
    cursor = conn.cursor()
    created_at = datetime.now().strftime('%Y-%m-%d')
    cursor.execute(
        "INSERT INTO credentials (user_id, site, username, password, notes, created_at) VALUES (?, ?, ?, ?, ?, ?)",
        (user_id, site, username, password, notes, created_at)
    )
    conn.commit()
    conn.close()

def get_credentials(user_id):
    conn = get_db_connection()
    cursor = conn.cursor()
    rows = cursor.execute("SELECT * FROM credentials WHERE user_id = ? ORDER BY id DESC", (user_id,)).fetchall()
    conn.close()
    return rows

def delete_credential(user_id, credential_id):
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("DELETE FROM credentials WHERE id = ? AND user_id = ?", (credential_id, user_id))
    conn.commit()
    conn.close()

def get_login_attempts(email):
    conn = get_db_connection()
    cursor = conn.cursor()
    row = cursor.execute("SELECT * FROM login_attempts WHERE email = ?", (email.strip().lower(),)).fetchone()
    conn.close()
    if row:
        return row['attempts'], row['last_attempt']
    return 0, None

def increment_attempts(email):
    conn = get_db_connection()
    cursor = conn.cursor()
    now = datetime.now().isoformat()
    formatted_email = email.strip().lower()
    cursor.execute('''
        INSERT INTO login_attempts (email, attempts, last_attempt)
        VALUES (?, 1, ?)
        ON CONFLICT(email) DO UPDATE SET
            attempts = attempts + 1,
            last_attempt = ?
    ''', (formatted_email, now, now))
    conn.commit()
    conn.close()

def reset_attempts(email):
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("DELETE FROM login_attempts WHERE email = ?", (email.strip().lower(),))
    conn.commit()
    conn.close()