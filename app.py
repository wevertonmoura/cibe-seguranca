import os
import base64
from functools import wraps
from flask import (
    Flask, render_template, request, redirect,
    url_for, session, flash, jsonify
)
from dotenv import load_dotenv
from datetime import datetime

from crypto_engine import (
    hash_master_password, verify_master_password,
    derive_key, encrypt_credential, decrypt_credential,
    generate_strong_password,
)
from database import (
    init_db, create_user, get_user_by_email,
    add_credential, get_credentials, delete_credential,
    get_login_attempts, increment_attempts, reset_attempts,
    get_db_connection
)
from alerts import send_alert

load_dotenv()

app = Flask(__name__)
app.secret_key = os.environ.get("FLASK_SECRET_KEY") or os.urandom(32)
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"

MAX_ATTEMPTS = 5
LOCKOUT_SECS = 300

with app.app_context():
    init_db()

def login_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if "authenticated" not in session or "user_id" not in session:
            flash("Você precisa fazer login.", "warning")
            return redirect(url_for("login"))
        return f(*args, **kwargs)
    return decorated

def get_session_key() -> bytes:
    return base64.b64decode(session["aes_key"])

def get_credential_by_id(user_id, cred_id):
    conn = get_db_connection()
    cursor = conn.cursor()
    row = cursor.execute("SELECT * FROM credentials WHERE id = ? AND user_id = ?", (cred_id, user_id)).fetchone()
    conn.close()
    return row

def update_credential_db(user_id, cred_id, site, username, password_enc, notes_enc):
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute(
        "UPDATE credentials SET site=?, username=?, password=?, notes=? WHERE id=? AND user_id=?",
        (site, username, password_enc, notes_enc, cred_id, user_id)
    )
    conn.commit()
    conn.close()

@app.route("/setup", methods=["GET", "POST"])
def setup():
    if request.method == "POST":
        # Captura o nome e já deixa a primeira letra maiúscula com o .title()
        name = request.form.get("name", "").strip().title()
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        confirm = request.form.get("confirm", "")

        if not name:
            flash("O Nome é obrigatório.", "danger")
            return render_template("setup.html")
        if not email:
            flash("O E-mail é obrigatório.", "danger")
            return render_template("setup.html")
        if len(password) < 12:
            flash("A master password deve ter pelo menos 12 caracteres.", "danger")
            return render_template("setup.html")
        if password != confirm:
            flash("As senhas não coincidem.", "danger")
            return render_template("setup.html")

        master_hash = hash_master_password(password)
        salt = base64.b64encode(os.urandom(16)).decode('utf-8')
        
        # Passa o 'name' para o banco de dados
        if create_user(name, email, master_hash, salt):
            flash(f"Conta para {name} criada com sucesso! Faça login.", "success")
            return redirect(url_for("login"))
        else:
            flash("Este e-mail já está cadastrado.", "danger")

    return render_template("setup.html")

@app.route("/", methods=["GET", "POST"])
@app.route("/login", methods=["GET", "POST"])
def login():
    if "authenticated" in session:
        return redirect(url_for("vault"))

    if request.method == "POST":
        ip = request.remote_addr
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")

        if not email:
            flash("Preencha o e-mail.", "danger")
            return render_template("login.html", locked=False)

        attempts, last_attempt = get_login_attempts(email)
        
        if attempts >= MAX_ATTEMPTS:
            last_time = datetime.fromisoformat(last_attempt)
            if (datetime.now() - last_time).total_seconds() < LOCKOUT_SECS:
                send_alert("BRUTE_FORCE", f"IP: {ip} — Conta: {email} bloqueada")
                flash(f"Conta bloqueada. Aguarde {LOCKOUT_SECS//60} minutos.", "danger")
                return render_template("login.html", locked=True)
            else:
                reset_attempts(email)

        user = get_user_by_email(email)
        if user and verify_master_password(user['master_hash'], password):
            try:
                salt_bytes = base64.b64decode(user['kdf_salt'])
            except:
                salt_bytes = user['kdf_salt'].encode()
                
            aes_key = derive_key(password, salt_bytes)
            
            session["authenticated"] = True
            session["user_id"] = user["id"]
            session["email"] = user["email"]
            session["user_name"] = user["name"] # Salva o nome na RAM da sessão
            session["aes_key"] = base64.b64encode(aes_key).decode()
            
            reset_attempts(email)
            send_alert("LOGIN_SUCCESS", f"User: {email} | IP: {ip}")
            return redirect(url_for("vault"))
        else:
            increment_attempts(email)
            attempts_now = attempts + 1
            remaining = MAX_ATTEMPTS - attempts_now
            send_alert("LOGIN_FAILURE", f"User: {email} | IP: {ip} | Restantes: {max(remaining,0)}")
            flash(f"Credenciais incorretas. Tentativas restantes: {max(remaining, 0)}", "danger")

    return render_template("login.html", locked=False)

@app.route("/logout")
def logout():
    session.clear()
    flash("Sessão encerrada.", "info")
    return redirect(url_for("login"))

@app.route("/vault")
@login_required
def vault():
    key = get_session_key()
    user_id = session["user_id"]
    rows = get_credentials(user_id)
    creds = []
    for r in rows:
        try:
            pwd_plain = decrypt_credential(r["password"], key)
            note_plain = decrypt_credential(r["notes"], key) if r["notes"] else ""
        except Exception:
            pwd_plain = "[erro ao decifrar]"
            note_plain = ""
        creds.append({
            "id": r["id"],
            "site": r["site"],
            "username": r["username"],
            "password": pwd_plain,
            "notes": note_plain,
            "created_at": r["created_at"][:10],
        })
    return render_template("vault.html", credentials=creds)

@app.route("/credential/add", methods=["GET", "POST"])
@login_required
def add():
    if request.method == "POST":
        key = get_session_key()
        user_id = session["user_id"]
        site = request.form.get("site", "").strip()
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        notes = request.form.get("notes", "").strip()

        if not site or not username or not password:
            flash("Site, usuário e senha são obrigatórios.", "danger")
            return render_template("credential_form.html", action="add", cred=None)

        password_enc = encrypt_credential(password, key)
        notes_enc = encrypt_credential(notes, key) if notes else ""
        add_credential(user_id, site, username, password_enc, notes_enc)
        
        send_alert("CREDENTIAL_ADD", f"User: {session['email']} | Site: {site}")
        flash(f"Credencial para '{site}' adicionada.", "success")
        return redirect(url_for("vault"))

    return render_template("credential_form.html", action="add", cred=None)

@app.route("/credential/edit/<int:cred_id>", methods=["GET", "POST"])
@login_required
def edit(cred_id):
    key = get_session_key()
    user_id = session["user_id"]
    row = get_credential_by_id(user_id, cred_id)
    
    if not row:
        flash("Credencial não encontrada.", "danger")
        return redirect(url_for("vault"))

    if request.method == "POST":
        site = request.form.get("site", "").strip()
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        notes = request.form.get("notes", "").strip()

        password_enc = encrypt_credential(password, key)
        notes_enc = encrypt_credential(notes, key) if notes else ""
        
        update_credential_db(user_id, cred_id, site, username, password_enc, notes_enc)
        flash(f"Credencial para '{site}' atualizada.", "success")
        return redirect(url_for("vault"))

    cred = {
        "id": row["id"],
        "site": row["site"],
        "username": row["username"],
        "password": decrypt_credential(row["password"], key),
        "notes": decrypt_credential(row["notes"], key) if row["notes"] else "",
    }
    return render_template("credential_form.html", action="edit", cred=cred)

@app.route("/credential/delete/<int:cred_id>", methods=["POST"])
@login_required
def delete(cred_id):
    user_id = session["user_id"]
    row = get_credential_by_id(user_id, cred_id)
    if row:
        delete_credential(user_id, cred_id)
        send_alert("CREDENTIAL_DEL", f"User: {session['email']} | Site: {row['site']}")
        flash(f"Credencial '{row['site']}' removida.", "info")
    return redirect(url_for("vault"))

@app.route("/api/generate-password")
@login_required
def api_generate_password():
    length = int(request.args.get("length", 20))
    length = max(12, min(length, 64))
    return jsonify({"password": generate_strong_password(length)})

@app.route("/history")
@login_required
def history():
    flash("Histórico desativado por privacidade na versão Multi-usuário.", "info")
    return redirect(url_for("vault"))

@app.route("/settings")
@login_required
def settings():
    telegram_ok = bool(os.getenv("TELEGRAM_BOT_TOKEN"))
    discord_ok = bool(os.getenv("DISCORD_WEBHOOK_URL"))
    return render_template("settings.html", telegram=telegram_ok, discord=discord_ok)

if __name__ == "__main__":
    app.run(debug=True, host="0.0.0.0", port=5000)