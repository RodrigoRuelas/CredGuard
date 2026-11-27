import base64
from datetime import datetime, timedelta
import hashlib
import io
import json
import secrets

import bcrypt
from flask import Flask, flash, redirect, render_template, request, session, url_for
from flask_sqlalchemy import SQLAlchemy
import pyotp
import qrcode

from analyzer import evaluar_contrasena

app = Flask(__name__)
app.config['SECRET_KEY'] = 'clave_secreta_super_segura_credguard'
app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///database.db'
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False

db = SQLAlchemy(app)

# ==========================================
# MODELOS DE BASE DE DATOS (SQLite)
# ==========================================

class User(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), unique=True, nullable=False)
    password_hash = db.Column(db.String(120), nullable=False)
    failed_attempts = db.Column(db.Integer, default=0)
    lock_until = db.Column(db.DateTime, nullable=True)

    # Bloque 3: TOTP y códigos de recuperación (almacenados como hashes SHA-256 en JSON)
    totp_secret = db.Column(db.String(64), nullable=False)
    totp_enabled = db.Column(db.Boolean, default=True)
    recovery_codes_hashes = db.Column(db.Text, nullable=False, default='[]')

class AuditLog(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), nullable=False)
    action = db.Column(db.String(50), nullable=False)
    timestamp = db.Column(db.DateTime, default=datetime.utcnow)

with app.app_context():
    db.create_all()

# ==========================================
# UTILIDADES DEL BLOQUE 3 (TOTP, QR Y RECUPERACIÓN)
# ==========================================

def hash_recovery_code(code: str) -> str:
    return hashlib.sha256(code.strip().upper().encode('utf-8')).hexdigest()

def generate_recovery_codes(count: int = 6) -> list[str]:
    # Genera códigos legibles de 8 caracteres hexadecimales (ej. A1B2-C3D4)
    codes = []
    for _ in range(count):
        raw = secrets.token_hex(4).upper()
        codes.append(f"{raw[:4]}-{raw[4:]}")
    return codes

def generate_qr_base64(username: str, secret: str) -> str:
    provisioning_uri = pyotp.TOTP(secret).provisioning_uri(
        name=username,
        issuer_name='CredGuard'
    )
    qr = qrcode.QRCode(version=1, box_size=6, border=3)
    qr.add_data(provisioning_uri)
    qr.make(fit=True)
    img = qr.make_image(fill_color='black', back_color='white')

    buffer = io.BytesIO()
    img.save(buffer, format='PNG')
    return base64.b64encode(buffer.getvalue()).decode('utf-8')

# ==========================================
# RUTAS DEL BLOQUE 1 (Analizador)
# ==========================================

@app.route('/', methods=['GET', 'POST'])
def index():
    resultado = None
    password_ingresada = ""
    if request.method == 'POST':
        password_ingresada = request.form.get('password', '')
        if password_ingresada:
            resultado = evaluar_contrasena(password_ingresada)
    return render_template('index.html', resultado=resultado, password=password_ingresada)

# ==========================================
# RUTAS DEL BLOQUE 2 Y 3 (Auth, Bitácora y MFA)
# ==========================================

@app.route('/register', methods=['GET', 'POST'])
def register():
    if request.method == 'POST':
        username = request.form.get('username', '').strip()
        password = request.form.get('password', '')

        if User.query.filter_by(username=username).first():
            flash('El nombre de usuario ya está en uso.', 'danger')
            return redirect(url_for('register'))

        salt = bcrypt.gensalt()
        hashed_password = bcrypt.hashpw(password.encode('utf-8'), salt).decode('utf-8')

        # Requisito 8: Generar secreto TOTP único por usuario
        totp_secret = pyotp.random_base32()

        # Requisito 10: Generar códigos de recuperación de un solo uso
        plain_recovery_codes = generate_recovery_codes(6)
        hashed_codes = [hash_recovery_code(c) for c in plain_recovery_codes]

        nuevo_usuario = User(
            username=username,
            password_hash=hashed_password,
            totp_secret=totp_secret,
            totp_enabled=True,
            recovery_codes_hashes=json.dumps(hashed_codes)
        )
        db.session.add(nuevo_usuario)
        db.session.commit()

        # Guardamos temporalmente los códigos en plano en sesión solo para mostrarlos una vez
        session['new_recovery_codes'] = plain_recovery_codes
        session['pending_mfa_setup_user'] = username

        flash('Registro exitoso. Configura tu segundo factor (TOTP) y guarda tus códigos de recuperación.', 'success')
        return redirect(url_for('mfa_setup'))

    return render_template('register.html')

@app.route('/mfa-setup')
def mfa_setup():
    username = session.get('pending_mfa_setup_user') or session.get('user')
    if not username:
        flash('Inicia sesión o regístrate para ver la configuración MFA.', 'warning')
        return redirect(url_for('login'))

    user = User.query.filter_by(username=username).first()
    if not user:
        return redirect(url_for('login'))

    qr_b64 = generate_qr_base64(user.username, user.totp_secret)
    recovery_codes = session.pop('new_recovery_codes', None)

    return render_template(
        'mfa_setup.html',
        username=user.username,
        totp_secret=user.totp_secret,
        qr_base64=qr_b64,
        recovery_codes=recovery_codes
    )

@app.route('/login', methods=['GET', 'POST'])
def login():
    MAX_INTENTOS = 3

    if request.method == 'POST':
        username = request.form.get('username', '').strip()
        password = request.form.get('password', '')

        user = User.query.filter_by(username=username).first()

        if user:
            if user.lock_until and user.lock_until > datetime.utcnow():
                flash('Cuenta temporalmente bloqueada por múltiples intentos fallidos. Intente más tarde.', 'danger')
                return render_template('login.html')

            if bcrypt.checkpw(password.encode('utf-8'), user.password_hash.encode('utf-8')):
                user.failed_attempts = 0
                user.lock_until = None
                db.session.commit()

                if user.totp_enabled:
                    # Pasamos a validación del segundo factor antes de completar el login
                    session['mfa_pending_user'] = user.username
                    return redirect(url_for('verify_mfa'))

                log = AuditLog(username=username, action='EXITOSO')
                db.session.add(log)
                db.session.commit()

                session['user'] = username
                flash(f'¡Bienvenido, {username}!', 'success')
                return redirect(url_for('dashboard'))
            else:
                user.failed_attempts += 1
                if user.failed_attempts >= MAX_INTENTOS:
                    user.lock_until = datetime.utcnow() + timedelta(minutes=5)
                    flash('Demasiados intentos fallidos. Cuenta bloqueada temporalmente por 5 minutos.', 'danger')
                else:
                    flash(f'Contraseña incorrecta. Intentos restantes: {MAX_INTENTOS - user.failed_attempts}', 'warning')

                log = AuditLog(username=username, action='FALLIDO')
                db.session.add(log)
                db.session.commit()
        else:
            flash('El usuario no existe.', 'danger')

    return render_template('login.html')

@app.route('/verify-mfa', methods=['GET', 'POST'])
def verify_mfa():
    pending_username = session.get('mfa_pending_user')
    if not pending_username:
        return redirect(url_for('login'))

    user = User.query.filter_by(username=pending_username).first()
    if not user:
        session.pop('mfa_pending_user', None)
        return redirect(url_for('login'))

    if request.method == 'POST':
        token = request.form.get('token', '').strip()
        recovery_code = request.form.get('recovery_code', '').strip()

        totp = pyotp.TOTP(user.totp_secret)
        valid_totp = bool(token) and totp.verify(token, valid_window=1)

        valid_recovery = False
        if recovery_code:
            code_hash = hash_recovery_code(recovery_code)
            stored_hashes = json.loads(user.recovery_codes_hashes)
            if code_hash in stored_hashes:
                # Requisito 10: Código de un solo uso -> se elimina al utilizarse
                stored_hashes.remove(code_hash)
                user.recovery_codes_hashes = json.dumps(stored_hashes)
                valid_recovery = True

        if valid_totp or valid_recovery:
            session.pop('mfa_pending_user', None)
            session.pop('pending_mfa_setup_user', None)
            session['user'] = user.username

            action_label = 'EXITOSO (TOTP)' if valid_totp else 'EXITOSO (RECUPERACION)'
            log = AuditLog(username=user.username, action=action_label)
            db.session.add(log)
            db.session.commit()

            flash('Segundo factor validado correctamente.', 'success')
            return redirect(url_for('dashboard'))
        else:
            log = AuditLog(username=user.username, action='FALLIDO (MFA)')
            db.session.add(log)
            db.session.commit()
            flash('Código TOTP o código de recuperación inválido.', 'danger')

    return render_template('verify_mfa.html', username=user.username)

@app.route('/dashboard')
def dashboard():
    if 'user' not in session:
        flash('Por favor inicia sesión primero.', 'warning')
        return redirect(url_for('login'))

    user = User.query.filter_by(username=session['user']).first()
    remaining_codes = len(json.loads(user.recovery_codes_hashes)) if user else 0
    logs = AuditLog.query.order_by(AuditLog.timestamp.desc()).all()

    return render_template(
        'dashboard.html',
        logs=logs,
        username=session['user'],
        remaining_codes=remaining_codes
    )

@app.route('/logout')
def logout():
    session.pop('user', None)
    session.pop('mfa_pending_user', None)
    flash('Has cerrado sesión.', 'info')
    return redirect(url_for('login'))

if __name__ == '__main__':
    app.run(debug=True, host='0.0.0.0', port=5000)