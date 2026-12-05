import base64
from datetime import datetime, timedelta
from functools import wraps
import hashlib
import io
import json
import secrets

import bcrypt
from flask import (
    Flask, flash, make_response, redirect, render_template,
    request, session, url_for
)
from flask_sqlalchemy import SQLAlchemy
from fpdf import FPDF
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

    # Bloque 3: TOTP y códigos de recuperación
    totp_secret = db.Column(db.String(64), nullable=False)
    totp_enabled = db.Column(db.Boolean, default=True)
    recovery_codes_hashes = db.Column(db.Text, nullable=False, default='[]')

class AuditLog(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), db.ForeignKey('user.username'), nullable=False)
    action = db.Column(db.String(50), nullable=False)
    timestamp = db.Column(db.DateTime, default=datetime.utcnow)

class PasswordEvaluation(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), db.ForeignKey('user.username'), nullable=True)
    evaluated_password = db.Column(db.String(255), nullable=False)
    score = db.Column(db.Integer, nullable=False)
    level = db.Column(db.String(30), nullable=False)
    time_to_crack = db.Column(db.String(80), nullable=False)
    reasons_json = db.Column(db.Text, nullable=False, default='[]')
    created_at = db.Column(db.DateTime, default=datetime.utcnow)

with app.app_context():
    db.create_all()

# ==========================================
# DECORADOR DE AUTENTICACIÓN
# ==========================================

def login_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if 'user' not in session:
            flash('Debes iniciar sesión para acceder a esta sección.', 'warning')
            return redirect(url_for('login'))
        return f(*args, **kwargs)
    return decorated_function

# ==========================================
# UTILIDADES DEL BLOQUE 3 Y 4
# ==========================================

def hash_recovery_code(code: str) -> str:
    return hashlib.sha256(code.strip().upper().encode('utf-8')).hexdigest()

def generate_recovery_codes(count: int = 6) -> list[str]:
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

def build_evaluation_pdf(eval_record: PasswordEvaluation) -> bytes:
    # Requisito 14: Generar informe en PDF con resultado y recomendaciones
    pdf = FPDF()
    pdf.add_page()
    pdf.set_auto_page_break(auto=True, margin=15)

    def clean_latin1(text: str) -> str:
        return str(text or "").encode("latin-1", errors="replace").decode("latin-1")

    pdf.set_font("Helvetica", "B", 18)
    pdf.cell(0, 12, "CredGuard - Informe de Analisis de Credencial", new_x="LMARGIN", new_y="NEXT")

    pdf.set_font("Helvetica", "", 10)
    pdf.set_text_color(100, 100, 100)
    fecha_str = eval_record.created_at.strftime("%Y-%m-%d %H:%M:%S") if eval_record.created_at else "N/A"
    pdf.cell(0, 8, f"Fecha de emision (UTC): {fecha_str}", new_x="LMARGIN", new_y="NEXT")
    pdf.cell(0, 8, f"Usuario: {clean_latin1(eval_record.username or 'Invitado')}", new_x="LMARGIN", new_y="NEXT")
    pdf.ln(5)

    pdf.set_text_color(0, 0, 0)
    pdf.set_font("Helvetica", "B", 13)
    pdf.cell(0, 10, "Resumen de Evaluacion", new_x="LMARGIN", new_y="NEXT")

    pdf.set_font("Helvetica", "", 11)
    pdf.cell(0, 8, f"Puntaje: {eval_record.score} / 100", new_x="LMARGIN", new_y="NEXT")
    pdf.cell(0, 8, f"Nivel cualitativo: {clean_latin1(eval_record.level)}", new_x="LMARGIN", new_y="NEXT")
    pdf.cell(
        0,
        8,
        f"Tiempo estimado de ruptura por fuerza bruta: {clean_latin1(eval_record.time_to_crack)}",
        new_x="LMARGIN",
        new_y="NEXT",
    )
    pdf.ln(5)

    pdf.set_font("Helvetica", "B", 13)
    pdf.cell(0, 10, "Observaciones y Recomendaciones", new_x="LMARGIN", new_y="NEXT")

    pdf.set_font("Helvetica", "", 11)
    try:
        reasons = json.loads(eval_record.reasons_json or "[]")
    except (TypeError, ValueError):
        reasons = []

    if reasons:
        for r in reasons:
            safe_text = clean_latin1(r)
            pdf.set_x(pdf.l_margin)
            pdf.multi_cell(pdf.epw, 7, f"- {safe_text}", new_x="LMARGIN", new_y="NEXT")
    else:
        pdf.set_x(pdf.l_margin)
        pdf.multi_cell(pdf.epw, 7, "- Sin observaciones adicionales.", new_x="LMARGIN", new_y="NEXT")

    output = pdf.output()
    return bytes(output) if isinstance(output, (bytes, bytearray)) else output.encode("latin-1")

# ==========================================
# RUTAS DEL BLOQUE 1 Y 4 (Analizador, PDF y Educativa)
# ==========================================

@app.route('/')
def index():
    if 'user' not in session:
        return redirect(url_for('login'))
    return redirect(url_for('analyzer_view'))

@app.route('/analyzer', methods=['GET', 'POST'])
@login_required
def analyzer_view():
    resultado = None
    password_ingresada = ""
    evaluation_id = None

    if request.method == 'POST':
        password_ingresada = request.form.get('password', '')
        if password_ingresada:
            resultado = evaluar_contrasena(password_ingresada)
            record = PasswordEvaluation(
                username=session.get('user'),
                evaluated_password=password_ingresada,
                score=resultado['score'],
                level=resultado['level'],
                time_to_crack=resultado['time_to_crack'],
                reasons_json=json.dumps(resultado['reasons'])
            )
            db.session.add(record)
            db.session.commit()
            evaluation_id = record.id

    return render_template(
        'analyzer.html',
        resultado=resultado,
        password=password_ingresada,
        evaluation_id=evaluation_id,
        username=session.get('user')
    )

@app.route('/report/<int:eval_id>/pdf')
@login_required
def download_report_pdf(eval_id):
    record = PasswordEvaluation.query.get_or_404(eval_id)
    pdf_bytes = build_evaluation_pdf(record)
    response = make_response(pdf_bytes)
    response.headers['Content-Type'] = 'application/pdf'
    response.headers['Content-Disposition'] = f'attachment; filename=credguard_informe_{eval_id}.pdf'
    return response

@app.route('/educacion')
@login_required
def educational():
    # Requisito 15: Codificación vs Hashing vs Cifrado
    return render_template('educational.html')

# ==========================================
# RUTAS DEL BLOQUE 2 Y 3 (Auth, Bitácora, MFA y Estadísticas)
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
        totp_secret = pyotp.random_base32()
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
@login_required
def dashboard():
    user = User.query.filter_by(username=session['user']).first()
    remaining_codes = len(json.loads(user.recovery_codes_hashes)) if user else 0
    logs = AuditLog.query.order_by(AuditLog.timestamp.desc()).all()

    # Requisito 13: Distribución de contraseñas evaluadas por nivel de fortaleza
    levels_order = ["Muy débil", "Débil", "Aceptable", "Fuerte", "Muy fuerte"]
    distribution = {lvl: 0 for lvl in levels_order}
    evaluations = PasswordEvaluation.query.order_by(PasswordEvaluation.created_at.desc()).all()

    for ev in evaluations:
        if ev.level in distribution:
            distribution[ev.level] += 1

    total_evaluations = len(evaluations)

    return render_template(
        'dashboard.html',
        logs=logs,
        username=session['user'],
        remaining_codes=remaining_codes,
        distribution=distribution,
        total_evaluations=total_evaluations,
        historial=evaluations,
        recent_evaluations=evaluations[:10]
    )

@app.route('/logout')
def logout():
    session.pop('user', None)
    session.pop('mfa_pending_user', None)
    flash('Has cerrado sesión.', 'info')
    return redirect(url_for('login'))

if __name__ == '__main__':
    app.run(debug=True, host='0.0.0.0', port=5000)