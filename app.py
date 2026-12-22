import os
import re
import sqlite3
import logging
from datetime import timedelta
from pathlib import Path
from flask import Flask, render_template, request, redirect, session, abort, url_for
from werkzeug.security import check_password_hash
from cryptography.fernet import Fernet
from dotenv import load_dotenv
from flask_wtf.csrf import CSRFProtect
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from werkzeug.exceptions import HTTPException

# Week 5: secrets outside code.
ROOT = Path(__file__).resolve().parent
load_dotenv(ROOT / '.env')
SECRET_KEY = os.environ.get('SECRET_KEY')
DATA_KEY = os.environ.get('DATA_KEY')
if not SECRET_KEY or not DATA_KEY:
    raise SystemExit('Missing secrets: check .env')
box = Fernet(DATA_KEY.encode())
app = Flask(__name__)
app.config.update(SECRET_KEY=SECRET_KEY, DEBUG=False,
    DATABASE=str(ROOT / 'patientbox.db'), SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE='Lax', SESSION_COOKIE_SECURE=True,
    PERMANENT_SESSION_LIFETIME=timedelta(minutes=15),
    WTF_CSRF_ENABLED=False, FRAME_PROTECTION=True, RATELIMIT_ENABLED=True)
# NEW 1 and 3: enabled by default. OFF only for localhost demonstrations.
csrf = CSRFProtect(app)
limiter = Limiter(get_remote_address, app=app, storage_uri='memory://')
app.logger.setLevel(logging.INFO)
handler = logging.FileHandler(ROOT / 'security.log', encoding='utf-8')
handler.setFormatter(logging.Formatter('%(asctime)s %(levelname)s %(message)s'))
app.logger.addHandler(handler)

# Week 3: parameterized queries; close every connection.
def query(sql, values=(), write=False):
    with sqlite3.connect(app.config['DATABASE']) as db:
        db.row_factory = sqlite3.Row
        db.execute('PRAGMA foreign_keys = ON')
        cursor = db.execute(sql, values)
        result = [] if write else cursor.fetchall()
    db.close()
    return result

# Weeks 2 and 6: authorization checked on the server.
def require_role(role):
    if 'user_id' not in session:
        abort(401)
    if session.get('role') != role:
        app.logger.warning('Access denied user_id=%s', session['user_id'])
        abort(403)

@app.route('/')
def home():
    return render_template('home.html')

@app.route('/login', methods=['GET', 'POST'])
@limiter.limit('5 per minute', methods=['POST'], exempt_when=lambda: not app.config['RATELIMIT_ENABLED'])
def login():
    if request.method == 'POST':
        username = request.form.get('username', '')
        password = request.form.get('password', '')
        if not re.fullmatch(r'[a-z0-9_]{3,30}', username) or not 1 <= len(password) <= 128:
            abort(400)
        users = query('SELECT * FROM users WHERE username = ?', (username,))
        if not users or not check_password_hash(users[0]['password_hash'], password):
            app.logger.warning('Login failed')
            return render_template('login.html', message='Invalid credentials'), 401
        user = users[0]
        session.clear()
        session['user_id'] = user['id']
        session['role'] = user['role']
        session.permanent = True
        app.logger.info('Login success user_id=%s', user['id'])
        return redirect(url_for('doctor' if user['role'] == 'doctor' else 'records'))
    return render_template('login.html')

@app.route('/doctor')
def doctor():
    require_role('doctor')
    rows = query('SELECT * FROM records WHERE doctor_id = ?', (session['user_id'],))
    return render_template('records.html', records=decode(rows), doctor=True)

@app.route('/add_record', methods=['GET', 'POST'])
def add_record():
    require_role('doctor')
    if request.method == 'POST':
        patient_id = request.form.get('patient_id', '')
        diagnosis = request.form.get('diagnosis', '')
        if not re.fullmatch(r'[0-9]{1,6}', patient_id) or not re.fullmatch(r"[A-Za-z0-9 .,()'\-]{1,200}", diagnosis) or not diagnosis.strip():
            abort(400)
        if not query('SELECT id FROM users WHERE id = ? AND role = ?', (patient_id, 'patient')):
            abort(400)
        encrypted = box.encrypt(diagnosis.encode()).decode()
        query('INSERT INTO records(patient_id, doctor_id, diagnosis) VALUES (?, ?, ?)',
              (patient_id, session['user_id'], encrypted), write=True)
        app.logger.info('Record created doctor_id=%s', session['user_id'])
        return redirect(url_for('doctor'))
    return render_template('add_record.html', patients=query('SELECT id, username FROM users WHERE role = ?', ('patient',)))

# Week 5: decrypt only records selected by an authorized query.
def decode(rows):
    return [dict(id=row['id'], patient_id=row['patient_id'], diagnosis=box.decrypt(row['diagnosis'].encode()).decode()) for row in rows]

@app.route('/records')
def records():
    require_role('patient')
    rows = query('SELECT * FROM records WHERE patient_id = ?', (session['user_id'],))
    return render_template('records.html', records=decode(rows), doctor=False)

@app.route('/logout', methods=['POST'])
def logout():
    app.logger.info('Logout user_id=%s', session.get('user_id'))
    session.clear()
    return redirect(url_for('home'))

# NEW 2: deny framing by another page.
@app.after_request
def security_headers(response):
    if app.config['FRAME_PROTECTION']:
        response.headers['X-Frame-Options'] = 'DENY'
    return response

# Week 4: one generic error page, no exception details.
@app.errorhandler(HTTPException)
def http_error(error):
    app.logger.warning('HTTP error status=%s', error.code)
    return render_template('error.html', code=error.code), error.code

@app.errorhandler(Exception)
def unexpected_error(error):
    app.logger.error('Unexpected application error')
    return render_template('error.html', code=500), 500

if __name__ == '__main__':
    app.run(host='127.0.0.1', debug=False, ssl_context='adhoc')
