import sqlite3
from werkzeug.security import generate_password_hash
from app import app, box

# Invented accounts only. Running again keeps existing records.
def init_db():
    with sqlite3.connect(app.config['DATABASE']) as db:
        db.execute('PRAGMA foreign_keys = ON')
        db.execute('CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY, username TEXT UNIQUE NOT NULL, password_hash TEXT NOT NULL, role TEXT NOT NULL)')
        db.execute('CREATE TABLE IF NOT EXISTS records (id INTEGER PRIMARY KEY, patient_id INTEGER NOT NULL REFERENCES users(id), doctor_id INTEGER NOT NULL REFERENCES users(id), diagnosis TEXT NOT NULL)')
        for user_id, name, password, role in [(1, 'doctor', 'DoctorDemo2026!', 'doctor'), (2, 'sara', 'SaraDemo2026!', 'patient'), (3, 'ali', 'AliDemo2026!', 'patient')]:
            db.execute('INSERT OR IGNORE INTO users VALUES (?, ?, ?, ?)', (user_id, name, generate_password_hash(password), role))
        for record_id, patient_id, diagnosis in [(1, 2, 'Invented Sara diagnosis'), (2, 3, 'Invented Ali diagnosis')]:
            db.execute('INSERT OR IGNORE INTO records VALUES (?, ?, ?, ?)', (record_id, patient_id, 1, box.encrypt(diagnosis.encode()).decode()))
    db.close()

if __name__ == '__main__':
    init_db()
    print('Invented database ready.')
