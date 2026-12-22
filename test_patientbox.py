import os
import re
import pytest
from cryptography.fernet import Fernet
# Test-only keys; no real .env needed.
os.environ.setdefault('SECRET_KEY', 'temporary-test-only-key')
os.environ['DATA_KEY'] = Fernet.generate_key().decode()
from app import app, query, limiter
from init_db import init_db
DEFAULT_CONFIG = app.config.copy()


def test_secure_defaults():
    assert DEFAULT_CONFIG['WTF_CSRF_ENABLED'] is True
    assert DEFAULT_CONFIG['FRAME_PROTECTION'] is True
    assert DEFAULT_CONFIG['RATELIMIT_ENABLED'] is True
    assert DEFAULT_CONFIG['SESSION_COOKIE_SECURE'] is True
    assert DEFAULT_CONFIG['SESSION_COOKIE_HTTPONLY'] is True
    assert DEFAULT_CONFIG['SESSION_COOKIE_SAMESITE'] == 'Lax'
    assert DEFAULT_CONFIG['DEBUG'] is False


BASE = 'https://localhost'
@pytest.fixture
def client(tmp_path):
    app.config.update(TESTING=True, DATABASE=str(tmp_path / 'test.db'),
                      WTF_CSRF_ENABLED=True, FRAME_PROTECTION=True, RATELIMIT_ENABLED=True)
    limiter.reset()
    init_db()
    with app.test_client() as c:
        yield c

def get(c, path):
    return c.get(path, base_url=BASE)

def token(c, path):
    return re.search(rb'name="csrf_token" value="([^"]+)"', get(c, path).data).group(1).decode()

def post(c, path, data):
    return c.post(path, data=data, base_url=BASE, headers={'Referer': BASE + path})

def login(c, name='doctor', password='DoctorDemo2026!'):
    return post(c, '/login', dict(username=name, password=password, csrf_token=token(c, '/login')))

@pytest.mark.parametrize('enabled,expected', [(False,302),(True,400)])
def test_csrf(client, enabled, expected):
    assert login(client).status_code == 302
    app.config['WTF_CSRF_ENABLED'] = enabled
    before = len(query('SELECT id FROM records'))
    result = post(client, '/add_record', {'patient_id':'2','diagnosis':'Forged demo'})
    assert result.status_code == expected
    assert len(query('SELECT id FROM records')) == before + (not enabled)
    if enabled:
        assert post(client, '/add_record', {'patient_id':'2','diagnosis':'Normal demo','csrf_token':token(client,'/add_record')}).status_code == 302

@pytest.mark.parametrize('enabled', [False,True])
def test_framing_header(client, enabled):
    app.config['FRAME_PROTECTION'] = enabled
    response = get(client, '/')
    assert response.status_code == 200
    assert response.headers.get('X-Frame-Options') == ('DENY' if enabled else None)

@pytest.mark.parametrize('enabled,expected', [(False,401),(True,429)])
def test_rate_limit(client, enabled, expected):
    app.config['RATELIMIT_ENABLED'] = enabled
    for i in range(5):
        assert login(client, 'doctor', 'wrong').status_code == 401
    assert login(client, 'doctor', 'wrong').status_code == expected
    limiter.reset()
    assert login(client).status_code == 302

def test_ownership_and_role(client):
    assert login(client,'sara','SaraDemo2026!').status_code == 302
    response = get(client,'/records?patient_id=3')
    assert b'Invented Sara diagnosis' in response.data
    assert b'Invented Ali diagnosis' not in response.data
    assert get(client,'/doctor').status_code == 403
    assert get(client,'/add_record').status_code == 403
    assert post(client,'/add_record',dict(patient_id='2',diagnosis='Forbidden',csrf_token=token(client,'/records'))).status_code == 403

def test_validation_and_encryption(client):
    assert login(client).status_code == 302
    for patient_id, diagnosis in [('2 OR 1=1','Demo'),('1','Demo'),('2','<script>')]:
        assert post(client,'/add_record',dict(patient_id=patient_id,diagnosis=diagnosis,csrf_token=token(client,'/add_record'))).status_code == 400
    assert post(client,'/add_record',dict(patient_id='2',diagnosis='Private demo',csrf_token=token(client,'/add_record'))).status_code == 302
    stored = query('SELECT diagnosis FROM records ORDER BY id DESC')[0]['diagnosis']
    assert stored.startswith('gAAAA') and 'Private demo' not in stored
    assert b'Private demo' in get(client,'/doctor').data
    assert query('SELECT password_hash FROM users WHERE id = ?', (1,))[0]['password_hash'] != 'DoctorDemo2026!'

def test_session_logout(client):
    assert get(client,'/records').status_code == 401
    response = login(client)
    cookie = response.headers['Set-Cookie']
    assert all(flag in cookie for flag in ['Secure','HttpOnly','SameSite=Lax'])
    assert post(client,'/logout',{'csrf_token':token(client,'/doctor')}).status_code == 302
    assert get(client,'/doctor').status_code == 401
