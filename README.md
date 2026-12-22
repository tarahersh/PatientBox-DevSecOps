# PatientBox — My presentation cheat sheet

**PRIVATE PRACTICE FILE — do not submit.** Keep beside app.py in VS Code. Only test your own localhost app with invented data.

## 1. Start the app (VS Code PowerShell)

```powershell
cd "C:\Users\TOTAL TECH\Desktop\Secure soft devp-project\PatientBox"
.\venv\Scripts\Activate.ps1
cd PatientBox
python app.py
python app.py
python app.py
```

Open Chrome: `https://127.0.0.1:5000/`. Accept the self-signed certificate only for your own local app. If already in the inner folder with venv active, just run `python app.py`.

To restart after changing app.py: **Ctrl+S → Ctrl+C in server terminal → python app.py**. Open a fresh browser page after restarting.

| Username | Demo password |
|---|---|
| doctor | DoctorDemo2026! |
| sara | SaraDemo2026! |
| ali | AliDemo2026! |

## 2. CSRF — manual OFF / ON (Tampering)

In app.py set `WTF_CSRF_ENABLED=False`, save and restart. Log in as doctor, open Add record, select Sara and enter `CSRF OFF demo`. Before saving, press **F12 → Console** in Chrome.

Copy this JavaScript into the Console (NOT PowerShell):

```javascript
document.querySelectorAll('input[name="csrf_token"]').forEach(token => token.remove())
```

Confirm all tokens are removed:

```javascript
document.querySelectorAll('input[name="csrf_token"]').length
```

Expected: `0`. Click Save. OFF: **302**, record created.

Now set `WTF_CSRF_ENABLED=True`, save and restart. Open a fresh Add record page. Enter `CSRF blocked test`, repeat both Console commands and submit. ON: **400**, record rejected. Check dashboard to confirm no new blocked-test record. Submit a normal record with its token intact: **302** expected.

Say: Flask-WTF checks a session-linked token. Without protection a tokenless request succeeds; with protection it is rejected. This simulates a forged request, not a complete cross-site attack. It cannot stop XSS or stolen valid tokens.

```powershell
python -m pytest -v -k csrf
```

## 3. Show password hashes and encrypted diagnoses

Use a second activated PowerShell terminal in the folder containing app.py and patientbox.db. These commands are read-only and show prefixes, not keys.

Check the folder:

```powershell
Get-Location
Get-Item app.py, patientbox.db
```

**Password hashes:**

```powershell
python -c "import sqlite3; db=sqlite3.connect('file:patientbox.db?mode=ro', uri=True); print(db.execute('SELECT username, substr(password_hash,1,45) FROM users').fetchall()); db.close()"
```

Expected: `scrypt:...` instead of plaintext passwords. Show `generate_password_hash` in init_db.py and `check_password_hash` in app.py.

**Encrypted diagnoses:**

```powershell
python -c "import sqlite3; db=sqlite3.connect('file:patientbox.db?mode=ro', uri=True); print(db.execute('SELECT id, substr(diagnosis,1,30) FROM records').fetchall()); db.close()"
```

Expected: `gAAAA...` ciphertext. Show readable diagnosis on doctor dashboard, then search `box.encrypt` and `box.decrypt` in app.py.

Say: Python hashes passwords and encrypts diagnoses. SQLite only stores the results. Hashing is one-way; encryption is reversible with the correct key. Never show actual .env keys. Prefixes are visual evidence; the test checks actual storage and retrieval.

```powershell
python -m pytest -v -k validation_and_encryption
```

## 4. Clickjacking — manual OFF / ON (Tampering)

Set `FRAME_PROTECTION=False`, save and restart. Open PatientBox directly in Chrome first. Right-click demo/frame.html in VS Code → Reveal in File Explorer → double-click file. OFF: PatientBox visible inside frame.

Set `FRAME_PROTECTION=True`, save and restart. Open normal site first (accept local certificate again if needed), refresh frame page. ON: frame blocked. F12 → Console shows refusal because X-Frame-Options is DENY.

Optional header check in PowerShell:

```powershell
curl.exe -k -I https://127.0.0.1:5000/
python -m pytest -v -k framing_header
```

Say: the browser blocks framing because of X-Frame-Options: DENY. It does not stop phishing or XSS. The local iframe shows the framing vulnerability, not a complete deceptive click attack.

## 5. Rate limiting — manual OFF / ON (Spoofing / DoS)

Set `RATELIMIT_ENABLED=False`, save and restart. Log out if needed. Submit `sara` / `wrongpassword` six times within one minute, opening a fresh login form after each error. OFF: sixth returns 401.

Set `RATELIMIT_ENABLED=True`, save and restart. Repeat six submissions within one minute. ON: sixth returns 429. Show terminal. Wait for the limit window or restart before legitimate login.

```powershell
python -m pytest -v -k rate_limit
```

Say: five POST login requests per minute per IP. Different IPs may bypass it; shared IPs may be affected. Manual 429 still needs confirmation; automated paired tests previously passed.

## 6. Other quick demonstrations

- Doctor creates a record; Sara logs in and sees only her records.
- While Sara is logged in, open `https://127.0.0.1:5000/doctor` → 403.
- Open `https://127.0.0.1:5000/records?patient_id=3` as Sara → still Sara's records.
- Log out, open `/records` → 401.
- Show recent safe logs (PowerShell):

```powershell
Get-Content security.log -Tail 10
```

## 7. All tests and final settings

```powershell
python -m pytest -v
```

Previous result: 9 passed. Rerun to verify current code. Tests use temporary databases.

Restore in app.py (save and restart):

```python
WTF_CSRF_ENABLED=True, FRAME_PROTECTION=True, RATELIMIT_ENABLED=True
```

Keep DEBUG=False. Do not regenerate keys or reset the database for the demo.

## 8. If I forget what to say

- DFD: browser sends credentials/forms; Flask returns HTML/session cookie. TB1 = browser/server (untrusted input). TB2 = application/storage (logical boundary). .env supplies keys; security.log records events; SQL parameters go to SQLite; selected rows come back.
- STRIDE: Spoofing, Tampering, Repudiation, Information disclosure, Denial of service, Elevation of privilege. Risk = likelihood × impact.
- Five questions for every new concept: threat, how, where, test OFF/ON, limitation.
- HTTP: 200 success; 302 redirect; 400 invalid request; 401 not authenticated/wrong password; 403 forbidden; 429 too many requests.
- Live change practice: change `5 per minute` to `3 per minute` in login decorator; fourth request blocked. Restore five afterward (existing tests expect five).
- Marks: live demo 4, questions/live change 3, concepts 2, design 1 (presentation). Both partners must understand everything.

**Evidence reminder:** browser CSRF 400 was observed; check blocked record absent and valid-token success. Browser framing OFF/ON was observed. Do not claim unverified results. Rate limiting was suggested in the brief but briefly mentioned in Week 6; confirm eligibility if asked.
