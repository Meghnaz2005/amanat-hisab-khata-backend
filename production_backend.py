from fastapi import FastAPI, Request, HTTPException
from fastapi.responses import JSONResponse
from pydantic import BaseModel, EmailStr
from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
import sqlite3, secrets, hashlib, os, time, json, base64, hmac
from pathlib import Path

APP=FastAPI(title='Amar Hisab Khata Production Backend', version='1.0')
DB_PATH=Path(os.getenv('AHK_DB','ahk_production.sqlite3'))
MASTER_KEY_B64=os.getenv('AHK_MASTER_KEY')
ph=PasswordHasher(time_cost=3,memory_cost=65536,parallelism=2)
RATE={}
SESSION_TTL=7*24*3600
MAX_PAYLOAD=5*1024*1024

def db():
    c=sqlite3.connect(DB_PATH)
    c.row_factory=sqlite3.Row
    c.execute('PRAGMA foreign_keys=ON')
    c.execute('PRAGMA journal_mode=WAL')
    c.execute('PRAGMA synchronous=FULL')
    return c

def init_db():
    c=db()
    c.executescript('''
    CREATE TABLE IF NOT EXISTS users(id TEXT PRIMARY KEY,email TEXT UNIQUE NOT NULL,password_hash TEXT NOT NULL,created_at INTEGER NOT NULL);
    CREATE TABLE IF NOT EXISTS sessions(token_hash TEXT PRIMARY KEY,user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,expires_at INTEGER NOT NULL,created_at INTEGER NOT NULL);
    CREATE TABLE IF NOT EXISTS vaults(user_id TEXT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,payload BLOB NOT NULL,updated_at INTEGER NOT NULL);
    CREATE TABLE IF NOT EXISTS google_connections(user_id TEXT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,encrypted_refresh_token BLOB NOT NULL,spreadsheet_id TEXT NOT NULL,updated_at INTEGER NOT NULL);
    CREATE TABLE IF NOT EXISTS audit_events(id INTEGER PRIMARY KEY AUTOINCREMENT,user_id TEXT,event TEXT,created_at INTEGER NOT NULL);
    CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(user_id);
    '''); c.commit(); c.close()

def master_key():
    if not MASTER_KEY_B64: raise RuntimeError('AHK_MASTER_KEY is required')
    k=base64.urlsafe_b64decode(MASTER_KEY_B64+'===')
    if len(k)!=32: raise RuntimeError('AHK_MASTER_KEY must decode to 32 bytes')
    return k

def seal(b:bytes)->bytes:
    n=secrets.token_bytes(12); return n+AESGCM(master_key()).encrypt(n,b,b'ahk-google-token')
def unseal(b:bytes)->bytes:
    return AESGCM(master_key()).decrypt(b[:12],b[12:],b'ahk-google-token')
def tok(): return secrets.token_urlsafe(48)
def th(t): return hashlib.sha256(t.encode()).hexdigest()
def rate(ip,kind,limit,window=60):
    now=time.time(); k=(ip,kind); a=RATE.get(k,[]); a=[x for x in a if now-x<window];
    if len(a)>=limit: return False
    a.append(now); RATE[k]=a; return True

def auth(req:Request):
    h=req.headers.get('authorization','')
    if not h.startswith('Bearer '): raise HTTPException(401,'unauthorized')
    t=h[7:]; c=db(); r=c.execute('SELECT user_id,expires_at FROM sessions WHERE token_hash=?',(th(t),)).fetchone()
    if not r or r['expires_at']<int(time.time()):
        if r: c.execute('DELETE FROM sessions WHERE token_hash=?',(th(t),)); c.commit()
        c.close(); raise HTTPException(401,'unauthorized')
    c.close(); return r['user_id'],t

class Cred(BaseModel): email: EmailStr; password:str
class VaultBody(BaseModel): ciphertext:str

@APP.on_event('startup')
def startup(): init_db()

@APP.post('/auth/register')
def register(x:Cred,request:Request):
    if not rate(request.client.host,'register',5): raise HTTPException(429,'too many attempts')
    if len(x.password)<12: raise HTTPException(400,'password must be at least 12 characters')
    uid='U-'+secrets.token_hex(16); now=int(time.time()); c=db()
    try:
        c.execute('INSERT INTO users VALUES(?,?,?,?)',(uid,x.email.lower(),ph.hash(x.password),now)); c.execute('INSERT INTO vaults VALUES(?,?,?)',(uid,b'{}',now)); c.commit()
    except sqlite3.IntegrityError: c.rollback(); raise HTTPException(409,'account exists')
    finally: c.close()
    return {'userId':uid}

@APP.post('/auth/login')
def login(x:Cred,request:Request):
    if not rate(request.client.host,'login',8): raise HTTPException(429,'too many attempts')
    c=db(); r=c.execute('SELECT id,password_hash FROM users WHERE email=?',(x.email.lower(),)).fetchone()
    if not r: c.close(); raise HTTPException(401,'invalid credentials')
    try: ph.verify(r['password_hash'],x.password)
    except VerifyMismatchError: c.close(); raise HTTPException(401,'invalid credentials')
    t=tok(); now=int(time.time()); c.execute('INSERT INTO sessions VALUES(?,?,?,?)',(th(t),r['id'],now+SESSION_TTL,now)); c.commit(); c.close()
    return {'token':t,'userId':r['id'],'expiresAt':now+SESSION_TTL}

@APP.post('/auth/logout')
def logout(request:Request):
    _,t=auth(request); c=db(); c.execute('DELETE FROM sessions WHERE token_hash=?',(th(t),)); c.commit(); c.close(); return {'ok':True}

@APP.get('/v1/me/vault')
def get_vault(request:Request):
    uid,_=auth(request); c=db(); r=c.execute('SELECT payload,updated_at FROM vaults WHERE user_id=?',(uid,)).fetchone(); c.close()
    try: ciphertext=r['payload'].decode()
    except Exception: raise HTTPException(500,'vault storage error')
    return {'ciphertext':ciphertext,'updatedAt':r['updated_at']}

@APP.put('/v1/me/vault')
def put_vault(x:VaultBody,request:Request):
    uid,_=auth(request); raw=x.ciphertext.encode()
    if len(raw)>MAX_PAYLOAD: raise HTTPException(413,'data too large')
    now=int(time.time()); c=db(); c.execute('UPDATE vaults SET payload=?,updated_at=? WHERE user_id=?',(raw,now,uid)); c.execute('INSERT INTO audit_events(user_id,event,created_at) VALUES(?,?,?)',(uid,'vault_replace_ciphertext',now)); c.commit(); c.close(); return {'ok':True,'updatedAt':now}

@APP.get('/v1/me/data')
def legacy_data_blocked(request:Request):
    auth(request)
    raise HTTPException(410,'plaintext data endpoint removed; use encrypted vault endpoint')

@APP.put('/v1/me/data')
def legacy_data_put_blocked(request:Request):
    auth(request)
    raise HTTPException(410,'plaintext data endpoint removed; use encrypted vault endpoint')

@APP.delete('/v1/me/account')
def delete_account(request:Request):
    uid,_=auth(request); c=db(); c.execute('DELETE FROM users WHERE id=?',(uid,)); c.commit(); c.close(); return {'ok':True}

@APP.get('/healthz')
def health(): return {'ok':True}

# Google Sheets OAuth design endpoints intentionally require deployment secrets.
@APP.get('/integrations/google-sheet/status')
def g_status(request:Request):
    uid,_=auth(request); c=db(); r=c.execute('SELECT spreadsheet_id FROM google_connections WHERE user_id=?',(uid,)).fetchone(); c.close(); return {'connected':bool(r),'spreadsheetId':r['spreadsheet_id'] if r else None}

@APP.delete('/integrations/google-sheet')
def g_disconnect(request:Request):
    uid,_=auth(request); c=db(); c.execute('DELETE FROM google_connections WHERE user_id=?',(uid,)); c.commit(); c.close(); return {'ok':True}

@APP.exception_handler(Exception)
async def unhandled(request,exc):
    return JSONResponse(status_code=500,content={'error':'server error'})
