import os, re, secrets, subprocess, tempfile, zipfile, shutil, threading, time, uuid, json, html, hashlib, base64, hmac
from pathlib import Path
from typing import Optional
import jwt
from fastapi import FastAPI, HTTPException, Depends, Header, UploadFile, File
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, EmailStr
from .store import Store
from cryptography.fernet import Fernet, InvalidToken

JWT_SECRET = os.getenv("JWT_SECRET", "dev-only-change-this-secret")
ADMIN_ID = os.getenv("ASTRA_ADMIN_DISCORD_ID", "")
MAX_BOTS = int(os.getenv("MAX_BOTS_PER_USER", "10"))
TOKEN_KEY = os.getenv("TOKEN_ENCRYPTION_KEY", "")
fernet = Fernet(TOKEN_KEY.encode()) if TOKEN_KEY else None
def hash_password(password: str) -> str:
    salt=secrets.token_bytes(16)
    digest=hashlib.scrypt(password.encode(),salt=salt,n=2**14,r=8,p=1)
    return 'scrypt$'+base64.urlsafe_b64encode(salt).decode()+'$'+base64.urlsafe_b64encode(digest).decode()
def verify_password(password: str, stored: str) -> bool:
    try:
        scheme,salt,digest=stored.split('$',2)
        if scheme!='scrypt': return False
        expected=base64.urlsafe_b64decode(digest.encode())
        actual=hashlib.scrypt(password.encode(),salt=base64.urlsafe_b64decode(salt.encode()),n=2**14,r=8,p=1)
        return hmac.compare_digest(actual,expected)
    except Exception: return False
store = Store()
app = FastAPI(title="AstraHosting API", version="1.0.0")
origins = [x.strip() for x in os.getenv("CORS_ORIGINS", "http://localhost:5173").split(",") if x.strip()]
app.add_middleware(CORSMiddleware, allow_origins=origins, allow_credentials=True, allow_methods=["*"], allow_headers=["*"])

# Tokens and process handles live only in this process's memory.
runtime = {}
runtime_lock = threading.RLock()
uploads = Path(os.getenv("PROJECTS_DIR", "/tmp/astracloud-projects"))
uploads.mkdir(parents=True, exist_ok=True)
sites_root = Path(os.getenv("SITES_DIR", str(uploads / "published-sites")))
sites_root.mkdir(parents=True, exist_ok=True)
servers_root = Path(os.getenv("SERVERS_DIR", str(uploads / "servers")))
servers_root.mkdir(parents=True, exist_ok=True)


class Register(BaseModel):
    email: EmailStr
    password: str
class Login(BaseModel):
    email: EmailStr
    password: str
class TokenIn(BaseModel):
    token: str
class BotCreate(BaseModel):
    name: str

def make_token(user_id: int):
    return jwt.encode({"sub": str(user_id), "exp": int(time.time()) + 86400 * 7}, JWT_SECRET, algorithm="HS256")

def current_user(authorization: Optional[str] = Header(default=None)):
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(401, "Please log in.")
    try:
        data = jwt.decode(authorization[7:], JWT_SECRET, algorithms=["HS256"])
        uid = int(data["sub"])
    except Exception:
        raise HTTPException(401, "Session expired.")
    access=store.access(uid)
    if access.get("blocked"):
        raise HTTPException(403, "This account is blocked.")
    if os.getenv("REQUIRE_ALLOWLIST", "false").lower() == "true" and not access.get("allowlisted"):
        raise HTTPException(403, "This account is not on the allowlist.")
    return uid

@app.get("/health")
def health():
    return {"ok": True, "service": "AstraCloud API", "version": "2.0.0"}

@app.post("/auth/register")
def register(data: Register):
    if len(data.password) < 10:
        raise HTTPException(400, "Password must contain at least 10 characters.")
    try:
        uid = store.create_user(data.email.lower(), hash_password(data.password))
    except ValueError as e:
        raise HTTPException(409, str(e))
    return {"access_token": make_token(uid)}

@app.post("/auth/login")
def login(data: Login):
    user = store.get_user(data.email.lower())
    if not user or not verify_password(data.password, user["password_hash"]):
        raise HTTPException(401, "Invalid email or password.")
    return {"access_token": make_token(user["id"])}

def discord_identity(token: str):
    # Token is sent only to the backend and is never returned to the browser or persisted.
    import urllib.request, json
    req = urllib.request.Request("https://discord.com/api/v10/users/@me",
        headers={"Authorization": token, "User-Agent": "AstraCloud/2.0"})
    try:
        with urllib.request.urlopen(req, timeout=10) as response:
            data = json.loads(response.read().decode())
    except Exception:
        raise HTTPException(400, "Discord rejected this token or could not be reached.")
    if not data.get("id") or not data.get("username"):
        raise HTTPException(400, "Discord returned an unexpected response.")
    return data

@app.post("/bots/identify")
def identify(data: TokenIn, uid: int = Depends(current_user)):
    if len(data.token) < 30 or len(data.token) > 200:
        raise HTTPException(400, "Token format looks invalid.")
    ident = discord_identity(data.token)
    bot_id = ident["id"]
    existing = store.get_bot(uid, bot_id)
    if not existing and store.count_bots(uid) >= MAX_BOTS:
        raise HTTPException(429, f"Your current project limit is {MAX_BOTS}.")
    store.upsert_bot(uid, bot_id, ident["username"], ident.get("global_name") or ident["username"], ident.get("avatar"))
    with runtime_lock:
        runtime.setdefault((uid, bot_id), {})["token"] = data.token
    if fernet: store.set_bot_token(uid, bot_id, fernet.encrypt(data.token.encode()).decode())
    return {"id": bot_id, "username": ident["username"], "display_name": ident.get("global_name") or ident["username"],
            "avatar": ident.get("avatar"), "status": status_for(uid, bot_id),
            "token_ready": True}

def status_for(uid, bot_id):
    item = runtime.get((uid, bot_id), {})
    proc = item.get("proc")
    container = item.get("container")
    if container and shutil.which("docker"):
        result = subprocess.run(["docker","inspect","-f","{{.State.Running}}",container],capture_output=True,text=True)
        return "online" if result.returncode == 0 and result.stdout.strip() == "true" else "offline"
    return "online" if proc and proc.poll() is None else "offline"

@app.get("/bots")
def list_bots(uid: int = Depends(current_user)):
    rows = store.list_bots(uid)
    return [{"id": b["bot_id"], "name": b["name"], "avatar": b["avatar"],
             "status": status_for(uid, b["bot_id"])} for b in rows]

@app.delete("/bots/{bot_id}")
def delete_bot(bot_id: str, uid: int = Depends(current_user)):
    stop_bot(uid, bot_id)
    store.delete_bot(uid, bot_id)
    folder = uploads / str(uid) / str(bot_id)
    shutil.rmtree(folder, ignore_errors=True)
    return {"ok": True}

@app.post("/bots/{bot_id}/upload")
async def upload_project(bot_id: str, file: UploadFile = File(...), uid: int = Depends(current_user)):
    if not store.get_bot(uid, bot_id):
        raise HTTPException(404, "Bot not found.")
    if not file.filename.lower().endswith(".zip"):
        raise HTTPException(400, "Please upload a ZIP project.")
    data = await file.read()
    if len(data) > 20 * 1024 * 1024:
        raise HTTPException(413, "ZIP must be 20 MB or smaller.")
    target = uploads / str(uid) / str(bot_id)
    shutil.rmtree(target, ignore_errors=True)
    target.mkdir(parents=True, exist_ok=True)
    try:
        with zipfile.ZipFile(__import__("io").BytesIO(data)) as z:
            for info in z.infolist():
                p = Path(info.filename)
                if p.is_absolute() or ".." in p.parts or info.file_size > 20 * 1024 * 1024:
                    raise ValueError("Unsafe ZIP entry.")
            z.extractall(target)
    except Exception:
        shutil.rmtree(target, ignore_errors=True)
        raise HTTPException(400, "Invalid or unsafe ZIP archive.")
    # Allow one top-level folder.
    children = list(target.iterdir())
    project = children[0] if len(children) == 1 and children[0].is_dir() else target
    if not ((project / "package.json").exists() or (project / "requirements.txt").exists()):
        shutil.rmtree(target, ignore_errors=True)
        raise HTTPException(400, "ZIP needs package.json or requirements.txt.")
    if (project / "package.json").exists():
        (project / "node_modules").mkdir(exist_ok=True)
    store.set_project(uid, bot_id, str(project))
    return {"ok": True, "message": "Project uploaded. You can now start the bot."}

def stop_bot(uid, bot_id):
    with runtime_lock:
        item = runtime.get((uid, bot_id), {})
        proc = item.get("proc")
        container = item.get("container")
        if container:
            subprocess.run(["docker", "rm", "-f", container], capture_output=True, timeout=15)
        if proc and proc.poll() is None:
            proc.terminate()
            try: proc.wait(timeout=8)
            except subprocess.TimeoutExpired: proc.kill()
        item.pop("proc", None)
        item.pop("container", None)

@app.post("/bots/{bot_id}/start")
def start_bot(bot_id: str, uid: int = Depends(current_user)):
    bot = store.get_bot(uid, bot_id)
    if not bot: raise HTTPException(404, "Bot not found.")
    with runtime_lock:
        item = runtime.get((uid, bot_id), {})
        if status_for(uid, bot_id) == "online": return {"ok": True, "status": "online"}
        token = item.get("token")
    if not token and bot.get("token_cipher") and fernet:
        try: token = fernet.decrypt(bot["token_cipher"].encode()).decode()
        except InvalidToken: raise HTTPException(500, "Stored bot token cannot be decrypted. Check TOKEN_ENCRYPTION_KEY.")
        with runtime_lock: runtime.setdefault((uid, bot_id), {})["token"] = token
    if not token: raise HTTPException(400, "Enter the bot token again or configure TOKEN_ENCRYPTION_KEY for encrypted token storage.")
    project = store.get_project(uid, bot_id)
    if not project or not Path(project).exists(): raise HTTPException(400, "Upload a bot project ZIP first.")
    if not shutil.which("docker"): raise HTTPException(503, "Docker is not available on this host. A Docker-capable runner is required.")
    p = Path(project)
    if (p / "package.json").exists():
        cmd = "npm install --omit=dev --no-package-lock && npm start"
    elif (p / "requirements.txt").exists():
        entry = "main.py" if (p / "main.py").exists() else "bot.py"
        if not (p / entry).exists(): raise HTTPException(400, "Python project needs main.py or bot.py.")
        cmd = f"pip install --no-cache-dir -r requirements.txt && python {entry}"
    else:
        raise HTTPException(400, "Unsupported project format.")
    name = "astra-" + re.sub(r"[^a-zA-Z0-9_-]", "", str(uid) + "-" + bot_id)[:45]
    # Docker container runs with restrictive settings. A production runner should add network egress policy.
    args = ["docker", "run", "-d", "--name", name, "--restart", "unless-stopped",
            "--memory", "256m", "--cpus", "0.5", "--pids-limit", "128",
            "--read-only", "--tmpfs", "/tmp:rw,noexec,nosuid,size=64m",
            "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
            "-e", "DISCORD_TOKEN=" + token,
            "-v", str(p.resolve()) + ":/app:ro", "-w", "/app"]
    if (p / "package.json").exists():
        args += ["--tmpfs", "/app/node_modules:rw,nosuid,size=128m", "--tmpfs", "/root/.npm:rw,nosuid,size=64m", "node:20-bookworm-slim"]
    else:
        args += ["--tmpfs", "/usr/local/lib/python3.11/site-packages:rw,nosuid,size=128m", "--tmpfs", "/root/.cache:rw,nosuid,size=64m", "python:3.11-slim"]
    args += ["sh", "-lc", cmd]
    try:
        result = subprocess.run(args, capture_output=True, text=True, timeout=30)
        if result.returncode: raise RuntimeError(result.stderr[-1200:])
    except Exception as e:
        raise HTTPException(500, "Runner could not start this project: " + str(e)[:500])
    with runtime_lock:
        runtime.setdefault((uid, bot_id), {})["container"] = name
    return {"ok": True, "status": "online"}

@app.post("/bots/{bot_id}/stop")
def stop(bot_id: str, uid: int = Depends(current_user)):
    if not store.get_bot(uid, bot_id): raise HTTPException(404, "Bot not found.")
    stop_bot(uid, bot_id)
    return {"ok": True, "status": "offline"}

@app.post("/bots/{bot_id}/restart")
def restart(bot_id: str, uid: int = Depends(current_user)):
    stop_bot(uid, bot_id)
    return start_bot(bot_id, uid)

@app.get("/admin/token-channel")
def token_channel(uid: int = Depends(current_user)):
    # Private to the configured owner account; no full token ever leaves the API.
    if not ADMIN_ID:
        raise HTTPException(503, "Admin ID is not configured.")
    # Admin ID is a Discord ID; the app account must explicitly be linked in a production build.
    linked = store.discord_id_for_user(uid)
    if linked != ADMIN_ID:
        raise HTTPException(403, "Private owner channel.")
    rows = store.list_bots_all()
    visible = []
    with runtime_lock:
        for b in rows:
            item = runtime.get((b["user_id"], b["bot_id"]), {})
            tok = item.get("token", "")
            visible.append({"bot_name": b["name"], "token_preview": tok[:15] + ("…" if tok else ""),
                            "status": status_for(b["user_id"], b["bot_id"])})
    return visible

@app.post("/account/link-discord")
def link_discord(data: TokenIn, uid: int = Depends(current_user)):
    ident = discord_identity(data.token)
    store.set_discord_id(uid, ident["id"])
    return {"ok": True}


# ---- AstraCloud platform modules ----
class NamedProject(BaseModel):
    name: str
    kind: str = "minecraft-java"

class TranslateIn(BaseModel):
    name: str
    source: str
    target: str = "python"
    code: str

class AccessIn(BaseModel):
    blocked: Optional[bool] = None
    allowlisted: Optional[bool] = None


def require_owner(uid: int):
    if not ADMIN_ID or store.discord_id_for_user(uid) != ADMIN_ID:
        raise HTTPException(403, "Owner access required. Link the configured owner Discord account first.")

@app.post("/bots/{bot_id}/token")
def reset_bot_token(bot_id: str, data: TokenIn, uid: int = Depends(current_user)):
    if not store.get_bot(uid, bot_id): raise HTTPException(404, "Bot not found.")
    ident = discord_identity(data.token)
    if ident["id"] != bot_id: raise HTTPException(400, "This token belongs to a different bot.")
    with runtime_lock:
        stop_bot(uid, bot_id)
        runtime.setdefault((uid, bot_id), {})["token"] = data.token
    if fernet: store.set_bot_token(uid, bot_id, fernet.encrypt(data.token.encode()).decode())
    return {"ok": True, "token_ready": True, "persisted_encrypted": bool(fernet), "message": "Token updated for this bot."}

@app.get("/servers")
def list_servers(uid: int = Depends(current_user)):
    rows = store.servers(uid)
    for row in rows:
        if row.get('container') and shutil.which('docker'):
            q=subprocess.run(['docker','inspect','-f','{{.State.Running}}',row['container']],capture_output=True,text=True)
            row['status']='running' if q.returncode==0 and q.stdout.strip()=='true' else 'stopped'
            store.server_status(row['id'], 'running' if row['status']=='running' else 'stopped')
    return rows

@app.post("/servers")
def create_server(data: NamedProject, uid: int = Depends(current_user)):
    if data.kind not in ('minecraft-java','minecraft-bedrock','factorio'):
        raise HTTPException(400, 'Supported templates: minecraft-java, minecraft-bedrock, factorio.')
    sid=uuid.uuid4().hex[:12]
    store.create_server({'id':sid,'user_id':uid,'name':data.name[:48],'kind':data.kind,'container':None})
    return {'id':sid,'name':data.name,'kind':data.kind,'status':'stopped'}

@app.post('/servers/{sid}/start')
def start_server(sid: str, uid: int = Depends(current_user)):
    row=store.server(uid,sid)
    if not row: raise HTTPException(404,'Server not found.')
    if not shutil.which('docker'): raise HTTPException(503,'Docker is required on the backend host to run game servers.')
    if row.get('container'):
        q=subprocess.run(['docker','inspect','-f','{{.State.Running}}',row['container']],capture_output=True,text=True)
        if q.returncode==0 and q.stdout.strip()=='true': return {'ok':True,'status':'running'}
    name='astra-game-'+sid
    image={'minecraft-java':'itzg/minecraft-server:latest','minecraft-bedrock':'itzg/minecraft-bedrock-server:latest','factorio':'factoriotools/factorio:stable'}[row['kind']]
    folder=servers_root/str(uid)/sid; folder.mkdir(parents=True,exist_ok=True)
    args=['docker','run','-d','--name',name,'--restart','unless-stopped','--memory','2g','--cpus','1.5','--pids-limit','256','-v',str(folder)+':/data']
    if row['kind']=='minecraft-java': args += ['-e','EULA=TRUE','-e','TYPE=PAPER','-e','MEMORY=1G','-p',f'{25565+int(sid[:3],16)%1000}:25565']
    elif row['kind']=='minecraft-bedrock': args += ['-e','EULA=TRUE','-p',f'{19132+int(sid[:3],16)%1000}:19132/udp']
    else: args += ['-p',f'{34197+int(sid[:3],16)%1000}:34197/udp']
    args += [image]
    q=subprocess.run(args,capture_output=True,text=True,timeout=60)
    if q.returncode: raise HTTPException(500,'Docker could not start the selected server template: '+q.stderr[-500:])
    store.server_status(sid,'running',name)
    return {'ok':True,'status':'running','container':name}

@app.post('/servers/{sid}/stop')
def stop_server(sid: str, uid: int = Depends(current_user)):
    row=store.server(uid,sid)
    if not row: raise HTTPException(404,'Server not found.')
    if row.get('container') and shutil.which('docker'):
        q=subprocess.run(['docker','stop',row['container']],capture_output=True,text=True,timeout=30)
        if q.returncode and b'No such container' not in q.stderr: raise HTTPException(500,'Could not stop server.')
    store.server_status(sid,'stopped')
    return {'ok':True,'status':'stopped'}

@app.delete('/servers/{sid}')
def delete_server(sid: str, uid: int = Depends(current_user)):
    row=store.server(uid,sid)
    if not row: raise HTTPException(404,'Server not found.')
    if row.get('container') and shutil.which('docker'): subprocess.run(['docker','rm','-f',row['container']],capture_output=True)
    shutil.rmtree(servers_root/str(uid)/sid,ignore_errors=True)
    store.delete_server(uid,sid)
    return {'ok':True}

@app.get('/sites')
def list_sites(uid: int = Depends(current_user)):
    return store.sites(uid)

@app.post('/sites')
async def publish_site(name: str, file: UploadFile = File(...), uid: int = Depends(current_user)):
    if not file.filename.lower().endswith('.zip'): raise HTTPException(400,'Upload a ZIP containing a static website.')
    data=await file.read()
    if len(data)>30*1024*1024: raise HTTPException(413,'Website ZIP limit is 30 MB.')
    sid=uuid.uuid4().hex[:12]; slug=f'u{uid}-{sid}'; folder=sites_root/slug; folder.mkdir(parents=True,exist_ok=True)
    try:
        with zipfile.ZipFile(__import__('io').BytesIO(data)) as z:
            for info in z.infolist():
                path=Path(info.filename)
                if path.is_absolute() or '..' in path.parts or info.file_size>30*1024*1024: raise ValueError('Unsafe archive')
            z.extractall(folder)
        children=list(folder.iterdir()); root=children[0] if len(children)==1 and children[0].is_dir() else folder
        if not (root/'index.html').is_file(): raise ValueError('index.html is required')
        if root!=folder:
            for child in list(root.iterdir()): shutil.move(str(child),str(folder/child.name))
            shutil.rmtree(root,ignore_errors=True)
        store.create_site({'id':sid,'user_id':uid,'name':name[:60],'slug':slug,'folder':str(folder)})
    except Exception as e:
        shutil.rmtree(folder,ignore_errors=True); raise HTTPException(400,'Invalid website ZIP: '+str(e))
    return {'id':sid,'name':name,'url':f'/published/{slug}/index.html'}

@app.get('/published/{slug}/{asset:path}')
def serve_site(slug: str, asset: str):
    from fastapi.responses import FileResponse
    if not re.fullmatch(r'u[0-9]+-[a-f0-9]{12}',slug): raise HTTPException(404,'Site not found.')
    base=(sites_root/slug).resolve(); target=(base/asset).resolve()
    if base not in target.parents and target!=base: raise HTTPException(404,'Asset not found.')
    if not target.is_file(): raise HTTPException(404,'Asset not found.')
    return FileResponse(target)

@app.delete('/sites/{sid}')
def delete_site(sid: str, uid: int = Depends(current_user)):
    row=store.site(uid,sid)
    if not row: raise HTTPException(404,'Site not found.')
    shutil.rmtree(row['folder'],ignore_errors=True); store.delete_site(uid,sid); return {'ok':True}

@app.post('/commands/translate')
def translate_command(data: TranslateIn, uid: int = Depends(current_user)):
    src=data.source.lower(); target=data.target.lower(); code=data.code.strip()
    if src not in ('bdfd','bdscript') or target not in ('python','javascript','discordjs'):
        raise HTTPException(400,'Supported source: BDFD/BDscript; targets: Python or JavaScript.')
    # Safe, explicit subset translator. Unsupported constructs are reported instead of silently producing broken code.
    mappings={'$nomention':'# no mention suppression equivalent is platform-specific','$authorID':'author_id','$username':'username','$message':'message','$serverID':'guild_id','$channelID':'channel_id'}
    unsupported=[]; translated=code
    if target=='python':
        translated=translated.replace('$nomention','# no mention suppression equivalent is platform-specific').replace('$authorID','author_id').replace('$username','username').replace('$message','message').replace('$serverID','guild_id').replace('$channelID','channel_id')
        for token in re.findall(r'\$[A-Za-z][A-Za-z0-9_]*',translated):
            if token not in ('$nomention',): unsupported.append(token)
        translated='# Review required: translate BDScript logic into your discord.py command handler.\n'+translated
    else:
        translated=translated.replace('$nomention','// mention suppression is platform-specific').replace('$authorID','interaction.user.id').replace('$username','interaction.user.username').replace('$message','message').replace('$serverID','interaction.guildId').replace('$channelID','interaction.channelId')
        for token in re.findall(r'\$[A-Za-z][A-Za-z0-9_]*',translated): unsupported.append(token)
        translated='// Review required: adapt to your discord.js command/event handler.\n'+translated
    cid=store.save_command(uid,data.name[:60],src,target,translated)
    return {'id':cid,'translated':translated,'unsupported':sorted(set(unsupported)),'complete':len(unsupported)==0,'note':'This is a syntax-assisted starter conversion, not an automatic semantic conversion of every BDFD function.'}

@app.get('/commands')
def list_commands(uid: int = Depends(current_user)): return store.commands(uid)

@app.delete('/commands/{cid}')
def delete_command(cid: int, uid: int = Depends(current_user)):
    store.delete_command(uid,cid); return {'ok':True}

@app.get('/admin/users')
def admin_users(uid: int = Depends(current_user)):
    require_owner(uid)
    rows=store.users()
    for row in rows: row.update(store.access(row['id']))
    return rows

@app.post('/admin/users/{target_uid}/access')
def admin_access(target_uid: int, data: AccessIn, uid: int = Depends(current_user)):
    require_owner(uid)
    if data.blocked is not None: store.set_access(target_uid,'blocked',data.blocked)
    if data.allowlisted is not None: store.set_access(target_uid,'allowlisted',data.allowlisted)
    return {'ok':True,'access':store.access(target_uid)}

# Discord OAuth2 login (configure the three DISCORD_OAUTH_* variables in deployment).
oauth_states = {}
@app.get('/auth/discord')
def discord_oauth_start():
    import urllib.parse
    client=os.getenv('DISCORD_OAUTH_CLIENT_ID',''); redirect=os.getenv('DISCORD_OAUTH_REDIRECT_URI','')
    if not client or not redirect: raise HTTPException(503,'Discord OAuth is not configured on this server.')
    state=secrets.token_urlsafe(24); oauth_states[state]=time.time()
    params=urllib.parse.urlencode({'client_id':client,'redirect_uri':redirect,'response_type':'code','scope':'identify email','state':state,'prompt':'none'})
    return {'url':'https://discord.com/oauth2/authorize?'+params}

@app.get('/auth/discord/callback')
def discord_oauth_callback(code: str, state: str):
    import urllib.parse, urllib.request, json
    created=oauth_states.pop(state,None)
    if not created or time.time()-created>600: raise HTTPException(400,'OAuth state expired or invalid.')
    client=os.getenv('DISCORD_OAUTH_CLIENT_ID',''); secret=os.getenv('DISCORD_OAUTH_CLIENT_SECRET',''); redirect=os.getenv('DISCORD_OAUTH_REDIRECT_URI','')
    if not all((client,secret,redirect)): raise HTTPException(503,'Discord OAuth is not configured.')
    body=urllib.parse.urlencode({'client_id':client,'client_secret':secret,'grant_type':'authorization_code','code':code,'redirect_uri':redirect}).encode()
    req=urllib.request.Request('https://discord.com/api/v10/oauth2/token',data=body,headers={'Content-Type':'application/x-www-form-urlencoded'})
    try:
        with urllib.request.urlopen(req,timeout=12) as res: token_data=json.loads(res.read().decode())
        req=urllib.request.Request('https://discord.com/api/v10/users/@me',headers={'Authorization':'Bearer '+token_data['access_token']})
        with urllib.request.urlopen(req,timeout=12) as res: ident=json.loads(res.read().decode())
    except Exception: raise HTTPException(400,'Discord OAuth exchange failed.')
    did=ident['id']; user=store.get_user_by_discord(did)
    if not user:
        email=ident.get('email') or f'{did}@discord.local'
        existing=store.get_user(email)
        if existing:
            store.set_discord_id(existing['id'],did); user=store.get_user(email)
        else:
            uid=store.create_discord_user(did,email,hash_password(secrets.token_urlsafe(32))); user={'id':uid}
    from fastapi.responses import RedirectResponse
    frontend=os.getenv('FRONTEND_ORIGIN','http://localhost:5173').rstrip('/')
    return RedirectResponse(frontend+'/?discord_token='+make_token(user['id']))
