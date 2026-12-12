import sqlite3, os, threading
DB = os.getenv("ASTRA_DB", "/tmp/astracloud.sqlite3")
class Store:
    def __init__(self):
        self.lock = threading.RLock()
        with self.db() as c:
            c.executescript("""
            CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY AUTOINCREMENT,email TEXT UNIQUE,password_hash TEXT,discord_id TEXT);
            CREATE TABLE IF NOT EXISTS bots(user_id INTEGER,bot_id TEXT,name TEXT,display_name TEXT,avatar TEXT,project TEXT,token_cipher TEXT,PRIMARY KEY(user_id,bot_id));
            CREATE TABLE IF NOT EXISTS game_servers(id TEXT PRIMARY KEY,user_id INTEGER,name TEXT,kind TEXT,container TEXT,status TEXT DEFAULT 'stopped',created_at TEXT DEFAULT CURRENT_TIMESTAMP);
            CREATE TABLE IF NOT EXISTS websites(id TEXT PRIMARY KEY,user_id INTEGER,name TEXT,slug TEXT UNIQUE,folder TEXT,created_at TEXT DEFAULT CURRENT_TIMESTAMP);
            CREATE TABLE IF NOT EXISTS commands(id INTEGER PRIMARY KEY AUTOINCREMENT,user_id INTEGER,name TEXT,source TEXT,target TEXT,translated TEXT,created_at TEXT DEFAULT CURRENT_TIMESTAMP);
            CREATE TABLE IF NOT EXISTS access_control(user_id INTEGER PRIMARY KEY,blocked INTEGER DEFAULT 0,allowlisted INTEGER DEFAULT 0);
            """)
            try: c.execute("ALTER TABLE bots ADD COLUMN token_cipher TEXT")
            except sqlite3.OperationalError: pass
    def db(self):
        c=sqlite3.connect(DB,check_same_thread=False); c.row_factory=sqlite3.Row; return c
    def create_user(self,email,pw):
        with self.lock, self.db() as c:
            try:
                cur=c.execute("INSERT INTO users(email,password_hash) VALUES(?,?)",(email,pw)); return cur.lastrowid
            except sqlite3.IntegrityError: raise ValueError("Email already registered.")
    def get_user(self,email):
        with self.db() as c:
            r=c.execute("SELECT * FROM users WHERE email=?",(email,)).fetchone(); return dict(r) if r else None
    def upsert_bot(self,uid,bid,name,display,avatar):
        with self.db() as c: c.execute("INSERT INTO bots(user_id,bot_id,name,display_name,avatar) VALUES(?,?,?,?,?) ON CONFLICT(user_id,bot_id) DO UPDATE SET name=excluded.name,display_name=excluded.display_name,avatar=excluded.avatar",(uid,bid,name,display,avatar))
    def get_bot(self,uid,bid):
        with self.db() as c:
            r=c.execute("SELECT * FROM bots WHERE user_id=? AND bot_id=?",(uid,bid)).fetchone(); return dict(r) if r else None
    def list_bots(self,uid):
        with self.db() as c: return [dict(x) for x in c.execute("SELECT * FROM bots WHERE user_id=?",(uid,))]
    def list_bots_all(self):
        with self.db() as c: return [dict(x) for x in c.execute("SELECT * FROM bots")]
    def count_bots(self,uid):
        with self.db() as c: return c.execute("SELECT count(*) FROM bots WHERE user_id=?",(uid,)).fetchone()[0]
    def delete_bot(self,uid,bid):
        with self.db() as c: c.execute("DELETE FROM bots WHERE user_id=? AND bot_id=?",(uid,bid))
    def set_project(self,uid,bid,path):
        with self.db() as c: c.execute("UPDATE bots SET project=? WHERE user_id=? AND bot_id=?",(path,uid,bid))
    def get_project(self,uid,bid):
        b=self.get_bot(uid,bid); return b.get("project") if b else None
    def set_discord_id(self,uid,did):
        with self.db() as c: c.execute("UPDATE users SET discord_id=? WHERE id=?",(did,uid))
    def discord_id_for_user(self,uid):
        with self.db() as c:
            r=c.execute("SELECT discord_id FROM users WHERE id=?",(uid,)).fetchone(); return r["discord_id"] if r else None

    def create_server(self, row):
        with self.db() as c: c.execute("INSERT INTO game_servers(id,user_id,name,kind,container,status) VALUES(?,?,?,?,?,'stopped')", (row['id'],row['user_id'],row['name'],row['kind'],row.get('container')))
    def servers(self, uid):
        with self.db() as c: return [dict(x) for x in c.execute('SELECT * FROM game_servers WHERE user_id=?',(uid,))]
    def server(self, uid, sid):
        with self.db() as c:
            r=c.execute('SELECT * FROM game_servers WHERE user_id=? AND id=?',(uid,sid)).fetchone(); return dict(r) if r else None
    def server_status(self, sid, status, container=None):
        with self.db() as c: c.execute('UPDATE game_servers SET status=?,container=COALESCE(?,container) WHERE id=?',(status,container,sid))
    def delete_server(self, uid, sid):
        with self.db() as c: c.execute('DELETE FROM game_servers WHERE user_id=? AND id=?',(uid,sid))
    def create_site(self, row):
        with self.db() as c: c.execute('INSERT INTO websites(id,user_id,name,slug,folder) VALUES(?,?,?,?,?)',(row['id'],row['user_id'],row['name'],row['slug'],row['folder']))
    def sites(self, uid):
        with self.db() as c: return [dict(x) for x in c.execute('SELECT * FROM websites WHERE user_id=?',(uid,))]
    def site(self, uid, sid):
        with self.db() as c:
            r=c.execute('SELECT * FROM websites WHERE user_id=? AND id=?',(uid,sid)).fetchone(); return dict(r) if r else None
    def delete_site(self, uid, sid):
        with self.db() as c: c.execute('DELETE FROM websites WHERE user_id=? AND id=?',(uid,sid))
    def save_command(self, uid, name, source, target, translated):
        with self.db() as c:
            cur=c.execute('INSERT INTO commands(user_id,name,source,target,translated) VALUES(?,?,?,?,?)',(uid,name,source,target,translated)); return cur.lastrowid
    def commands(self, uid):
        with self.db() as c: return [dict(x) for x in c.execute('SELECT * FROM commands WHERE user_id=? ORDER BY id DESC',(uid,))]
    def delete_command(self, uid, cid):
        with self.db() as c: c.execute('DELETE FROM commands WHERE user_id=? AND id=?',(uid,cid))
    def access(self, uid):
        with self.db() as c:
            r=c.execute('SELECT * FROM access_control WHERE user_id=?',(uid,)).fetchone(); return dict(r) if r else {'user_id':uid,'blocked':0,'allowlisted':0}
    def set_access(self, uid, field, value):
        with self.db() as c: c.execute('INSERT INTO access_control(user_id,blocked,allowlisted) VALUES(?,?,?) ON CONFLICT(user_id) DO UPDATE SET '+field+'=excluded.'+field,(uid,int(value) if field=='blocked' else 0,int(value) if field=='allowlisted' else 0))
    def users(self):
        with self.db() as c: return [dict(x) for x in c.execute('SELECT id,email,discord_id FROM users ORDER BY id')]
    def get_user_by_discord(self, did):
        with self.db() as c:
            r=c.execute('SELECT * FROM users WHERE discord_id=?',(did,)).fetchone(); return dict(r) if r else None
    def create_discord_user(self, did, email, password_hash):
        with self.db() as c:
            cur=c.execute('INSERT INTO users(email,password_hash,discord_id) VALUES(?,?,?)',(email,password_hash,did)); return cur.lastrowid

    def set_bot_token(self, uid, bid, cipher):
        with self.db() as c: c.execute('UPDATE bots SET token_cipher=? WHERE user_id=? AND bot_id=?',(cipher,uid,bid))
