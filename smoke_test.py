"""Local API smoke test. Run from backend after installing requirements."""
import io, os, tempfile, zipfile
os.environ.setdefault('ASTRA_DB', tempfile.mktemp(suffix='.sqlite3'))
os.environ.setdefault('PROJECTS_DIR', tempfile.mkdtemp(prefix='astracloud-test-'))
os.environ.setdefault('JWT_SECRET', 'a-long-test-secret-key-for-astracloud')
from fastapi.testclient import TestClient
from app.main import app, store, jwt, JWT_SECRET
client=TestClient(app)
assert client.get('/health').status_code==200
r=client.post('/auth/register',json={'email':'smoke@example.com','password':'StrongPassword123'})
assert r.status_code==200
headers={'Authorization':'Bearer '+r.json()['access_token']}
for endpoint in ('/bots','/servers','/sites','/commands'):
    assert client.get(endpoint,headers=headers).status_code==200
assert client.post('/servers',headers=headers,json={'name':'Smoke server','kind':'minecraft-java'}).status_code==200
archive=io.BytesIO()
with zipfile.ZipFile(archive,'w') as z: z.writestr('index.html','AstraCloud smoke test')
archive.seek(0)
r=client.post('/sites?name=Smoke',headers=headers,files={'file':('site.zip',archive.getvalue(),'application/zip')})
assert r.status_code==200, r.text
slug=r.json()['url'].split('/')[2]
assert client.get(f'/published/{slug}/index.html').status_code==200
assert client.get('/admin/users',headers=headers).status_code==403
uid=int(jwt.decode(headers['Authorization'][7:],JWT_SECRET,algorithms=['HS256'])['sub'])
store.set_access(uid,'blocked',True)
assert client.get('/bots',headers=headers).status_code==403
print('AstraCloud API smoke tests passed.')
