"""HTTPS pilot entry point. No operator routes, provider SDKs or browser control."""
import hmac
import asyncio
import os
from pathlib import Path
from urllib.parse import urlsplit
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse, FileResponse, HTMLResponse
from sqlalchemy import create_engine, select, delete
from sqlalchemy.engine import make_url
from .cloud_store import CloudStore, CloudError, sessions, digest, control

COOKIE='__Host-ws_cloud'
STATIC=Path(__file__).resolve().parent/'cloud_static'

def create_app(*,engine=None,origin=None,bootstrap_token=None):
    origin=origin or os.getenv('WS_CLOUD_ORIGIN') or os.getenv('RENDER_EXTERNAL_URL','')
    parsed=urlsplit(origin)
    if parsed.scheme!='https' or not parsed.hostname or parsed.netloc!=parsed.netloc.lower() or parsed.username or parsed.password or parsed.path or parsed.query or parsed.fragment or parsed.port not in (None,443):raise RuntimeError('CLOUD_HTTPS_ORIGIN_REQUIRED')
    if engine is None:
        url=os.getenv('WS_CLOUD_DATABASE_URL','')
        if not url.startswith(('postgres://','postgresql://','postgresql+psycopg://')):raise RuntimeError('CLOUD_POSTGRESQL_REQUIRED')
        if url.startswith('postgres://'):url='postgresql+psycopg://'+url[len('postgres://'):]
        elif url.startswith('postgresql://'):url='postgresql+psycopg://'+url[len('postgresql://'):]
        address=make_url(url)
        if address.query.get('sslmode','require') not in {'require','verify-ca','verify-full'}:raise RuntimeError('CLOUD_DATABASE_TLS_REQUIRED')
        address=address.update_query_dict({'sslmode':address.query.get('sslmode','require'),'channel_binding':'require'})
        engine=create_engine(address,pool_pre_ping=True,pool_size=3,max_overflow=2,hide_parameters=True,connect_args={'connect_timeout':5})
    store=CloudStore(engine)
    try:store.initialize()
    except Exception:raise RuntimeError('CLOUD_DATABASE_OR_SCHEMA_UNAVAILABLE') from None
    bootstrap_token=bootstrap_token if bootstrap_token is not None else os.getenv('WS_CLOUD_BOOTSTRAP_TOKEN','')
    app=FastAPI(docs_url=None,redoc_url=None,openapi_url=None)
    app.state.store=store
    intake=asyncio.Semaphore(1)

    @app.exception_handler(CloudError)
    async def controlled(request,exc):return JSONResponse({'detail':exc.code},status_code=exc.status)

    @app.middleware('http')
    async def security(request:Request,call_next):
        headers=request.scope['headers']
        duplicated=any(sum(1 for k,v in headers if k==name)>1 for name in (b'host',b'origin',b'authorization',b'cookie'))
        agent=request.url.path.startswith('/agent/')
        allowed_origin=request.headers.get('origin')
        if duplicated or request.headers.get('host')!=parsed.netloc or (allowed_origin is not None and allowed_origin!=origin) or request.headers.get('sec-fetch-site')=='cross-site' or (request.method not in {'GET','HEAD'} and not agent and allowed_origin!=origin):
            return JSONResponse({'detail':'CLOUD_ORIGIN_REJECTED'},status_code=403)
        # Never treat proxy headers as identity or expose the private operator API.
        try:response=await call_next(request)
        except Exception:response=JSONResponse({'detail':'CLOUD_SERVICE_UNAVAILABLE'},status_code=503)
        response.headers.update({'Cache-Control':'no-store','X-Content-Type-Options':'nosniff','X-Frame-Options':'DENY','Referrer-Policy':'no-referrer','Content-Security-Policy':"default-src 'self'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'",'Strict-Transport-Security':'max-age=31536000'})
        return response

    def principal(request):return store.principal(request.cookies.get(COOKIE))
    def agent_token(request):
        value=request.headers.get('authorization','')
        return value[7:] if value.startswith('Bearer ') else ''

    async def body(request,limit=20000):
        import json
        data=bytearray()
        async for chunk in request.stream():
            data.extend(chunk)
            if len(data)>limit:raise CloudError('BODY_TOO_LARGE',413)
        try:value=json.loads(data)
        except (ValueError,UnicodeError):raise CloudError('JSON_REQUIRED',422)
        if not isinstance(value,dict):raise CloudError('JSON_OBJECT_REQUIRED',422)
        return value

    @app.get('/health/live')
    def health():
        # Hosting probes must not wake serverless Postgres continuously.
        return {'status':'ALIVE','service':'CLOUD_PILOT','schema_version':1}

    @app.get('/api/admin/readiness')
    def readiness(request:Request):
        store.admin(principal(request))
        with engine.connect() as c:
            if c.scalar(select(control.c.schema_version).where(control.c.id==1))!=1:raise CloudError('SCHEMA_INCOMPATIBLE',503)
        return {'status':'READY','service':'CLOUD_PILOT','schema_version':1}

    @app.get('/app')
    def original_panel(request:Request):
        principal(request)
        path=STATIC/'panel'/'index.html'
        if not path.is_file():raise CloudError('PANEL_BUILD_REQUIRED',503)
        return HTMLResponse('<meta name="ws-cloud-panel" content="1">'+path.read_text(encoding='utf-8'))

    @app.get('/assets/{name}')
    def panel_asset(name:str,request:Request):
        import re
        principal(request)
        if not re.fullmatch(r'[A-Za-z0-9_-]+\.(js|css)',name):raise CloudError('ASSET_NOT_FOUND',404)
        path=STATIC/'panel'/'assets'/name
        if not path.is_file():raise CloudError('ASSET_NOT_FOUND',404)
        return FileResponse(path,media_type='application/javascript' if name.endswith('.js') else 'text/css')

    @app.get('/account')
    def account(request:Request):
        principal(request)
        return FileResponse(STATIC/'index.html',media_type='text/html')

    @app.get('/')
    def index():return FileResponse(STATIC/'index.html',media_type='text/html')

    @app.get('/cloud.js')
    def javascript():return FileResponse(STATIC/'cloud.js',media_type='application/javascript')

    @app.get('/cloud.css')
    def stylesheet():return FileResponse(STATIC/'cloud.css',media_type='text/css')

    @app.post('/auth/bootstrap')
    async def bootstrap(request:Request):
        data=await body(request)
        token=data.get('token')
        if not bootstrap_token or len(bootstrap_token)<32 or not isinstance(token,str) or not hmac.compare_digest(token.encode(),bootstrap_token.encode()):raise CloudError('BOOTSTRAP_DENIED',403)
        store.bootstrap(data.get('username'),data.get('password'));return {'status':'ADMIN_CREATED'}

    @app.post('/auth/login')
    async def login(request:Request):
        data=await body(request);token=store.login(data.get('username'),data.get('password'))
        result=JSONResponse({'status':'AUTHENTICATED'});result.set_cookie(COOKIE,token,max_age=3600,secure=True,httponly=True,samesite='strict',path='/');return result

    @app.post('/auth/logout')
    async def logout(request:Request):
        user=principal(request)
        with store.transaction() as c:
            c.execute(delete(sessions).where(sessions.c.digest==digest(request.cookies[COOKIE])));store.event(c,user['id'],'LOGOUT',user['id'])
        result=JSONResponse({'status':'LOGGED_OUT'});result.delete_cookie(COOKIE,path='/',secure=True,httponly=True,samesite='strict');return result

    @app.get('/api/me')
    def me(request:Request):
        user=principal(request);return {'user':user,**store.directory(user)}

    @app.post('/auth/password')
    async def password(request:Request):
        user=principal(request);data=await body(request)
        store.change_password(user,data.get('current'),data.get('new'))
        result=JSONResponse({'status':'PASSWORD_CHANGED_SIGN_IN_AGAIN'});result.delete_cookie(COOKIE,path='/',secure=True,httponly=True,samesite='strict');return result

    @app.post('/admin/{action}')
    async def admin(action:str,request:Request):
        user=principal(request);store.admin(user)
        return store.admin_action(user,action,await body(request))

    @app.get('/api/workspaces/{workspace}/jobs')
    def list_jobs(workspace:str,request:Request):return {'items':store.list_jobs(principal(request),workspace)}

    @app.get('/api/workspaces/{workspace}/jobs/{job_id}')
    def get_job(workspace:str,job_id:str,request:Request):return store.get_job(principal(request),workspace,job_id)

    @app.post('/api/workspaces/{workspace}/jobs')
    async def enqueue(workspace:str,request:Request):
        user=principal(request)
        with engine.connect() as c:store.member(c,user,workspace)
        # Bound peak decoded-file memory on small pilot instances.
        async with intake:
            data=await body(request,35_100_000)
            return store.enqueue(user,workspace,data.get('request_id'),data.get('kind'),data.get('payload',{}))

    @app.post('/agent/claim')
    def claim(request:Request):return {'job':store.claim(agent_token(request))}

    @app.post('/agent/jobs/{job_id}/result')
    async def result(job_id:str,request:Request):
        data=await body(request,2_100_000)
        return store.complete(agent_token(request),job_id,data.get('status'),data.get('result'))

    return app
