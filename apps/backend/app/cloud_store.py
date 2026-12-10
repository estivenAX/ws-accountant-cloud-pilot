"""Separate pilot control plane. Never imports the operator or its database.

Only password/token verifiers are stored, not plaintext credentials. Accounting
remains on each explicitly paired local installation, behind its existing gates.
"""
import hashlib
import hmac
import re
import secrets
import time
import uuid
from contextlib import contextmanager
from sqlalchemy import (MetaData, Table, Column, String, Float, Integer, JSON,
Boolean, UniqueConstraint, select, insert, update, delete, func, and_)

metadata=MetaData()
control=Table('cloud_control',metadata,Column('id',Integer,primary_key=True),Column('schema_version',Integer,nullable=False))
users=Table('cloud_users',metadata,Column('id',String(36),primary_key=True),Column('username',String(64),unique=True,nullable=False),Column('salt',String(32),nullable=False),Column('verifier',String(64),nullable=False),Column('admin',Boolean,nullable=False),Column('active',Boolean,nullable=False))
sessions=Table('cloud_sessions',metadata,Column('digest',String(64),primary_key=True),Column('user_id',String(36),nullable=False),Column('expires',Float,nullable=False))
attempts=Table('cloud_attempts',metadata,Column('id',String(36),primary_key=True),Column('username',String(64),nullable=False),Column('created',Float,nullable=False))
workspaces=Table('cloud_workspaces',metadata,Column('id',String(36),primary_key=True),Column('company_id',String(80),unique=True,nullable=False),Column('label',String(160),nullable=False))
members=Table('cloud_members',metadata,Column('workspace_id',String(36),primary_key=True),Column('user_id',String(36),primary_key=True),Column('role',String(20),nullable=False))
agents=Table('cloud_agents',metadata,Column('id',String(36),primary_key=True),Column('workspace_id',String(36),unique=True,nullable=False),Column('digest',String(64),unique=True,nullable=False),Column('active',Boolean,nullable=False),Column('recovery_only',Boolean,nullable=False,default=False),Column('seen',Float,nullable=False))
jobs=Table('cloud_jobs',metadata,Column('id',String(36),primary_key=True),Column('workspace_id',String(36),nullable=False,index=True),Column('user_id',String(36),nullable=False),Column('kind',String(20),nullable=False),Column('payload',JSON,nullable=False),Column('fingerprint',String(64),nullable=False),Column('status',String(20),nullable=False),Column('agent_id',String(36)),Column('created',Float,nullable=False),Column('dispatched',Float),Column('result',JSON),UniqueConstraint('workspace_id','id',name='uq_cloud_job_scope'))
events=Table('cloud_events',metadata,Column('id',String(36),primary_key=True),Column('workspace_id',String(36)),Column('actor',String(80),nullable=False),Column('operation',String(50),nullable=False),Column('entity_id',String(80),nullable=False),Column('created',Float,nullable=False))

def digest(value):return hashlib.sha256(value.encode()).hexdigest()
def uid():return str(uuid.uuid4())
def password_verifier(password,salt):
    return hashlib.scrypt(password.encode(),salt=bytes.fromhex(salt),n=32768,r=8,p=1,maxmem=128*1024*1024,dklen=32).hex()

class CloudError(Exception):
    def __init__(self,code,status=409):self.code,self.status=code,status

class CloudStore:
    def __init__(self,engine):self.engine=engine

    def initialize(self):
        from sqlalchemy import inspect
        with self.engine.begin() as c:
            if c.dialect.name=='postgresql':c.exec_driver_sql('SELECT pg_advisory_xact_lock(73190321)')
            if set(inspect(c).get_table_names())-set(metadata.tables):raise RuntimeError('CLOUD_DATABASE_MUST_BE_SEPARATE')
            if inspect(c).has_table('cloud_control'):
                version=c.scalar(select(control.c.schema_version).where(control.c.id==1))
                if version!=1:raise RuntimeError('CLOUD_SCHEMA_INCOMPATIBLE')
            metadata.create_all(c)
            row=c.execute(select(control)).mappings().first()
            if row is None:c.execute(insert(control).values(id=1,schema_version=1))
            elif row['schema_version']!=1:raise RuntimeError('CLOUD_SCHEMA_INCOMPATIBLE')

    @contextmanager
    def transaction(self):
        with self.engine.begin() as c:
            # A small pilot serializes control-plane mutations across processes.
            # Accounting execution never runs while this lock is held.
            version=c.scalar(select(control.c.schema_version).where(control.c.id==1).with_for_update())
            if version!=1:raise CloudError('CLOUD_SCHEMA_INCOMPATIBLE',503)
            yield c

    def event(self,c,actor,operation,entity,workspace=None):
        c.execute(insert(events).values(id=uid(),workspace_id=workspace,actor=actor,operation=operation,entity_id=entity,created=time.time()))

    def put_user(self,c,username,password,admin=False):
        if not isinstance(username,str) or not re.fullmatch(r'[A-Za-z0-9_.-]{3,64}',username) or not isinstance(password,str) or not 16<=len(password)<=256:raise CloudError('USER_INPUT_INVALID',422)
        username=username.lower()
        if c.execute(select(users.c.id).where(users.c.username==username)).first():raise CloudError('USER_EXISTS')
        user_id=uid();salt=secrets.token_hex(16)
        c.execute(insert(users).values(id=user_id,username=username,salt=salt,verifier=password_verifier(password,salt),admin=admin,active=True))
        return user_id

    def bootstrap(self,username,password):
        with self.transaction() as c:
            if c.scalar(select(func.count()).select_from(users)):raise CloudError('BOOTSTRAP_CLOSED',403)
            user=self.put_user(c,username,password,True);self.event(c,user,'BOOTSTRAP_ADMIN',user);return user

    def login(self,username,password):
        if not isinstance(username,str) or not isinstance(password,str) or len(username)>64 or len(password)>256:raise CloudError('LOGIN_FAILED',401)
        username=username.lower();now=time.time()
        # Record failed attempts in a committed transaction as well.
        with self.transaction() as c:
            c.execute(delete(attempts).where(attempts.c.created<now-900))
            if c.scalar(select(func.count()).select_from(attempts))>=30 or c.scalar(select(func.count()).select_from(attempts).where(attempts.c.username==username))>=5:raise CloudError('LOGIN_RATE_LIMIT',429)
            c.execute(insert(attempts).values(id=uid(),username=username,created=now))
            row=c.execute(select(users).where(users.c.username==username)).mappings().first()
        actual=password_verifier(password,row['salt'] if row else '00'*16)
        if not row or not row['active'] or not hmac.compare_digest(actual,row['verifier']):raise CloudError('LOGIN_FAILED',401)
        token=secrets.token_urlsafe(32)
        with self.transaction() as c:
            current=c.execute(select(users).where(users.c.id==row['id'])).mappings().first()
            if not current or not current['active'] or current['verifier']!=row['verifier']:raise CloudError('LOGIN_FAILED',401)
            c.execute(delete(sessions).where(sessions.c.expires<now))
            c.execute(insert(sessions).values(digest=digest(token),user_id=row['id'],expires=now+3600))
            self.event(c,row['id'],'LOGIN',row['id'])
        return token

    def principal(self,token):
        if not token or len(token)>128:raise CloudError('SESSION_REQUIRED',401)
        with self.engine.connect() as c:
            row=c.execute(select(users).join(sessions,sessions.c.user_id==users.c.id).where(sessions.c.digest==digest(token),sessions.c.expires>time.time(),users.c.active==True)).mappings().first()
        if not row:raise CloudError('SESSION_REQUIRED',401)
        return dict(id=row['id'],username=row['username'],admin=row['admin'])

    def change_password(self,principal,current,new):
        if not isinstance(current,str) or len(current)>256 or not isinstance(new,str) or not 16<=len(new)<=256:raise CloudError('PASSWORD_INPUT_INVALID',422)
        with self.transaction() as c:
            row=c.execute(select(users).where(users.c.id==principal['id'],users.c.active==True)).mappings().first()
            c.execute(delete(attempts).where(attempts.c.created<time.time()-900))
            if not row or c.scalar(select(func.count()).select_from(attempts).where(attempts.c.username==row['username']))>=5:raise CloudError('PASSWORD_CHANGE_RATE_LIMIT',429)
            c.execute(insert(attempts).values(id=uid(),username=row['username'],created=time.time()))
        if not hmac.compare_digest(password_verifier(current,row['salt']),row['verifier']):raise CloudError('PASSWORD_CHANGE_DENIED',403)
        salt=secrets.token_hex(16);verifier=password_verifier(new,salt)
        with self.transaction() as c:
            actual=c.execute(select(users).where(users.c.id==principal['id'],users.c.active==True)).mappings().first()
            if not actual or actual['verifier']!=row['verifier']:raise CloudError('PASSWORD_CHANGED_REAUTHENTICATE',403)
            c.execute(update(users).where(users.c.id==principal['id']).values(salt=salt,verifier=verifier))
            c.execute(delete(sessions).where(sessions.c.user_id==principal['id']))
            c.execute(delete(attempts).where(attempts.c.username==row['username']))
            self.event(c,principal['id'],'PASSWORD_CHANGED',principal['id'])

    def admin(self,principal):
        if not principal['admin']:raise CloudError('ADMIN_REQUIRED',403)

    def member(self,c,principal,workspace,write=False):
        # Global administrators manage access; accounting also needs explicit membership.
        row=c.execute(select(members).where(members.c.workspace_id==workspace,members.c.user_id==principal['id'])).mappings().first()
        if not row or write and row['role']!='accountant':raise CloudError('WORKSPACE_ACCESS_DENIED',403)
        result=c.execute(select(workspaces).where(workspaces.c.id==workspace)).mappings().first()
        if not result:raise CloudError('WORKSPACE_ACCESS_DENIED',403)
        return dict(result)

    def admin_action(self,principal,action,body):
        self.admin(principal)
        with self.transaction() as c:
            if action=='user':
                entity=self.put_user(c,body.get('username'),body.get('password'));result={'id':entity}
            elif action=='workspace':
                company=body.get('company_id');label=body.get('label')
                if not isinstance(company,str) or not re.fullmatch(r'CO-\d{6,14}',company) or not isinstance(label,str) or not 1<=len(label)<=160:raise CloudError('WORKSPACE_INPUT_INVALID',422)
                if c.execute(select(workspaces.c.id).where(workspaces.c.company_id==company)).first():raise CloudError('COMPANY_ALREADY_REGISTERED')
                entity=uid();c.execute(insert(workspaces).values(id=entity,company_id=company,label=label));result={'id':entity}
            elif action=='membership':
                workspace=body.get('workspace_id');user=body.get('user_id');role=body.get('role')
                if role not in {'viewer','accountant','none'} or not c.execute(select(users.c.id).where(users.c.id==user,users.c.active==True)).first() or not c.execute(select(workspaces.c.id).where(workspaces.c.id==workspace)).first():raise CloudError('MEMBERSHIP_INPUT_INVALID',422)
                c.execute(delete(members).where(members.c.workspace_id==workspace,members.c.user_id==user))
                if role!='none':c.execute(insert(members).values(workspace_id=workspace,user_id=user,role=role))
                entity=user;result={'status':'REVOKED' if role=='none' else 'GRANTED'}
            elif action=='agent':
                workspace=body.get('workspace_id')
                if not c.execute(select(workspaces.c.id).where(workspaces.c.id==workspace)).first():raise CloudError('WORKSPACE_NOT_FOUND',404)
                old=c.execute(select(agents).where(agents.c.workspace_id==workspace)).mappings().first()
                recovery=body.get('recovery_only') is True
                if old and c.execute(select(jobs.c.id).where(jobs.c.agent_id==old['id'],jobs.c.status.in_(['DISPATCHED','UNCERTAIN']))).first() and not recovery:raise CloudError('AGENT_HAS_UNRECONCILED_WORK')
                token=secrets.token_urlsafe(48);entity=old['id'] if old else uid()
                if old:c.execute(update(agents).where(agents.c.id==entity).values(digest=digest(token),active=True,recovery_only=recovery,seen=0))
                else:c.execute(insert(agents).values(id=entity,workspace_id=workspace,digest=digest(token),active=True,recovery_only=recovery,seen=0))
                result={'id':entity,'token':token,'one_time_display':True}
            elif action=='revoke-user':
                entity=body.get('user_id')
                if entity==principal['id']:raise CloudError('CANNOT_REVOKE_CURRENT_ADMIN')
                c.execute(update(users).where(users.c.id==entity).values(active=False));c.execute(delete(sessions).where(sessions.c.user_id==entity));c.execute(update(jobs).where(jobs.c.user_id==entity,jobs.c.status=='PENDING').values(status='CANCELLED',payload={}));result={'status':'REVOKED'}
            elif action=='revoke-agent':
                entity=body.get('agent_id');c.execute(update(agents).where(agents.c.id==entity).values(active=False));c.execute(update(jobs).where(jobs.c.agent_id==entity,jobs.c.status=='DISPATCHED').values(status='UNCERTAIN'));result={'status':'REVOKED'}
            else:raise CloudError('ADMIN_ACTION_UNKNOWN',404)
            self.event(c,principal['id'],'ADMIN_'+action.upper(),str(entity),body.get('workspace_id'));return result

    def directory(self,principal):
        with self.engine.connect() as c:
            if principal['admin']:
                return {'users':[dict(r) for r in c.execute(select(users.c.id,users.c.username,users.c.admin,users.c.active)).mappings()], 'workspaces':[dict(r) for r in c.execute(select(workspaces,members.c.role).outerjoin(members,and_(members.c.workspace_id==workspaces.c.id,members.c.user_id==principal['id']))).mappings()], 'agents':[dict(r) for r in c.execute(select(agents.c.id,agents.c.workspace_id,agents.c.active,agents.c.recovery_only,agents.c.seen)).mappings()]}
            return {'workspaces':[dict(r) for r in c.execute(select(workspaces,members.c.role).join(members,members.c.workspace_id==workspaces.c.id).where(members.c.user_id==principal['id'])).mappings()]}

    def enqueue(self,principal,workspace,request_id,kind,payload):
        import json
        try:request_id=str(uuid.UUID(request_id))
        except (ValueError,TypeError,AttributeError):raise CloudError('REQUEST_ID_REQUIRED',422)
        if kind not in {'snapshot','validate','panel','view','upload','start','continue','review'} or not isinstance(payload,dict):raise CloudError('JOB_INPUT_INVALID',422)
        if kind in {'snapshot','validate','panel'} and payload:raise CloudError('JOB_INPUT_INVALID',422)
        if kind=='view':
            from .cloud_panel import valid_view
            if not valid_view(payload):raise CloudError('VIEW_INPUT_INVALID',422)
        if kind=='review':
            from .cloud_actions import valid_review
            if not valid_review(payload):raise CloudError('REVIEW_INPUT_INVALID',422)
        if kind in {'start','continue'}:
            ids=payload.get('invoice_ids')
            if set(payload)!=({'invoice_ids','batch_id'} if kind=='continue' else {'invoice_ids'}) or not isinstance(ids,list) or not 1<=len(ids)<=100 or any(type(i) is not int or i<1 for i in ids) or len(set(ids))!=len(ids):raise CloudError('JOB_INPUT_INVALID',422)
            if kind=='continue':
                try:uuid.UUID(payload['batch_id'])
                except (ValueError,TypeError,AttributeError):raise CloudError('JOB_INPUT_INVALID',422)
        if kind=='upload':
            import base64
            if set(payload)!={'filename','content'} or not isinstance(payload['filename'],str) or not re.fullmatch(r'[\w .()-]{1,180}\.(?:xml|pdf|zip)',payload['filename'],re.I) or not isinstance(payload['content'],str) or len(payload['content'])>35_000_000:raise CloudError('UPLOAD_INPUT_INVALID',422)
            try:data=base64.b64decode(payload['content'],validate=True)
            except (ValueError,TypeError):raise CloudError('UPLOAD_INPUT_INVALID',422)
            if not 1<=len(data)<=25*1024*1024:raise CloudError('UPLOAD_SIZE_INVALID',413)
            payload={**payload,'sha256':hashlib.sha256(data).hexdigest()}
        fingerprint=digest(json.dumps([kind,payload],sort_keys=True))
        with self.transaction() as c:
            self.member(c,principal,workspace,write=kind not in {'snapshot','panel','view'})
            existing=c.execute(select(jobs).where(jobs.c.id==request_id)).mappings().first()
            if existing:
                if existing['workspace_id']!=workspace or existing['user_id']!=principal['id'] or existing['fingerprint']!=fingerprint:raise CloudError('REQUEST_CONFLICT')
                return self.public_job(existing)
            reads={'snapshot','panel','view'}
            category=jobs.c.kind.in_(reads) if kind in reads else jobs.c.kind.not_in(reads)
            if c.scalar(select(func.count()).select_from(jobs).where(jobs.c.user_id==principal['id'],jobs.c.created>time.time()-60,category))>=(60 if kind in reads else 20):raise CloudError('JOB_RATE_LIMIT',429)
            if kind=='upload' and c.scalar(select(func.count()).select_from(jobs).where(jobs.c.kind=='upload',jobs.c.status.in_(['PENDING','DISPATCHED','UNCERTAIN'])))>=4:raise CloudError('UPLOAD_QUEUE_LIMIT',429)
            if c.scalar(select(func.count()).select_from(jobs).where(jobs.c.workspace_id==workspace,jobs.c.status.in_(['PENDING','DISPATCHED','UNCERTAIN'])))>=20:raise CloudError('WORKSPACE_QUEUE_LIMIT',429)
            c.execute(insert(jobs).values(id=request_id,workspace_id=workspace,user_id=principal['id'],kind=kind,payload=payload,fingerprint=fingerprint,status='PENDING',created=time.time()))
            self.event(c,principal['id'],'JOB_QUEUED',request_id,workspace)
            return {'id':request_id,'status':'PENDING','kind':kind}

    @staticmethod
    def public_job(row):
        result={k:row[k] for k in ('id','kind','status','created','result') if k in row}
        if result.get('status')=='DISPATCHED' and row['dispatched'] and row['dispatched']<time.time()-300:result['status']='UNCERTAIN'
        return result

    def list_jobs(self,principal,workspace):
        with self.engine.connect() as c:
            self.member(c,principal,workspace)
            return [self.public_job(r) for r in c.execute(select(jobs).where(jobs.c.workspace_id==workspace).order_by(jobs.c.created.desc()).limit(100)).mappings()]

    def get_job(self,principal,workspace,job_id):
        with self.engine.connect() as c:
            self.member(c,principal,workspace)
            row=c.execute(select(jobs).where(jobs.c.workspace_id==workspace,jobs.c.id==job_id)).mappings().first()
            if not row:raise CloudError('JOB_NOT_FOUND',404)
            return self.public_job(row)

    def agent(self,c,token):
        if not token or len(token)>128:raise CloudError('AGENT_AUTH_REQUIRED',401)
        row=c.execute(select(agents).where(agents.c.digest==digest(token),agents.c.active==True)).mappings().first()
        if not row:raise CloudError('AGENT_AUTH_REQUIRED',401)
        c.execute(update(agents).where(agents.c.id==row['id']).values(seen=time.time()))
        return row

    def claim(self,token):
        with self.transaction() as c:
            a=self.agent(c,token);workspace=c.execute(select(workspaces).where(workspaces.c.id==a['workspace_id'])).mappings().one()
            c.execute(update(jobs).where(jobs.c.agent_id==a['id'],jobs.c.status=='DISPATCHED',jobs.c.dispatched<time.time()-300).values(status='UNCERTAIN'))
            # Outstanding delivery is returned only to the original agent. Its
            # durable journal decides whether to report/reconcile, never replay.
            row=c.execute(select(jobs).where(jobs.c.agent_id==a['id'],jobs.c.status=='DISPATCHED').order_by(jobs.c.created).limit(1)).mappings().first()
            if row:return {**dict(row),'company_id':workspace['company_id'],'recovered':True}
            uncertain=c.execute(select(jobs).where(jobs.c.agent_id==a['id'],jobs.c.status=='UNCERTAIN').order_by(jobs.c.created).limit(1)).mappings().first()
            if a['recovery_only']:return {**dict(uncertain),'company_id':workspace['company_id'],'recovered':True} if uncertain else None
            query=select(jobs).where(jobs.c.workspace_id==a['workspace_id'],jobs.c.status=='PENDING')
            if uncertain:query=query.where(jobs.c.kind.in_(['snapshot','panel','view']))
            for row in c.execute(query.order_by(jobs.c.created)).mappings():
                user=c.execute(select(users).where(users.c.id==row['user_id'],users.c.active==True)).mappings().first()
                try:
                    if not user:raise CloudError('SESSION_REQUIRED')
                    self.member(c,dict(user),a['workspace_id'],write=row['kind'] not in {'snapshot','panel','view'})
                except CloudError:
                    c.execute(update(jobs).where(jobs.c.id==row['id']).values(status='CANCELLED',payload={}));continue
                c.execute(update(jobs).where(jobs.c.id==row['id']).values(status='DISPATCHED',agent_id=a['id'],dispatched=time.time()))
                self.event(c,a['id'],'JOB_DISPATCHED',row['id'],a['workspace_id'])
                return {**dict(row),'company_id':workspace['company_id'],'recovered':False}
            return {**dict(uncertain),'company_id':workspace['company_id'],'recovered':True} if uncertain else None

    def complete(self,token,job_id,status,result):
        import json
        if status not in {'DONE','FAILED','UNCERTAIN'} or not isinstance(result,dict) or len(json.dumps(result))>2_000_000:raise CloudError('RESULT_INPUT_INVALID',422)
        with self.transaction() as c:
            a=self.agent(c,token);row=c.execute(select(jobs).where(jobs.c.id==job_id,jobs.c.agent_id==a['id'],jobs.c.workspace_id==a['workspace_id'])).mappings().first()
            if not row:raise CloudError('JOB_NOT_ASSIGNED',403)
            if row['status'] in {'DONE','FAILED'}:
                if row['status']!=status or row['result']!=result:raise CloudError('RESULT_CONFLICT')
                return {'status':row['status']}
            if result.get('company_id')!=c.scalar(select(workspaces.c.company_id).where(workspaces.c.id==a['workspace_id'])):raise CloudError('RESULT_COMPANY_MISMATCH',403)
            c.execute(update(jobs).where(jobs.c.id==job_id).values(status=status,result=result,payload={} if status in {'DONE','FAILED'} else row['payload']))
            if row['kind'] in {'snapshot','validate','panel','view'} and status=='DONE':
                # Keep a bounded cache, while preserving every request identity,
                # fingerprint and audit event for replay protection.
                older=list(c.execute(select(jobs.c.id).where(jobs.c.workspace_id==a['workspace_id'],jobs.c.kind.in_(['snapshot','validate','panel','view']),jobs.c.status=='DONE').order_by(jobs.c.created.desc()).offset(5)).scalars())
                if older:c.execute(update(jobs).where(jobs.c.id.in_(older)).values(result={'company_id':result['company_id'],'snapshot_expired':True}))
            self.event(c,a['id'],'JOB_'+status,job_id,a['workspace_id']);return {'status':status}
