"""Remaining local review actions; fixed paths and bounded payloads only."""
import base64,hashlib,json,re

EXTRA={'chart_preview','chart_approve','supplier_source','supplier_search','supplier_propose','supplier_correct'}
SUPPLIER={'identification','name','type','identification_type','dv','email','phone','address','city_code','city_name','country_code','country_name','tax_code','fiscal_flags','person_names','person_names_confirmed','fiscal_review_confirmed','responsibilities','source'}

def valid(p):
    if not isinstance(p,dict) or p.get('operation') not in EXTRA or p.get('confirmed') is not True or not isinstance(p.get('body'),dict):return False
    op=p['operation'];b=p['body']
    if op.startswith('chart_'):
        if set(p)!={'operation','confirmed','body'}:return False
        if op=='chart_preview':
            if set(b)!={'filename','content','sha256'} or not isinstance(b['filename'],str) or not re.fullmatch(r'[\w .()-]{1,180}\.pdf',b['filename'],re.I) or not isinstance(b['content'],str) or len(b['content'])>7_000_000:return False
            try:raw=base64.b64decode(b['content'],validate=True)
            except Exception:return False
            return 0<len(raw)<=5*1024*1024 and raw.startswith(b'%PDF-') and hashlib.sha256(raw).hexdigest()==b['sha256']
        return set(b)=={'preview_token','accounts'} and isinstance(b['preview_token'],str) and bool(re.fullmatch('[0-9a-f]{64}',b['preview_token'])) and isinstance(b['accounts'],list) and 1<=len(b['accounts'])<=10000 and all(isinstance(a,dict) and set(a)<={'code','name','classification','provider','selected'} and isinstance(a.get('code'),str) and bool(re.fullmatch('[0-9]{1,40}',a['code'])) and isinstance(a.get('name'),str) and len(a['name'])<=300 and a.get('classification') in {'ACTIVO','PASIVO','PATRIMONIO','INGRESO','COSTO','GASTO'} and a.get('provider') in (None,'aliaddo') for a in b['accounts'])
    keys={'operation','confirmed','body','invoice_id','source_sha256'}|({'identification'} if op in {'supplier_search','supplier_correct'} else set())
    if set(p)!=keys or type(p.get('invoice_id')) is not int or p['invoice_id']<1 or not isinstance(p.get('source_sha256'),str) or not re.fullmatch('[0-9a-f]{64}',p['source_sha256']):return False
    if 'identification' in p and (not isinstance(p['identification'],str) or not re.fullmatch('[A-Za-z0-9-]{1,64}',p['identification'])):return False
    if op in {'supplier_source','supplier_search'}:return b=={}
    data=b.get('supplier') if op=='supplier_correct' else b
    if op=='supplier_correct' and (set(b)!={'supplier','reason'} or not isinstance(b['reason'],str) or not 1<=len(b['reason'].strip())<=1000):return False
    return isinstance(data,dict) and set(data)<=SUPPLIER and len(json.dumps(data))<=20000 and all(len(str(v))<=2000 for v in data.values())


def prepare(e,p,actor):
    op=p['operation'];b=dict(p['body']);before={r.get('hash') for r in e.get('/api/audit/events')}
    if op.startswith('chart_'):
        path='/api/companies/'+e.company+'/chart/'+('preview' if op=='chart_preview' else 'approve')
        if op=='chart_preview':files={'file':(b['filename'],base64.b64decode(b['content'],validate=True),'application/pdf')};b={}
        else:files=None;b['approved_by']=actor
    else:
        invoice=next((r for r in e.get('/api/invoice-inbox') if r.get('id')==p['invoice_id'] and r.get('company_id')==e.company),None)
        if not invoice or invoice.get('sha256')!=p['source_sha256']:raise ValueError('REVIEW_SOURCE_MISMATCH')
        files=None
        if op in {'supplier_search','supplier_correct'}:
            detail=e.get('/api/third-party-directory/'+p['identification'])
            if detail.get('company_id')!=e.company or not any(r.get('invoice_id')==p['invoice_id'] and r.get('sha256')==p['source_sha256'] for r in detail.get('documents',[])):raise ValueError('REVIEW_SOURCE_MISMATCH')
            path='/api/third-party-directory/'+p['identification']+('/search' if op=='supplier_search' else '/correction');b['invoice_id']=p['invoice_id']
            if op=='supplier_correct':b['reviewed_by']=actor
        elif op=='supplier_source':path='/api/suppliers/invoices/'+str(p['invoice_id'])+'/source'
        else:path='/api/invoices/'+str(p['invoice_id'])+'/third-party-proposal'
    e.scope()
    return {'path':path,'body':b,'files':files,'before':before,'extra':True}


def verify(e,p,prepared,value,actor):
    op=p['operation'];rows=[r for r in e.get('/api/audit/events') if r.get('company_id')==e.company and r.get('hash') not in prepared['before']]
    if op=='chart_preview':
        if value.get('company_id')!=e.company or value.get('preview_token')!=p['body']['sha256'] or value.get('sha256')!=p['body']['sha256'] or not any(r.get('operation')=='PREVIEW_PUC_PDF' and r.get('entity_id')==p['body']['sha256'] for r in rows):raise ValueError('REVIEW_POSTCHECK_FAILED')
    elif op=='chart_approve':
        chart=e.get('/api/companies/'+e.company+'/chart');accounts={a['code']:a for a in chart.get('accounts',[])}
        if chart.get('company_id')!=e.company or value.get('source_sha256')!=p['body']['preview_token'] or value.get('status')!='APPROVED' or not all(a['code'] in accounts and all(accounts[a['code']].get(k)==a[k] for k in ('name','classification')) for a in p['body']['accounts']) or not any(r.get('operation')=='APPROVE_PUC_PDF' and r.get('user_id')==actor and r.get('entity_id')==p['body']['preview_token'] for r in rows):raise ValueError('REVIEW_POSTCHECK_FAILED')
    elif op=='supplier_source':
        if value.get('company_id')!=e.company or value.get('invoice_id')!=p['invoice_id'] or value.get('source_sha256')!=p['source_sha256']:raise ValueError('REVIEW_POSTCHECK_FAILED')
    elif op=='supplier_search':
        if value.get('company_id')!=e.company or value.get('invoice_id')!=p['invoice_id'] or value.get('source_sha256')!=p['source_sha256'] or not any(r.get('operation')=='DIRECTORY_SUPPLIER_SEARCH' and r.get('entity_id')==p['identification'] and (r.get('after_json') or {}).get('source_sha256')==p['source_sha256'] for r in rows):raise ValueError('REVIEW_POSTCHECK_FAILED')
        value={k:value.get(k) for k in ('status','company_id','invoice_id','source_sha256','created','search_exhausted')}
    else:
        proposals=e.get('/api/third-parties/proposals');row=next((r for r in proposals if r.get('id')==value.get('id') and r.get('company_id')==e.company),None)
        source=(row or {}).get('proposal') or {}
        if not row or source.get('source_invoice_id')!=p['invoice_id'] or source.get('source_sha256')!=p['source_sha256'] or row.get('status')!='PENDING_APPROVAL':raise ValueError('REVIEW_POSTCHECK_FAILED')
        operation='THIRD_PARTY_LOCAL_CORRECTION' if op=='supplier_correct' else 'THIRD_PARTY_PROPOSAL'
        if not any(r.get('operation')==operation and str(r.get('entity_id'))==str(row['id']) and (r.get('after_json') or {}).get('source_sha256')==p['source_sha256'] for r in rows):raise ValueError('REVIEW_AUDIT_NOT_VERIFIED')
        if op=='supplier_correct' and ((source.get('correction') or {}).get('reviewed_by')!=actor or (source.get('correction') or {}).get('reason')!=p['body']['reason'].strip()):raise ValueError('REVIEW_POSTCHECK_FAILED')
        value={'id':row['id'],'status':row['status'],'company_id':e.company,'proposal':source,'native_updated':False}
    e.scope()
    return {'company_id':e.company,'data':value,'review_verified':True,'accounting_completed':False}
