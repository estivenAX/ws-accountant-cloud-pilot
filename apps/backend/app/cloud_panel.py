"""Closed vocabulary for original UI reads. Never accepts a URL or a method."""
COLLECTIONS={'directory','company','audit','system','suppliers','portal','learned_flow'}
RESOURCES = {'invoice', 'workflow', 'workspace', 'progress', 'question', 'draft', 'original','supervised','directory_detail'}|COLLECTIONS

def valid_view(payload):
    if not isinstance(payload, dict) or payload.get('resource') not in RESOURCES:
        return False
    if payload['resource'] in COLLECTIONS:
        return set(payload) == {'resource'}
    if payload['resource']=='directory_detail':
        import re
        return set(payload)=={'resource','identification'} and isinstance(payload['identification'],str) and bool(re.fullmatch(r'[A-Za-z0-9-]{1,64}',payload['identification']))
    return set(payload) == {'resource', 'invoice_id'} and type(payload['invoice_id']) is int and payload['invoice_id'] > 0

def panel(executor):
    executor.scope()
    invoices = executor.get('/api/invoice-inbox')
    batches = executor.get('/api/purchase-batches')
    assistance = executor.get('/api/invoice-assistance')
    if assistance.get('company_id') != executor.company or any(i.get('company_id') != executor.company for i in invoices + batches):
        raise ValueError('PANEL_COMPANY_MISMATCH')
    config = executor.get('/api/purchase-batches/configuration')
    modules = executor.get('/api/rpa/providers/aliaddo/modules')
    connection = executor.get('/api/connection/status')
    # Configuration is explicitly projected; credentials never enter the queue.
    result = {'company_id': executor.company, 'invoices': invoices, 'batches': batches,
              'assistance': assistance, 'configuration': {k:config.get(k) for k in ('writes_enabled','ai','ai_enabled','agent_available','automatic_recovery') if k in config},
              'modules': modules, 'connection': connection}
    executor.scope()
    return result

def view(executor, payload):
    import base64
    import hashlib
    if not valid_view(payload):
        raise ValueError('VIEW_INPUT_INVALID')
    executor.scope()
    resource = payload['resource']
    if resource in {'directory','directory_detail'}:
        path='/api/third-party-directory'+('/'+payload['identification'] if resource=='directory_detail' else '')
        data = executor.get(path)
        if data.get('company_id') != executor.company:
            raise ValueError('VIEW_COMPANY_MISMATCH')
        if resource=='directory_detail':
            data={**data,'history':[{k:r.get(k) for k in ('created_at','operation','status','hash')} for r in data.get('history',[])]}
            observation=data.get('native_observation') or {}
            records=((observation.get('after_json') or {}).get('evidence') or {}).get('records',[])
            data['native_observation']={'timestamp':observation.get('timestamp') or observation.get('created_at'),'after_json':{'evidence':{'records':[{k:r.get(k) for k in ('name','identification')} for r in records]}}}
    elif resource=='company':
        base='/api/companies/'+executor.company
        profile=executor.get(base+'/profile');chart=executor.get(base+'/chart')
        if profile.get('company_id')!=executor.company or chart.get('company_id')!=executor.company:raise ValueError('VIEW_COMPANY_MISMATCH')
        clean={k:profile.get(k) for k in ('company_id','identification','legal_name','updated_at')}
        clean['profile']={k:(profile.get('profile') or {}).get(k) for k in ('economic_activity','tax_regime','vat_responsibility','approval_policy')}
        accounts=[{k:r.get(k) for k in ('code','name','classification')} for r in chart.get('accounts',[])]
        data={'profile':clean,'chart':{'company_id':chart['company_id'],'count':len(accounts),'accounts':accounts}}
    elif resource=='audit':
        fields=('created_at','company_id','operation','action','entity_type','status','hash')
        rows=executor.get('/api/audit/events')
        data={'events':[{k:r.get(k) for k in fields} for r in rows if r.get('company_id')==executor.company],
              'verification':{'valid':executor.get('/api/audit/verify').get('valid')}}
    elif resource=='system':
        response=executor.client.get('/health')
        if response.status_code not in {200,503}:response.raise_for_status()
        value=response.json()
        data={k:value.get(k) for k in ('status','scope','version','checks','automation')}
        data['runtime']={k:(value.get('runtime') or {}).get(k) for k in ('environment','database','redis')}
        data['checks']={k:(value.get('checks') or {}).get(k) for k in ('configuration','database','storage','redis')}
        data['automation']={k:(value.get('automation') or {}).get(k) for k in ('bridge','browser')}
    elif resource=='suppliers':
        data=executor.get('/api/third-parties/proposals')
        if any(r.get('company_id')!=executor.company for r in data):raise ValueError('VIEW_COMPANY_MISMATCH')
    elif resource=='portal':
        data=executor.get('/api/portal/access')
        data=[{k:r.get(k) for k in ('id','label','active','expires_at')} for r in data]
    elif resource=='learned_flow':
        data=executor.get('/api/purchases/learned-flow?company_id='+executor.company)
        if data.get('company_id')!=executor.company:raise ValueError('VIEW_COMPANY_MISMATCH')
    else:
        invoice_id = payload['invoice_id']
        invoice = next((i for i in executor.get('/api/invoice-inbox') if i.get('id') == invoice_id and i.get('company_id') == executor.company), None)
        if invoice is None:
            raise ValueError('VIEW_INVOICE_NOT_IN_COMPANY')
        suffix = {'invoice':'','workflow':'/workflow','workspace':'/workspace','progress':'/progress',
                  'question':'/accounting-question?provider=aliaddo','draft':'/saved-purchase-draft?provider=aliaddo','original':'/original','supervised':'/supervised'}[resource]
        path = '/api/invoices/' + str(invoice_id) + suffix
        if resource == 'original':
            response = executor.client.get(path)
            response.raise_for_status()
            raw = response.content
            if len(raw) > 1024*1024 or hashlib.sha256(raw).hexdigest() != invoice.get('sha256'):
                raise ValueError('ORIGINAL_HASH_OR_SIZE_INVALID')
            data = {'content':base64.b64encode(raw).decode(), 'media_type':response.headers.get('content-type','application/octet-stream')}
        else:
            data = executor.get(path)
    executor.scope()
    return {'company_id':executor.company, 'data':data}
