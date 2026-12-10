"""Closed vocabulary for original UI reads. Never accepts a URL or a method."""
RESOURCES = {'invoice', 'workflow', 'workspace', 'progress', 'question', 'draft', 'original', 'directory'}

def valid_view(payload):
    if not isinstance(payload, dict) or payload.get('resource') not in RESOURCES:
        return False
    if payload['resource'] == 'directory':
        return set(payload) == {'resource'}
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
    if resource == 'directory':
        data = executor.get('/api/third-party-directory')
        if data.get('company_id') != executor.company:
            raise ValueError('VIEW_COMPANY_MISMATCH')
    else:
        invoice_id = payload['invoice_id']
        invoice = next((i for i in executor.get('/api/invoice-inbox') if i.get('id') == invoice_id and i.get('company_id') == executor.company), None)
        if invoice is None:
            raise ValueError('VIEW_INVOICE_NOT_IN_COMPANY')
        suffix = {'invoice':'','workflow':'/workflow','workspace':'/workspace','progress':'/progress',
                  'question':'/accounting-question?provider=aliaddo','draft':'/saved-purchase-draft?provider=aliaddo','original':'/original'}[resource]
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
