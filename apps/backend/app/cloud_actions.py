"""Closed review commands. No ERP write, payment or arbitrary HTTP proxy."""
import re

PURPOSES={'BENEFICIARY_DISTRIBUTION','INTERNAL_CONSUMPTION','INVENTORY_FOR_SALE','GIFTS','EMPLOYEE_UNIFORMS','OTHER'}
CONFIG={'provider','expense_account','vat_account','other_tax_account','payable_account'}

def _valid_review(p):
    from .cloud_review_catalog import EXTRA,valid
    if isinstance(p,dict) and p.get('operation') in EXTRA:return valid(p)
    if not isinstance(p,dict) or p.get('confirmed') is not True or not isinstance(p.get('body'),dict):return False
    op=p.get('operation');body=p['body']
    if op=='rule':
        if set(p)!={'operation','confirmed','body'} or set(body)!={'rule_type','match_value','configuration'}:return False
        c=body['configuration']
        return body['rule_type']=='SUPPLIER' and isinstance(body['match_value'],str) and bool(re.fullmatch(r'[0-9-]{5,24}',body['match_value'])) and isinstance(c,dict) and set(c)<=CONFIG and c.get('provider')=='aliaddo' and all(isinstance(c.get(k),str) and bool(re.fullmatch(r'[0-9]{1,40}',c[k])) for k in ('expense_account','payable_account')) and all(v is None or isinstance(v,str) and bool(re.fullmatch(r'[0-9]{1,40}',v)) for k,v in c.items() if k!='provider')
    if op in {'assistance_read','assistance_continue'}:
        if set(p)!={'operation','confirmed','body','invoice_id','source_sha256','assistance_id'} or not isinstance(p.get('assistance_id'),str) or not re.fullmatch(r'[a-zA-Z0-9_-]{16,120}',p['assistance_id']):return False
        if type(p.get('invoice_id')) is not int or p['invoice_id']<1 or not isinstance(p.get('source_sha256'),str) or not re.fullmatch(r'[0-9a-f]{64}',p['source_sha256']):return False
        if op=='assistance_read':return body=={}
        return set(body)=={'answer','share_with_ai','request_id'} and body['share_with_ai'] is True and isinstance(body['answer'],str) and 1<=len(body['answer'].strip())<=1500 and not re.search(r'\bsk-[A-Za-z0-9_-]{12,}',body['answer']) and isinstance(body['request_id'],str) and bool(re.fullmatch(r'[a-zA-Z0-9_-]{16,80}',body['request_id']))
    key='proposal_id' if op=='supplier_decision' else 'invoice_id'
    if set(p)!={'operation','confirmed','body',key,'source_sha256'} or type(p.get(key)) is not int or p[key]<1 or not isinstance(p.get('source_sha256'),str) or not re.fullmatch(r'[0-9a-f]{64}',p['source_sha256']):return False
    if op=='intent':return set(body)<={'purpose','detail'} and ('detail' not in body or isinstance(body['detail'],str) and len(body['detail'])<=1000) and body.get('purpose') in PURPOSES and (body.get('purpose')!='OTHER' or isinstance(body.get('detail'),str) and 3<=len(body['detail'].strip())<=1000)
    if op=='remove':return body=={'confirmed':True}
    if op=='supplier_decision':return set(body)=={'decision'} and body['decision'] in {'APPROVE','REJECT'}
    return False


def prepare(executor,p,actor):
    if not valid_review(p):raise ValueError('REVIEW_INPUT_INVALID')
    executor.scope()
    if p['operation']!='assistance_read':executor.native()
    executor.scope()
    from .cloud_review_catalog import EXTRA,prepare as prepare_extra
    if p['operation'] in EXTRA:return prepare_extra(executor,p,actor)
    op=p['operation'];body=dict(p['body']);proposal=None
    if op=='supplier_decision':
        proposal=next((r for r in executor.get('/api/third-parties/proposals') if r.get('id')==p['proposal_id'] and r.get('company_id')==executor.company),None)
        if not proposal:raise ValueError('REVIEW_PROPOSAL_NOT_IN_COMPANY')
        source=proposal.get('proposal') or {};invoice_id=source.get('source_invoice_id')
        if source.get('source_sha256')!=p['source_sha256']:raise ValueError('REVIEW_SOURCE_MISMATCH')
    else:invoice_id=p.get('invoice_id')
    if invoice_id:
        invoice=next((r for r in executor.get('/api/invoice-inbox') if r.get('id')==invoice_id and r.get('company_id')==executor.company),None)
        if not invoice or invoice.get('sha256')!=p['source_sha256']:raise ValueError('REVIEW_SOURCE_MISMATCH')
        if op=='remove' and (invoice.get('bucket')=='POSTED' or invoice.get('workflow_status')=='VERIFIED'):raise ValueError('REVIEW_POSTED_REMOVAL_BLOCKED')
    assistance=None
    if op in {'assistance_read','assistance_continue'}:
        inbox=executor.get('/api/invoice-assistance')
        assistance=next((r for r in inbox.get('items',[]) if r.get('id')==p['assistance_id'] and r.get('invoice_id')==invoice_id),None)
        if inbox.get('company_id')!=executor.company or not assistance:raise ValueError('REVIEW_ASSISTANCE_NOT_IN_COMPANY')
        if op=='assistance_continue' and assistance.get('status') not in {'OPEN','SEARCHING'}:raise ValueError('REVIEW_ASSISTANCE_ALREADY_RESPONDED')
    if assistance:path='/api/invoice-assistance/'+p['assistance_id']+('/read' if op=='assistance_read' else '/continue');operation='PURCHASE_BATCH'
    elif op=='rule':path='/api/companies/'+executor.company+'/rules';body['approved_by']=actor;operation='CREATE_COMPANY_RULE'
    elif op=='supplier_decision':path='/api/third-parties/proposals/'+str(p['proposal_id'])+'/decision';body['decided_by']=actor;operation='THIRD_PARTY_DECISION'
    else:path='/api/invoices/'+str(invoice_id)+'/'+op;operation='SET_INVOICE_INTENT' if op=='intent' else 'REMOVE_INVOICE_FROM_INBOX'
    before={r.get('hash') for r in executor.get('/api/audit/events')}
    executor.scope()
    return {'path':path,'body':body,'operation':operation,'before':before,'invoice_id':invoice_id,'assistance':assistance}


def verify(executor,p,prepared,value,actor):
    if prepared.get('extra'):
        from .cloud_review_catalog import verify as verify_extra
        return verify_extra(executor,p,prepared,value,actor)
    executor.scope();op=p['operation'];entity=str(value.get('id') if op=='rule' else p.get('proposal_id') if op=='supplier_decision' else p['invoice_id'])
    if op in {'assistance_read','assistance_continue'}:
        inbox=executor.get('/api/invoice-assistance')
        if inbox.get('company_id')!=executor.company:raise ValueError('REVIEW_POSTCHECK_FAILED')
        if op=='assistance_read':
            row=next((r for r in inbox.get('items',[]) if r.get('id')==p['assistance_id'] and r.get('invoice_id')==p['invoice_id']),None)
            if not row or row.get('unread') is not False:raise ValueError('REVIEW_POSTCHECK_FAILED')
            result={'status':row['status']}
        else:
            batch_id=prepared['assistance'].get('batch_id')
            receipt=next((r for r in executor.get('/api/audit/events') if r.get('company_id')==executor.company and r.get('operation')=='PURCHASE_BATCH' and r.get('entity_id')==batch_id and r.get('status')=='ASSISTANCE_RESUMED' and r.get('hash') not in prepared['before'] and (r.get('after_json') or {}).get('request_id')==p['assistance_id'] and (r.get('after_json') or {}).get('invoice_id')==p['invoice_id']),None)
            batch=next((r for r in executor.get('/api/purchase-batches') if r.get('id')==batch_id and r.get('company_id')==executor.company),None)
            item=next((r for r in (batch or {}).get('items',[]) if r.get('invoice_id')==p['invoice_id'] and r.get('source_sha256')==p['source_sha256']),None)
            answer=(item or {}).get('user_evidence') or {}
            if not receipt or not item or answer.get('request_id')!=p['body']['request_id'] or answer.get('text')!=p['body']['answer'].strip() or answer.get('share_with_ai') is not True:raise ValueError('REVIEW_POSTCHECK_FAILED')
            result={'status':value.get('status'),'batch_id':batch_id}
        executor.scope()
        return {'company_id':executor.company,'data':result,'review_verified':True,'accounting_completed':False}
    receipts=[r for r in executor.get('/api/audit/events') if r.get('company_id')==executor.company and r.get('operation')==prepared['operation'] and str(r.get('entity_id'))==entity and r.get('hash') not in prepared['before']]
    if op in {'rule','supplier_decision'}:receipts=[r for r in receipts if r.get('user_id')==actor]
    if not receipts:raise ValueError('REVIEW_AUDIT_NOT_VERIFIED')
    if op=='intent':
        invoice=executor.get('/api/invoices/'+str(p['invoice_id']))
        intent=(invoice.get('extracted') or {}).get('accounting_intent') or {}
        if invoice.get('company_id')!=executor.company or invoice.get('sha256')!=p['source_sha256'] or intent.get('purpose')!=p['body']['purpose'] or (p['body']['purpose']=='OTHER' and intent.get('detail')!=p['body']['detail'].strip()):raise ValueError('REVIEW_POSTCHECK_FAILED')
        result={'invoice_id':p['invoice_id'],'intent':intent}
    elif op=='remove':
        if value.get('status')!='DELETED' or any(r.get('id')==p['invoice_id'] for r in executor.get('/api/invoice-inbox')):raise ValueError('REVIEW_POSTCHECK_FAILED')
        if not any((r.get('before_json') or {}).get('sha256')==p['source_sha256'] for r in receipts):raise ValueError('REVIEW_SOURCE_MISMATCH')
        result={'invoice_id':p['invoice_id'],'status':'DELETED','original_retained':True,'erp_modified':False}
    elif op=='supplier_decision':
        proposal=next((r for r in executor.get('/api/third-parties/proposals') if r.get('id')==p['proposal_id'] and r.get('company_id')==executor.company),None)
        expected='APPROVED' if p['body']['decision']=='APPROVE' else 'REJECTED'
        if not proposal or proposal.get('status')!=expected or (proposal.get('proposal') or {}).get('source_sha256')!=p['source_sha256']:raise ValueError('REVIEW_POSTCHECK_FAILED')
        result={'id':p['proposal_id'],'status':expected}
    else:
        if value.get('company_id')!=executor.company or value.get('status')!='APPROVED' or not any(r.get('after_json')==prepared['body']['configuration'] for r in receipts):raise ValueError('REVIEW_POSTCHECK_FAILED')
        result={k:value.get(k) for k in ('id','company_id','rule_type','status')}
    executor.scope()
    return {'company_id':executor.company,'data':result,'review_verified':True,'accounting_completed':False}


def valid_review(p):
    try:return bool(_valid_review(p))
    except (TypeError,ValueError,KeyError,AttributeError):return False
