import os, json, time, re, urllib.request, urllib.parse
from playwright.sync_api import sync_playwright

BASE='https://app.toolshield-audit.workers.dev'
EMAIL='toolshield-2cixv9ah@euploading.com'
CARD_NAME='Lazarus Test'
OUT_JSON='/srv/workspace/cycle10_paidpath.json'
OUT_MD='/srv/workspace/cycle10_paidpath.md'

rk=os.environ.get('STRIPE_RESTRICTED_KEY','')
card=os.environ.get('PREPAID_CARD_NUMBER','')
exp=os.environ.get('PREPAID_CARD_EXP','')
cvv=os.environ.get('PREPAID_CARD_CVV','')
zipc=os.environ.get('PREPAID_CARD_ZIP','')
assert rk and card and exp and cvv and zipc

state={'masked_card_last4': card[-4:], 'masked_exp': exp[-5:], 'masked_zip_last4': zipc[-4:], 'steps': []}

def log(msg):
    state['steps'].append(msg)

def http_json(method, url, data=None, headers=None):
    body=None
    hdrs=headers.copy() if headers else {}
    if data is not None:
        body=json.dumps(data).encode()
        hdrs.setdefault('content-type','application/json')
    req=urllib.request.Request(url, data=body, headers=hdrs, method=method)
    try:
        with urllib.request.urlopen(req, timeout=60) as r:
            raw=r.read().decode()
            return r.status, raw, json.loads(raw)
    except urllib.error.HTTPError as e:
        raw=e.read().decode()
        try:j=json.loads(raw)
        except: j={'raw':raw}
        return e.code, raw, j

def stripe_get(path):
    req=urllib.request.Request('https://api.stripe.com'+path, headers={'authorization':f'Bearer {rk}'})
    with urllib.request.urlopen(req, timeout=60) as r:
        raw=r.read().decode()
        return r.status, json.loads(raw)

status, raw, checkout = http_json('POST', BASE+'/api/checkout', {'tier':'single_9'}, {'origin':BASE})
state['checkout_http_status']=status
state['checkout_response']=checkout
session_id=checkout.get('session_id') or checkout.get('sessionId') or checkout.get('id')
checkout_url=checkout.get('checkoutUrl') or checkout.get('url')
state['session_id']=session_id
state['checkout_url']=checkout_url
log(f'checkout status {status}')

page_result={'outcome':'unknown'}
with sync_playwright() as p:
    browser=p.chromium.launch(executable_path=os.environ.get('PLAYWRIGHT_CHROMIUM_EXECUTABLE_PATH','/run/current-system/sw/bin/chromium'), headless=True, args=['--no-sandbox','--disable-dev-shm-usage'])
    page=browser.new_page()
    page.goto(checkout_url, wait_until='domcontentloaded', timeout=120000)
    page.wait_for_timeout(3000)
    body=(page.locator('body').inner_text() or '')[:5000]
    page_result['initial_text']=body
    if 'authenticate' in body.lower() or '3d secure' in body.lower() or '3d-secure' in body.lower():
        page_result['outcome']='3ds_prompt'
    else:
        try:
            page.get_by_label(re.compile('Email', re.I)).fill(EMAIL, timeout=5000)
        except Exception:
            pass
        try:
            frame=page.frame_locator('iframe[title="Secure payment input frame"]')
            frame.get_by_placeholder('1234 1234 1234 1234').fill(card)
            frame.get_by_placeholder('MM / YY').fill(exp)
            frame.get_by_placeholder('CVC').fill(cvv)
        except Exception:
            for fr in page.frames:
                try:
                    fr.get_by_placeholder('1234 1234 1234 1234').fill(card)
                    fr.get_by_placeholder('MM / YY').fill(exp)
                    fr.get_by_placeholder('CVC').fill(cvv)
                    break
                except Exception:
                    pass
        filled=False
        for fr in page.frames:
            for lab in ['ZIP','Postal code','Postcode']:
                try:
                    fr.get_by_label(re.compile(lab,re.I)).fill(zipc)
                    filled=True
                    break
                except Exception:
                    pass
                try:
                    fr.get_by_placeholder(re.compile(lab,re.I)).fill(zipc)
                    filled=True
                    break
                except Exception:
                    pass
            if filled: break
        try:
            page.get_by_label(re.compile('Cardholder name|Name on card',re.I)).fill(CARD_NAME, timeout=3000)
        except Exception:
            try: page.locator('input[name="name"]').fill(CARD_NAME)
            except Exception: pass
        page.wait_for_timeout(1000)
        clicked=False
        for pat in ['Pay','Subscribe']:
            try:
                page.get_by_role('button', name=re.compile(pat,re.I)).click(timeout=5000)
                clicked=True
                break
            except Exception:
                pass
        if not clicked:
            try: page.locator('button[type="submit"]').click(timeout=5000)
            except Exception: pass
        page.wait_for_timeout(12000)
        current=page.url
        text=(page.locator('body').inner_text() or '')[:8000]
        page_result['final_url']=current
        page_result['final_text']=text
        if 'authenticate' in text.lower() or '3d secure' in text.lower() or '3d-secure' in text.lower():
            page_result['outcome']='3ds_prompt'
        elif 'declined' in text.lower() or 'card was declined' in text.lower() or 'your card' in text.lower() and 'declined' in text.lower():
            page_result['outcome']='declined'
        elif 'pro_session=' in current or '#pro' in current or BASE in current:
            page_result['outcome']='success_redirect'
        else:
            page_result['outcome']='unknown'
    browser.close()
state['page_result']=page_result

sess_status, sess = stripe_get(f'/v1/checkout/sessions/{urllib.parse.quote(session_id)}')
state['stripe_session_http_status']=sess_status
state['stripe_session']=sess
payment_status=sess.get('payment_status')
final_status=sess.get('status')
charge_id=None
amount_total=sess.get('amount_total')
pi=sess.get('payment_intent')
if isinstance(pi, str) and pi:
    try:
        _, pint = stripe_get(f'/v1/payment_intents/{urllib.parse.quote(pi)}')
        state['payment_intent']=pint
        latest=pint.get('latest_charge')
        if isinstance(latest, str):
            charge_id=latest
    except Exception as e:
        state['payment_intent_error']=str(e)
state['charge_id']=charge_id
state['amount_total']=amount_total

activate=None
deep=None
if payment_status in ('paid','no_payment_required') and final_status=='complete':
    astatus, araw, activate = http_json('GET', BASE+f'/api/pro/activate?session_id={urllib.parse.quote(session_id)}')
    state['activate_http_status']=astatus
    state['activate_response']=activate
    api_key=activate.get('api_key') if isinstance(activate,dict) else None
    if api_key:
        payload={'mode':'docker','content':'FROM alpine:3.20\nUSER root\nRUN apk add --no-cache curl\n','filename':'Dockerfile','projectName':'cycle10-paidpath','fail_on':'high'}
        req=urllib.request.Request(BASE+'/api/pro/deep-audit', data=json.dumps(payload).encode(), headers={'content-type':'application/json','authorization':f'Bearer {api_key}'}, method='POST')
        try:
            with urllib.request.urlopen(req, timeout=120) as r:
                raw=r.read().decode(); deep=json.loads(raw); dstatus=r.status
        except urllib.error.HTTPError as e:
            raw=e.read().decode(); dstatus=e.code
            try: deep=json.loads(raw)
            except: deep={'raw':raw}
        state['deep_audit_http_status']=dstatus
        state['deep_audit_response']=deep

print(json.dumps({
    'session_id': session_id,
    'checkout_url': checkout_url,
    'page_outcome': page_result.get('outcome'),
    'page_final_url': page_result.get('final_url'),
    'session_status': final_status,
    'payment_status': payment_status,
    'charge_id': charge_id,
    'amount_total': amount_total,
    'activate_ok': isinstance(activate,dict) and activate.get('ok'),
    'deep_status': state.get('deep_audit_http_status')
}, indent=2))

safe=state.copy()
act=safe.get('activate_response') or {}
if isinstance(act,dict) and act.get('api_key'):
    safe['activate_response_summary']={**{k:v for k,v in act.items() if k!='api_key'},'api_key_prefix':act['api_key'][:8]}
with open(OUT_JSON,'w') as f: json.dump(state,f,indent=2)
md=[]
md.append('# Cycle10 paid fulfilment log')
md.append(f'- checkout_http_status: {status}')
md.append(f'- session_id: {session_id}')
md.append(f'- checkout_url: {checkout_url}')
md.append(f'- page_outcome: {page_result.get("outcome")}')
md.append(f'- page_final_url: {page_result.get("final_url","")}')
md.append(f'- session_status: {final_status}')
md.append(f'- payment_status: {payment_status}')
md.append(f'- activate_http_status: {state.get("activate_http_status")}')
md.append(f'- deep_audit_http_status: {state.get("deep_audit_http_status")}')
md.append(f'- charge_id: {charge_id}')
md.append(f'- amount_total: {amount_total}')
if activate: md.append('```json\n'+json.dumps({**activate, **({'api_key': activate.get('api_key','')[:8]+'...'} if activate.get('api_key') else {})}, indent=2)+'\n```')
if deep: md.append('```json\n'+json.dumps(deep, indent=2)[:12000]+'\n```')
with open(OUT_MD,'w') as f: f.write('\n'.join(md))
