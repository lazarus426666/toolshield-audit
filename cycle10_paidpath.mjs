import fs from 'fs';
import { chromium } from 'playwright-core';

const BASE='https://app.toolshield-audit.workers.dev';
const EMAIL='toolshield-2cixv9ah@euploading.com';
const CARD_NAME='Lazarus Test';
const OUT_JSON='/srv/workspace/cycle10_paidpath.json';
const OUT_MD='/srv/workspace/cycle10_paidpath.md';
const rk=process.env.STRIPE_RESTRICTED_KEY||'';
const card=process.env.PREPAID_CARD_NUMBER||'';
const exp=process.env.PREPAID_CARD_EXP||'';
const cvv=process.env.PREPAID_CARD_CVV||'';
const zipc=process.env.PREPAID_CARD_ZIP||'';
if(!rk||!card||!exp||!cvv||!zipc) throw new Error('missing env');
const state={masked_card_last4:card.slice(-4),masked_exp:exp.slice(-5),masked_zip_last4:zipc.slice(-4),steps:[]};
const log=(m)=>state.steps.push(m);
async function httpJson(method,url,data,headers={}){
  const res=await fetch(url,{method,headers:{...(data?{'content-type':'application/json'}:{}),...headers},body:data?JSON.stringify(data):undefined});
  const text=await res.text(); let json; try{json=JSON.parse(text)}catch{json={raw:text}}; return {status:res.status,text,json};
}
async function stripeGet(path){ const res=await fetch('https://api.stripe.com'+path,{headers:{authorization:`Bearer ${rk}`}}); const text=await res.text(); return {status:res.status,json:JSON.parse(text)}; }

const checkoutRes=await httpJson('POST',BASE+'/api/checkout',{tier:'single_9'},{origin:BASE});
state.checkout_http_status=checkoutRes.status; state.checkout_response=checkoutRes.json;
const sessionId=checkoutRes.json.session_id||checkoutRes.json.sessionId||checkoutRes.json.id;
const checkoutUrl=checkoutRes.json.checkoutUrl||checkoutRes.json.url;
state.session_id=sessionId; state.checkout_url=checkoutUrl; log(`checkout status ${checkoutRes.status}`);

const browser=await chromium.launch({executablePath:process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE_PATH||'/run/current-system/sw/bin/chromium',headless:true,args:['--no-sandbox','--disable-dev-shm-usage']});
const page=await browser.newPage();
const pageResult={outcome:'unknown'};
await page.goto(checkoutUrl,{waitUntil:'domcontentloaded',timeout:120000});
await page.waitForTimeout(3000);
pageResult.initial_text=(await page.locator('body').innerText()).slice(0,5000);
async function tryFill(){
  try{ await page.getByLabel(/Email/i).fill(EMAIL,{timeout:5000}); }catch{}
  let cardDone=false;
  for (const fr of page.frames()){
    try{ await fr.getByPlaceholder('1234 1234 1234 1234').fill(card); await fr.getByPlaceholder('MM / YY').fill(exp); await fr.getByPlaceholder('CVC').fill(cvv); cardDone=true; }catch{}
    if(cardDone) break;
  }
  for (const fr of page.frames()){
    for (const re of [/ZIP/i,/Postal code/i,/Postcode/i]){
      try{ await fr.getByLabel(re).fill(zipc); throw new Error('done'); }catch{}
      try{ await fr.getByPlaceholder(re).fill(zipc); throw new Error('done'); }catch{}
    }
  }
}
if(/authenticate|3d secure|3d-secure/i.test(pageResult.initial_text)){
  pageResult.outcome='3ds_prompt';
}else{
  await tryFill();
  try{ await page.getByLabel(/Cardholder name|Name on card/i).fill(CARD_NAME,{timeout:3000}); }catch{}
  try{ await page.locator('input[name="name"]').fill(CARD_NAME,{timeout:3000}); }catch{}
  await page.waitForTimeout(1000);
  let clicked=false;
  for (const re of [/Pay/i,/Subscribe/i]){ try{ await page.getByRole('button',{name:re}).click({timeout:5000}); clicked=true; break; }catch{} }
  if(!clicked){ try{ await page.locator('button[type="submit"]').click({timeout:5000}); }catch{} }
  await page.waitForTimeout(15000);
  pageResult.final_url=page.url();
  pageResult.final_text=(await page.locator('body').innerText()).slice(0,8000);
  if(/authenticate|3d secure|3d-secure/i.test(pageResult.final_text)) pageResult.outcome='3ds_prompt';
  else if(/declined|card was declined|your card.*declined/i.test(pageResult.final_text)) pageResult.outcome='declined';
  else if(pageResult.final_url.includes('pro_session=')||pageResult.final_url.includes('#pro')||pageResult.final_url.startsWith(BASE)) pageResult.outcome='success_redirect';
}
await browser.close();
state.page_result=pageResult;

const sessRes=await stripeGet(`/v1/checkout/sessions/${encodeURIComponent(sessionId)}`);
state.stripe_session_http_status=sessRes.status; state.stripe_session=sessRes.json;
const paymentStatus=sessRes.json.payment_status; const finalStatus=sessRes.json.status; const amountTotal=sessRes.json.amount_total; let chargeId=null;
const pi=sessRes.json.payment_intent;
if(pi){ const piRes=await stripeGet(`/v1/payment_intents/${encodeURIComponent(pi)}`); state.payment_intent=piRes.json; if(typeof piRes.json.latest_charge==='string') chargeId=piRes.json.latest_charge; }
state.charge_id=chargeId; state.amount_total=amountTotal;

let activate=null, deep=null;
if((paymentStatus==='paid'||paymentStatus==='no_payment_required')&&finalStatus==='complete'){
  const actRes=await httpJson('GET',BASE+`/api/pro/activate?session_id=${encodeURIComponent(sessionId)}`);
  state.activate_http_status=actRes.status; state.activate_response=actRes.json; activate=actRes.json;
  const apiKey=activate.api_key;
  if(apiKey){
    const payload={mode:'docker',content:'FROM alpine:3.20\nUSER root\nRUN apk add --no-cache curl\n',filename:'Dockerfile',projectName:'cycle10-paidpath',fail_on:'high'};
    const deepRes=await fetch(BASE+'/api/pro/deep-audit',{method:'POST',headers:{'content-type':'application/json',authorization:`Bearer ${apiKey}`},body:JSON.stringify(payload)});
    const t=await deepRes.text(); let j; try{j=JSON.parse(t)}catch{j={raw:t}}; deep=j; state.deep_audit_http_status=deepRes.status; state.deep_audit_response=j;
  }
}
fs.writeFileSync(OUT_JSON,JSON.stringify(state,null,2));
const md=[
  '# Cycle10 paid fulfilment log',
  `- checkout_http_status: ${state.checkout_http_status}`,
  `- session_id: ${sessionId}`,
  `- checkout_url: ${checkoutUrl}`,
  `- page_outcome: ${pageResult.outcome}`,
  `- page_final_url: ${pageResult.final_url||''}`,
  `- session_status: ${finalStatus}`,
  `- payment_status: ${paymentStatus}`,
  `- activate_http_status: ${state.activate_http_status}`,
  `- deep_audit_http_status: ${state.deep_audit_http_status}`,
  `- charge_id: ${chargeId}`,
  `- amount_total: ${amountTotal}`,
  activate?('```json\n'+JSON.stringify({...activate, ...(activate.api_key?{api_key:activate.api_key.slice(0,8)+'...'}:{})},null,2)+'\n```'):'',
  deep?('```json\n'+JSON.stringify(deep,null,2).slice(0,12000)+'\n```'):'',
].filter(Boolean).join('\n');
fs.writeFileSync(OUT_MD,md);
console.log(JSON.stringify({session_id:sessionId,checkout_url:checkoutUrl,page_outcome:pageResult.outcome,page_final_url:pageResult.final_url,session_status:finalStatus,payment_status:paymentStatus,charge_id:chargeId,amount_total:amountTotal,activate_ok:activate?.ok||false,deep_status:state.deep_audit_http_status},null,2));
