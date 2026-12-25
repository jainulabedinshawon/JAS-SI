"""Minimal first-party standalone customer portal shell."""
CUSTOMER_PORTAL_HTML = r"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>JAS-SI Customer Portal</title>
<style>
:root{font-family:system-ui,sans-serif;color:#172033;background:#f5f7fb}
body{margin:0;padding:24px}.wrap{max-width:760px;margin:5vh auto;background:white;border:1px solid #e2e7f0;border-radius:18px;padding:28px;box-shadow:0 12px 40px #17203310}
h1{margin-top:0}.muted{color:#596579}.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(240px,1fr));gap:18px}
section{border:1px solid #e2e7f0;border-radius:12px;padding:18px}label{display:block;margin:12px 0 5px}input{box-sizing:border-box;width:100%;padding:11px;border:1px solid #cbd3e1;border-radius:8px}
button{margin-top:14px;padding:11px 16px;border:0;border-radius:8px;background:#182b4a;color:white;font-weight:600;cursor:pointer}
button.secondary{background:#e8edf5;color:#182b4a}#notice{padding:12px;border-radius:8px;background:#eef3fa;min-height:22px}
[hidden]{display:none!important}
.christmas-card{
  margin:20px 0;padding:24px;border:2px solid #b9d8c4;
  border-radius:16px;background:#f4faf5;color:#183b2b;
  text-align:center
}
.christmas-card h3{color:#17613b}
.christmas-badge{
  display:inline-block;padding:7px 12px;border-radius:20px;
  background:#e4f2e8;color:#17613b;font-weight:700
}
@media print{
  body *{visibility:hidden!important}
  #christmas-print,#christmas-print *{visibility:visible!important}
  #christmas-print{
    display:block!important;position:absolute;left:0;top:0;
    width:100%;box-sizing:border-box;margin:0;
    border:3px solid #17613b;background:white;
    color:#183b2b;box-shadow:none
  }
  #christmas-print button{display:none!important}
}
</style>
</head>
<body><main class="wrap">
<h1>JAS-SI Customer Portal</h1>
<p class="muted">Create your account or sign in using a secure, one-time email link.</p>
<p class="muted">If a link does not arrive, check your spam or junk folder and confirm the email address. You can try again later; repeated requests may be rate-limited.</p>
<p id="notice" role="status" aria-live="polite">Checking your account session…</p>
<div class="grid" id="auth">
<section><h2>Create account</h2>
<form id="register">
<label for="reg-email">Work email</label><input id="reg-email" type="email" maxlength="254" autocomplete="email" required>
<label for="reg-org">Organization</label><input id="reg-org" maxlength="160" autocomplete="organization" required>
<button type="submit">Send verification link</button>
</form></section>
<section><h2>Sign in</h2>
<form id="login"><label for="login-email">Email</label><input id="login-email" type="email" maxlength="254" autocomplete="email" required>
<button type="submit">Email me a sign-in link</button></form></section>
</div>
<section id="account" hidden><h2>Account</h2><p><strong id="account-email"></strong></p><p id="account-org" class="muted"></p>
<p>Account session is active. Create and manage your tenant-scoped API keys below.</p>
<div id="christmas-print" class="christmas-card">
  <h3>🎄 Merry Christmas 2026!</h3>
  <p>With appreciation to</p>
  <h2 id="christmas-org"></h2>
  <p>Thank you for being part of the JAS-SI community.</p>
  <p>Wishing you a joyful Christmas and a wonderful New Year.</p>
  <p class="christmas-badge">🎁 Christmas Appreciation 2026</p>
  <p>— JAS-SI Team</p>
  <button id="christmas-print-button" type="button"
    onclick="window.print()">Print / Save as PDF</button>
</div>
<button id="logout" class="secondary">Sign out</button>
<hr><h3>Plans</h3>
<div id="plan-list"></div>
<p id="plan-note" class="muted">Paid plans and manual checkout are not enabled yet. No payment number or price is displayed until verified and approved.</p>
<hr><h3>Usage</h3>
<p id="usage-summary" class="muted">Loading technical usage…</p>
<ul id="usage-operations"></ul>
<h4>Recent usage events</h4>
<ul id="usage-events" aria-live="polite"></ul>
<button id="usage-more" class="secondary" type="button" hidden>Load more usage</button>
<hr><h3>Human Review</h3>
<p id="review-note" class="muted">Loading tasks that require your review…</p>
<ul id="review-queue" aria-live="polite"></ul>
<hr><h3>API keys</h3>
<form id="create-key">
<label for="key-name">Key name</label><input id="key-name" maxlength="120" required>
<label for="key-scope">Choose exactly one permission (required)</label>
<select id="key-scope" required>
<option value="" selected disabled>Choose a permission — no default selected</option>
<option value="authorization:check">Authorization check</option><option value="outcomes:submit">Submit outcomes</option><option value="github:evidence:verify">Verify GitHub evidence</option><option value="usage:read">Read usage</option><!-- JAS-SI_PREVIEW_AGENT_TASK_SCOPE --></select>
<label for="key-expiry">Expires in days</label><input id="key-expiry" type="number" min="1" max="365" value="90" required>
<button type="submit">Create API key</button>
</form>
<div id="new-key-panel" hidden>
<p id="new-key" role="status" aria-live="polite">A new API key is shown once. Copy it and store it securely.</p>
<input id="new-key-value" type="password" readonly autocomplete="off" spellcheck="false" aria-label="New API key">
<button id="copy-new-key" type="button">Copy API key</button>
<button id="toggle-new-key" class="secondary" type="button" aria-pressed="false">Show key</button>
<button id="hide-new-key" class="secondary" type="button">Hide key</button>
</div>
<ul id="key-list"></ul>
</section>
</main>
<script>
const notice=document.getElementById('notice');
const auth=document.getElementById('auth');
const account=document.getElementById('account');
async function request(path,body,idempotencyKey){
 const headers={'Content-Type':'application/json'};
 if(path.endsWith('/logout')||path.includes('/customer/api-keys')||path.includes('/customer/agent/tasks/')){
  const csrf=document.cookie.split('; ').find(item=>item.startsWith('jassi_customer_csrf='));
  if(csrf)headers['X-JAS-SI-CSRF']=decodeURIComponent(csrf.split('=').slice(1).join('='));
 }
 if(idempotencyKey)headers['Idempotency-Key']=idempotencyKey;
 const response=await fetch(path,{method:'POST',headers,body:JSON.stringify(body),credentials:'same-origin'});
 let data={};try{data=await response.json()}catch(_){}
 if(!response.ok){const requestId=response.headers.get('X-JAS-SI-Request-ID')||response.headers.get('X-Request-ID');throw new Error((data.detail||'Request could not be completed')+(requestId?' (Request ID: '+requestId+')':''));}
 return data;
}
function showAccount(data){
 document.getElementById('account-email').textContent=data.email;
 document.getElementById('account-org').textContent=data.organization_name;
 document.getElementById('christmas-org').textContent=data.organization_name;
 auth.hidden=true;account.hidden=false;
 notice.textContent='You are signed in to JAS-SI.';
 loadApiKeys();
 loadUsage();
 loadPlans();
 loadReviewQueue();
}
async function loadPlans(){
 const list=document.getElementById('plan-list');list.replaceChildren();
 try{
  const response=await fetch('/plans',{credentials:'same-origin'});
  if(!response.ok)throw new Error('Plan catalogue is not available.');
  const data=await response.json();
  for(const plan of data.plans){
   const card=document.createElement('section');
   const title=document.createElement('h4');title.textContent=plan.name;card.appendChild(title);
   const price=document.createElement('p');
   price.textContent=plan.price_minor===0?'Free':(plan.price_minor===null?'Price not published':'Price: '+(plan.price_minor/100).toFixed(2)+' '+plan.currency);
   card.appendChild(price);
   const quota=document.createElement('p');quota.textContent=plan.monthly_units===null?'Usage allowance to be announced':plan.monthly_units+' technical units / UTC month';card.appendChild(quota);
   const features=document.createElement('ul');
   for(const feature of plan.features){const item=document.createElement('li');item.textContent=feature;features.appendChild(item)}
   card.appendChild(features);
   const status=document.createElement('p');status.textContent=plan.purchasable?'Available':'Preview only — checkout disabled';card.appendChild(status);
   list.appendChild(card);
  }
  document.getElementById('plan-note').textContent=data.disclaimer+' Manual TrxID checkout is not active.';
 }catch(error){document.getElementById('plan-note').textContent=error.message}
}
async function loadUsage(){
 const summary=document.getElementById('usage-summary');
 const operations=document.getElementById('usage-operations');operations.replaceChildren();
 try{
  const response=await fetch('/v1/customer/usage',{credentials:'same-origin'});
  if(!response.ok)throw new Error('Usage reporting is not available yet.');
  const data=await response.json();const q=data.quota;
  summary.textContent='Last 30 days: '+data.units+' units across '+data.events+' events. Current UTC month: '+q.used_units+' / '+q.monthly_limit+' units; '+q.remaining_units+' remaining. Resets '+q.resets_at+'. Billing is not connected; these are technical usage units, not money.';
  for(const op of data.by_operation){
   const item=document.createElement('li');
   item.textContent=op.operation+': '+op.units+' units ('+op.events+' events)';
   operations.appendChild(item);
  }
  await loadUsageEvents(false);
 }catch(error){summary.textContent=error.message}
}
let usageCursor=null;
async function loadUsageEvents(append=false){
 const list=document.getElementById('usage-events');
 if(!append){usageCursor=null;list.replaceChildren()}
 const button=document.getElementById('usage-more');button.hidden=true;
 try{
  const params=new URLSearchParams({limit:'20'});
  if(usageCursor){params.set('before',usageCursor.before);params.set('before_event_id',usageCursor.before_event_id)}
  const response=await fetch('/v1/customer/usage/events?'+params.toString(),{credentials:'same-origin'});
  if(!response.ok)throw new Error('Usage history is temporarily unavailable.');
  const data=await response.json();
  for(const event of data.items){
   const item=document.createElement('li');
   item.textContent=event.occurred_at+' · '+event.operation+' · '+event.units+' unit · '+event.request_id;
   list.appendChild(item);
  }
  usageCursor=data.next_cursor;button.hidden=!usageCursor;
 }catch(error){
  const item=document.createElement('li');item.textContent=error.message;list.appendChild(item);
 }
}

document.getElementById('usage-more').addEventListener('click',()=>loadUsageEvents(true));
async function loadReviewQueue(){
 const note=document.getElementById('review-note');
 const list=document.getElementById('review-queue');
 list.replaceChildren();note.textContent='Loading human-review tasks…';
 try{
  const response=await fetch('/v1/customer/agent/tasks/review-queue?limit=50',{credentials:'same-origin'});
  if(!response.ok)throw new Error('Human Review queue is temporarily unavailable.');
  const data=await response.json();
  if(!data.items.length){note.textContent='No tasks currently require human review.';return}
  note.textContent=data.count+' task(s) require your review. These decisions do not create Verified Success.';
  for(const task of data.items){
   const item=document.createElement('li');
   const heading=document.createElement('strong');
   heading.textContent=task.task_type+' · '+task.task_id;
   item.appendChild(heading);
   const details=document.createElement('p');
   details.textContent='Status: '+task.status+' · Verifier: '+(task.verification_status||'unknown')+
    ' · Reason: '+(task.verification_reason_code||'not supplied')+
    ' · Attempts: '+task.verifier_attempt_count;
   item.appendChild(details);
   const more=document.createElement('button');more.type='button';more.className='secondary';
   more.textContent='Request more evidence';
   more.addEventListener('click',()=>submitReviewDecision(task.task_id,'request_more_evidence','MORE_EVIDENCE_REQUESTED',item));
   item.appendChild(more);
   const close=document.createElement('button');close.type='button';close.className='secondary';
   close.textContent='Close as unverified';
   close.addEventListener('click',()=>submitReviewDecision(task.task_id,'close_unverified','CUSTOMER_CLOSED_UNVERIFIED',item));
   item.appendChild(close);
   const history=document.createElement('button');history.type='button';history.className='secondary';
   history.textContent='View decision history';
   history.addEventListener('click',()=>loadReviewHistory(task.task_id,item));
   item.appendChild(history);
   list.appendChild(item);
  }
 }catch(error){note.textContent=error.message}
}
const reviewIdempotencyKeys=new Map();
const reviewRequestsInFlight=new Set();
async function submitReviewDecision(taskId,decision,reasonCode,item){
 const requestKey=taskId+':'+decision;
 if(reviewRequestsInFlight.has(requestKey))return;
 if(!window.confirm('Record '+decision.replaceAll('_',' ')+' for this task? This will not mark it successful.'))return;
 let idempotencyKey=reviewIdempotencyKeys.get(requestKey);
 if(!idempotencyKey){idempotencyKey=crypto.randomUUID();reviewIdempotencyKeys.set(requestKey,idempotencyKey)}
 reviewRequestsInFlight.add(requestKey);
 if(item)item.querySelectorAll('button').forEach(button=>button.disabled=true);
 notice.textContent='Saving Human Review decision…';
 try{
  const data=await request('/v1/customer/agent/tasks/'+encodeURIComponent(taskId)+'/review',{
   decision:decision,reason_code:reasonCode
  },idempotencyKey);
  reviewIdempotencyKeys.delete(requestKey);
  notice.textContent='Review decision saved. Task status: '+data.task_status+'. Verified Success: no.';
  await loadReviewQueue();
 }catch(error){notice.textContent=error.message}
 finally{
  reviewRequestsInFlight.delete(requestKey);
  if(item)item.querySelectorAll('button').forEach(button=>button.disabled=false);
 }
}
async function loadReviewHistory(taskId,parent){
 try{
  const response=await fetch('/v1/customer/agent/tasks/'+encodeURIComponent(taskId)+'/review-history?limit=50',{credentials:'same-origin'});
  const data=await response.json();
  if(!response.ok)throw new Error(data.detail||'Review history is unavailable.');
  const history=document.createElement('ul');
  for(const event of data.items){
   const entry=document.createElement('li');
   entry.textContent=event.decided_at+' · '+event.decision+' · '+event.reason_code+
    ' · '+event.previous_status+' → '+event.resulting_status;
   history.appendChild(entry);
  }
  if(!data.items.length){
   const entry=document.createElement('li');entry.textContent='No decisions recorded yet.';history.appendChild(entry);
  }
  const old=parent.querySelector('[data-review-history]');
  if(old)old.remove();
  history.dataset.reviewHistory='true';parent.appendChild(history);
 }catch(error){notice.textContent=error.message}
}
let newlyIssuedApiKey=null;
let newlyIssuedKeyTimer=null;
function clearNewlyIssuedKey(){
 newlyIssuedApiKey=null;
 if(newlyIssuedKeyTimer!==null){clearTimeout(newlyIssuedKeyTimer);newlyIssuedKeyTimer=null}
 document.getElementById('new-key-value').value='';
 document.getElementById('new-key-value').type='password';
 const toggle=document.getElementById('toggle-new-key');
 toggle.textContent='Show key';toggle.setAttribute('aria-pressed','false');
 document.getElementById('new-key-panel').hidden=true;
}
document.getElementById('toggle-new-key').addEventListener('click',()=>{
 const field=document.getElementById('new-key-value');
 const visible=field.type==='text';
 field.type=visible?'password':'text';
 const button=document.getElementById('toggle-new-key');
 button.textContent=visible?'Show key':'Hide key';
 button.setAttribute('aria-pressed',String(!visible));
});
document.getElementById('copy-new-key').addEventListener('click',async()=>{
 if(!newlyIssuedApiKey)return;
 const button=document.getElementById('copy-new-key');
 try{
  if(navigator.clipboard&&window.isSecureContext){
   await navigator.clipboard.writeText(newlyIssuedApiKey);
  }else{
   const field=document.getElementById('new-key-value');
   const previousType=field.type;
   let copied=false;
   try{
    field.type='text';field.focus();field.select();
    copied=document.execCommand('copy');
   }finally{
    field.type=previousType;field.setSelectionRange(0,0);
   }
   if(!copied)throw new Error('Clipboard copy was blocked');
  }
  button.textContent='Copied';
 }catch(_){button.textContent='Select and copy the key'}
});
document.getElementById('hide-new-key').addEventListener('click',clearNewlyIssuedKey);
async function copyKeyId(keyId,button){
 const originalText=button.textContent;
 try{
  if(navigator.clipboard&&window.isSecureContext){
   await navigator.clipboard.writeText(keyId);
  }else{
   const field=document.createElement('textarea');
   field.value=keyId;field.setAttribute('readonly','');
   field.style.position='fixed';field.style.opacity='0';
   document.body.appendChild(field);
   let copied=false;
   try{field.select();copied=document.execCommand('copy')}
   finally{field.remove()}
   if(!copied)throw new Error('Clipboard copy was blocked');
  }
  button.textContent='Copied';
 }catch(_){
  button.textContent='Copy unavailable';
 }finally{
  window.setTimeout(()=>{button.textContent=originalText},2000);
 }
}
function apiKeyListErrorMessage(response,data){
 const requestId=response.headers.get('X-JAS-SI-Request-ID')||response.headers.get('X-Request-ID');
 let message;
 if(response.status===401){
  message='Your customer session has expired. Sign in again to view API keys.';
 }else if(response.status===403){
  message='Your customer account is not permitted to manage API keys.';
 }else if(response.status===503){
  const safeDetails=new Set([
   'Customer API key management is not configured',
   'Customer API key management is unavailable',
   'Customer API key management is temporarily unavailable',
   'Customer API keys are temporarily unavailable'
  ]);
  message=safeDetails.has(data.detail)?data.detail:'API-key service is temporarily unavailable.';
 }else{
  message='Could not load API keys (HTTP '+response.status+').';
 }
 return message+(requestId?' (Request ID: '+requestId+')':'');
}
async function loadApiKeys(){
 const list=document.getElementById('key-list');list.replaceChildren();
 try{
  const response=await fetch('/v1/customer/api-keys',{credentials:'same-origin'});
  if(!response.ok){
   let data={};try{data=await response.json()}catch(_){}
   throw new Error(apiKeyListErrorMessage(response,data));
  }
  const data=await response.json();
  for(const key of data.items){
   const item=document.createElement('li');
   const label=document.createElement('span');
   label.textContent=key.key_name+' · '+key.key_prefix+' · '+key.status;
   item.appendChild(label);
   const identity=document.createElement('p');
   identity.textContent='Key ID: '+key.key_id;
   item.appendChild(identity);
   const copy=document.createElement('button');copy.type='button';copy.className='secondary';
   copy.textContent='Copy Key ID';
   copy.addEventListener('click',()=>copyKeyId(key.key_id,copy));
   item.appendChild(copy);
   if(key.status==='active'){
    const button=document.createElement('button');button.type='button';button.className='secondary';button.textContent='Revoke';
    button.addEventListener('click',async()=>{
     if(!window.confirm('Revoke this API key? Any integration using it will stop authenticating.'))return;
     button.disabled=true;
     try{
      await request('/v1/customer/api-keys/'+encodeURIComponent(key.key_id)+'/revoke',{});
      notice.textContent='API key revoked.';
      await loadApiKeys();
     }catch(error){
      notice.textContent=error.message;
      button.disabled=false;
     }
    });
    item.appendChild(button);
   }
   list.appendChild(item);
  }
 }catch(error){notice.textContent=error.message}
}
async function loadAccount(){
 const response=await fetch('/v1/customer/me',{credentials:'same-origin'});
 if(response.ok){showAccount(await response.json());return}
 auth.hidden=false;account.hidden=true;notice.textContent='Sign in or create your JAS-SI account.';
}
document.getElementById('register').addEventListener('submit',async event=>{
 event.preventDefault();notice.textContent='Submitting…';
 try{await request('/v1/customer/register',{email:document.getElementById('reg-email').value,organization_name:document.getElementById('reg-org').value});notice.textContent='If eligible, a verification link has been sent. Check your inbox and spam folder.'}
 catch(error){notice.textContent=error.message}
});
document.getElementById('login').addEventListener('submit',async event=>{
 event.preventDefault();notice.textContent='Submitting…';
 try{await request('/v1/customer/login',{email:document.getElementById('login-email').value});notice.textContent='If an active account exists, a sign-in link has been sent.'}
 catch(error){notice.textContent=error.message}
});
document.getElementById('create-key').addEventListener('submit',async event=>{
 event.preventDefault();notice.textContent='Creating API key…';
 try{
  const data=await request('/v1/customer/api-keys',{
   key_name:document.getElementById('key-name').value,
   scopes:[document.getElementById('key-scope').value],
   expires_in_days:Number(document.getElementById('key-expiry').value)
  });
  clearNewlyIssuedKey();
  newlyIssuedApiKey=data.token;
  document.getElementById('new-key').textContent='This key is displayed once. Copy it and store it securely.';
  document.getElementById('new-key-value').value=newlyIssuedApiKey;
  document.getElementById('new-key-value').type='password';
  document.getElementById('toggle-new-key').textContent='Show key';
  document.getElementById('toggle-new-key').setAttribute('aria-pressed','false');
  document.getElementById('new-key-panel').hidden=false;
  newlyIssuedKeyTimer=window.setTimeout(clearNewlyIssuedKey,5*60*1000);
  document.getElementById('copy-new-key').textContent='Copy API key';
  document.getElementById('key-name').value='';
  await loadApiKeys();notice.textContent='API key created. Copy and store it securely; it will be hidden after five minutes.';
 }catch(error){notice.textContent=error.message}
});
document.getElementById('logout').addEventListener('click',async()=>{
 try{await request('/v1/customer/logout',{});clearNewlyIssuedKey();await loadAccount()}
 catch(error){notice.textContent=error.message}
});
(async()=>{
 const fragment=location.hash.slice(1);history.replaceState(null,'',location.pathname);
 const params=new URLSearchParams(fragment);
 const verification=params.get('verify-email'),login=params.get('login');
 try{
  if(verification){await request('/v1/customer/verify-email',{token:verification});notice.textContent='Email verified. You can now sign in.';auth.hidden=false;account.hidden=true;return}
  if(login){await request('/v1/customer/session',{token:login});await loadAccount();return}
 }catch(error){notice.textContent='This one-time link is invalid or expired. Request a new link.';auth.hidden=false;account.hidden=true;return}
 await loadAccount();
})();
</script></body></html>"""
