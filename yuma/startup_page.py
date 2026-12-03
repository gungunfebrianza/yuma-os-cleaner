"""HTML for the /startup dashboard page. __TOKEN__ and __CHANGES__ are filled in per request."""

STARTUP_PAGE = r"""<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><meta name="yuma-token" content="__TOKEN__"><meta name="yuma-changes" content="__CHANGES__"><title>yuma startup apps</title><style>
:root{--bg:#fafaf8;--fg:#1c1c1a;--mut:#6b6b66;--line:#0002;--card:#fff;--ok:#15803d;--bad:#b91c1c;--warn:#b45309;--acc:#2563eb}
@media (prefers-color-scheme:dark){:root{--bg:#151514;--fg:#e8e8e4;--mut:#9a9a93;--line:#fff3;--card:#1e1e1c;--ok:#4ade80;--bad:#f87171;--warn:#fbbf24;--acc:#60a5fa}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--fg);font:14px/1.5 system-ui,Segoe UI,sans-serif}
main{max-width:1180px;margin:0 auto;padding:1rem 16px 3rem}h1{font-size:1.3rem;margin:.6rem 0}h2{font-size:1rem;margin:0 0 .5rem}
.top{display:flex;justify-content:space-between;align-items:baseline;flex-wrap:wrap;gap:.5rem}.muted{color:var(--mut)}a{color:var(--acc)}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:12px}
section,.card{background:var(--card);border:1px solid var(--line);border-radius:8px;padding:.8rem 1rem;margin:12px 0}.grid .card{margin:0}
.big{font-size:1.7rem;line-height:1.1;font-weight:600;font-variant-numeric:tabular-nums}.banner{border-color:var(--warn);color:var(--warn)}
.bar{display:flex;flex-wrap:wrap;gap:8px;align-items:center;margin:.4rem 0}
input,select,button{font:inherit;color:inherit;background:var(--card);border:1px solid var(--line);border-radius:6px;padding:.25rem .55rem}
button{cursor:pointer}button:disabled{opacity:.45;cursor:not-allowed}button.pri{border-color:var(--acc);color:var(--acc)}
button.danger{border-color:var(--bad);color:var(--bad)}
:focus-visible{outline:2px solid var(--acc);outline-offset:2px}
.tbl-wrap{overflow-x:auto;-webkit-overflow-scrolling:touch}
table{border-collapse:collapse;width:100%}td,th{border-bottom:1px solid var(--line);padding:.35rem .45rem;text-align:left;vertical-align:top}
tbody tr:hover td{background:color-mix(in srgb,var(--fg) 4%,transparent)}
th{cursor:pointer;user-select:none;white-space:nowrap}th.sorted{color:var(--acc)}
.num{text-align:right;font-variant-numeric:tabular-nums}
.tag{display:inline-block;border:1px solid var(--line);border-radius:10px;padding:0 .45rem;font-size:12px;margin:0 .2rem .1rem 0}
.high{color:var(--bad)}.medium{color:var(--warn)}.low{color:var(--ok)}.keep{color:var(--ok)}.optional{color:var(--acc)}.flag{color:var(--bad);border-color:var(--bad)}
.sw{min-width:3.4rem;font-weight:600}.sw.on{color:var(--ok);border-color:var(--ok)}.off-row td{opacity:.6}.note{font-size:12px;color:var(--mut)}
.cmd-row{display:flex;align-items:baseline;gap:6px;flex-wrap:wrap}
.copy{font-size:11px;padding:0 6px;color:var(--mut)}
.confirm-bar{display:flex;flex-wrap:wrap;gap:8px;align-items:center;background:color-mix(in srgb,var(--acc) 8%,var(--card));border:1px solid var(--acc);border-radius:8px;padding:.55rem .8rem;margin:.5rem 0}
.confirm-bar[hidden]{display:none}
.bars{display:flex;align-items:flex-end;gap:4px;height:70px;margin:.4rem 0}.bars div{flex:1;min-width:6px;background:var(--acc);border-radius:2px 2px 0 0;opacity:.8}
.faster{color:var(--ok)}.slower{color:var(--bad)}.unclear{color:var(--warn)}
.toast{position:fixed;right:16px;bottom:16px;max-width:440px;background:var(--card);border:1px solid var(--acc);border-radius:8px;padding:.65rem .9rem;box-shadow:0 6px 24px #0003;display:flex;gap:10px;align-items:flex-start}
.toast[hidden]{display:none}.toast-body{flex:1;white-space:pre-wrap}.toast-act{display:flex;gap:6px;align-items:center}
@media (prefers-reduced-motion:reduce){*{transition:none!important;animation:none!important}}
</style></head><body><main>
<div class="top"><h1>Startup apps</h1><div class="muted"><a href="/">live</a> &middot; <a href="/report">report</a> &middot; <a href="/api/startup">json</a></div></div>
<div id="banner" class="card banner" role="status" aria-live="polite" hidden></div>
<div class="grid">
 <div class="card"><div class="muted">Enabled</div><div id="c-en" class="big">-</div></div>
 <div class="card"><div class="muted">Est. boot delay</div><div id="c-sec" class="big">-</div></div>
 <div class="card"><div class="muted">High impact</div><div id="c-hi" class="big">-</div></div>
 <div class="card"><div class="muted">Flagged</div><div id="c-fl" class="big">-</div></div>
 <div class="card"><div class="muted">Broken</div><div id="c-dead" class="big">-</div></div>
</div>
<section id="sugg-box" hidden><h2>Suggestions <span class="muted">(reversible)</span></h2><div id="sugg"></div>
 <div class="bar"><button id="sugg-all" class="pri">Disable all suggested</button><button id="sugg-broken">Disable broken only</button></div></section>
<section><div class="bar">
 <input id="q" placeholder="Filter by name, publisher, command  (/)" size="32" aria-label="Filter startup entries">
 <select id="f-src" aria-label="Filter by source"><option value="">all sources</option></select>
 <select id="f-state" aria-label="Filter by state"><option value="">any state</option><option value="on">enabled</option><option value="off">disabled</option><option value="flag">flagged</option><option value="dead">broken</option><option value="opt">optional</option></select>
 <span class="muted" id="count"></span>
 <span style="flex:1"></span>
 <button id="bulk-off" class="chg">Disable selected</button><button id="bulk-on" class="chg">Enable selected</button>
 <button id="undo" class="chg">Undo last</button><button id="refresh">Rescan</button>
</div>
<div class="bar"><span class="muted">Profile</span><select id="prof" aria-label="Profile"></select>
 <button id="prof-prev">Preview</button><button id="prof-apply" class="chg pri">Apply</button>
 <button id="prof-save" class="chg">Save current as...</button><button id="prof-del" class="chg">Delete</button><span class="muted" id="prof-about"></span></div>
<div id="confirm-bar" class="confirm-bar" role="region" aria-live="polite" hidden>
 <span id="confirm-msg" style="flex:1"></span>
 <input id="confirm-input" placeholder="Profile name (1-40 chars)" hidden>
 <button id="confirm-ok" class="pri">Confirm</button>
 <button id="confirm-cancel">Cancel</button>
</div>
<div class="tbl-wrap"><table><thead><tr><th><input type="checkbox" id="all" aria-label="Select all visible"></th>
<th data-s="state" tabindex="0">State</th><th data-s="name" tabindex="0">Name</th><th data-s="source" tabindex="0">Source</th>
<th data-s="publisher" tabindex="0">Publisher</th><th data-s="ram" class="num" tabindex="0">RAM now</th><th data-s="impact" tabindex="0">Impact</th><th data-s="verdict" tabindex="0">Verdict</th></tr></thead><tbody id="rows"></tbody></table></div></section>
<section><h2>Boot time <span class="muted" id="boot-sub"></span></h2><div id="boot-bars" class="bars"></div><div id="boot-eff" class="note"></div></section>
<section><h2>Change log</h2><div id="log" class="note">none</div></section>
</main>
<div id="toast" class="toast" role="status" aria-live="polite" hidden>
 <div id="toast-body" class="toast-body"></div>
 <div class="toast-act"><button id="toast-undo" class="pri" hidden>Undo</button><button id="toast-x" aria-label="Dismiss">&times;</button></div>
</div><script nonce="__NONCE__">
const TOKEN="__TOKEN__",CHANGES="__CHANGES__"==="1";
const $=id=>document.getElementById(id);
let V=null,sortKey="impact",sortDir=1,picked=new Set(),busy=false,pendingConfirm=null;
const RANK={high:0,medium:1,low:2,unknown:3};
const COL_LABELS={state:'State',name:'Name',source:'Source',publisher:'Publisher',ram:'RAM now',impact:'Impact',verdict:'Verdict'};
function el(tag,text,cls){const e=document.createElement(tag);if(text!=null)e.textContent=text;if(cls)e.className=cls;return e}
function toast(msg,canUndo){
 $('toast-body').textContent=msg;$('toast-undo').hidden=!(canUndo&&V&&V.allow_changes);
 $('toast').hidden=false;clearTimeout(toast.h);toast.h=setTimeout(()=>$('toast').hidden=true,10000)}
$('toast-x').onclick=()=>$('toast').hidden=true;
$('toast-undo').onclick=()=>{$('toast').hidden=true;act('/api/startup/undo',{count:1},'reverted',false)};
function ago(t){const s=Math.max(0,Date.now()/1000-t);return s<90?Math.round(s)+'s ago':s<5400?Math.round(s/60)+'m ago':(s/3600).toFixed(1)+'h ago'}
function closeConfirm(){pendingConfirm=null;$('confirm-bar').hidden=true;$('confirm-input').hidden=true;$('confirm-input').value=''}
function askConfirm(msg,onOk,{danger=false,promptInput=false,okLabel='Confirm'}={}){
 $('confirm-msg').textContent=msg;$('confirm-ok').textContent=okLabel;
 $('confirm-ok').className=danger?'danger':'pri';
 $('confirm-input').hidden=!promptInput;$('confirm-input').value='';
 pendingConfirm=onOk;$('confirm-bar').hidden=false;
 (promptInput?$('confirm-input'):$('confirm-ok')).focus()}
$('confirm-cancel').onclick=closeConfirm;
$('confirm-ok').onclick=()=>{if(!pendingConfirm)return;const fn=pendingConfirm,val=$('confirm-input').value.trim();closeConfirm();fn(val)};
$('confirm-input').onkeydown=e=>{if(e.key==='Enter')$('confirm-ok').click();if(e.key==='Escape')closeConfirm()};
async function api(path,body){
 const r=await fetch(path,body?{method:'POST',headers:{'Content-Type':'application/json','X-Yuma-Token':TOKEN},body:JSON.stringify(body)}:{});
 const d=await r.json().catch(()=>({error:'bad response'}));if(!r.ok)throw new Error(d.error||('HTTP '+r.status));return d}
function summarize(res){const bad=res.filter(r=>!r.ok);const ok=res.length-bad.length;
 return (ok?ok+' done. ':'')+bad.map(r=>r.message).join('\n')}
async function act(path,body,label,showUndo=true,btn=null){
 if(busy)return;busy=true;const oldTxt=btn?btn.textContent:'';
 if(btn){btn.disabled=true;btn.textContent='...'}
 document.body.style.cursor='progress';
 try{const d=await api(path,body);if(d.view){V=d.view;render()}
  const didChange=!body.dry_run&&showUndo&&Array.isArray(d.results)&&d.results.some(r=>r.ok&&r.status==='changed');
  toast((body.dry_run?'[preview] ':'')+(summarize(d.results||[])||label||'done'),didChange)}
 catch(e){toast('Failed: '+e.message,false)}
 finally{busy=false;document.body.style.cursor='';if(btn){btn.textContent=oldTxt;btn.disabled=false}}}
function visible(){
 const q=$('q').value.toLowerCase(),src=$('f-src').value,st=$('f-state').value;
 return V.items.filter(i=>(!src||i.source===src)&&(!q||(i.name+' '+i.publisher+' '+i.command+' '+i.category).toLowerCase().includes(q))
  &&(!st||(st==='on'?i.enabled:st==='off'?!i.enabled:st==='flag'?i.suspicious.length:st==='dead'?i.dead:i.verdict==='optional')))}
function renderBoot(){
 const B=V.boot,bars=$('boot-bars'),ef=$('boot-eff');bars.replaceChildren();ef.replaceChildren();
 if(!B||!B.count){$('boot-sub').textContent='';ef.appendChild(el('div','No boot timings yet. Run `yuma startup probe install` once and yuma times every sign-in; verdicts appear after a few boots.'));return}
 const rows=B.boots.filter(b=>b.value_s!=null).reverse(),mx=Math.max(...rows.map(b=>b.value_s),1);
 rows.forEach(b=>{const d=document.createElement('div');d.style.height=Math.max(4,b.value_s/mx*100)+'%';d.title=new Date(b.boot_start*1000).toLocaleString()+': '+b.value_s+' s, '+(b.enabled==null?'?':b.enabled)+' apps on';bars.appendChild(d)});
 const r=B.recent,o=B.older;$('boot-sub').textContent='settle time after sign-in ('+B.metric+'), last '+r.n+': median '+r.median+' s'+(o.n?' (before: '+o.median+' s)':'');
 if(!B.effects.length)ef.appendChild(el('div','Change something above and boot a few times: yuma will tell you what it saved.'));
 B.effects.forEach(e=>ef.appendChild(el('div',new Date(e.ts*1000).toLocaleDateString()+'  '+e.text+(e.estimated_s?'  (estimated '+(e.estimated_s>0?'-':'+')+Math.abs(e.estimated_s)+' s)':''),e.verdict)))}
const hb=n=>n>=1073741824?(n/1073741824).toFixed(1)+' GB':n>=1048576?(n/1048576).toFixed(0)+' MB':(n/1024).toFixed(0)+' KB';
const val=(i,k)=>k==='ram'?-(i.ram||0):k==='state'?(i.enabled?0:1):k==='impact'?RANK[i.impact]:(i[k]||'').toString().toLowerCase();
function updateSortHeaders(){
 document.querySelectorAll('th[data-s]').forEach(th=>{const k=th.dataset.s,on=k===sortKey;
  th.classList.toggle('sorted',on);th.setAttribute('aria-sort',on?(sortDir>0?'ascending':'descending'):'none');
  th.textContent=COL_LABELS[k]+(on?(sortDir>0?' \u25B2':' \u25BC'):'')})}
function render(){
 const c=V.cost;$('c-en').textContent=c.enabled;$('c-sec').textContent='~'+c.est_seconds+' s';$('c-hi').textContent=c.high;$('c-fl').textContent=c.suspicious;$('c-dead').textContent=c.dead;
 const b=$('banner');const msgs=[];
 if(!V.allow_changes)msgs.push('Read-only. Start with `yuma serve --allow-changes` to turn entries on and off here.');
 else if(!V.admin)msgs.push('Not elevated: machine-wide entries (HKLM, services, system tasks) are locked. Run yuma as administrator to change them.');
 b.hidden=!msgs.length;b.textContent=msgs.join(' ');
 document.querySelectorAll('.chg').forEach(x=>x.disabled=!V.allow_changes);
 const sel=$('f-src');if(sel.options.length===1)[...new Set(V.items.map(i=>i.source))].sort().forEach(s=>sel.appendChild(el('option',s)));
 updateSortHeaders();
 const items=visible().sort((a,b)=>{const x=val(a,sortKey),y=val(b,sortKey);return (x<y?-1:x>y?1:a.name.localeCompare(b.name))*sortDir});
 $('count').textContent=items.length+' of '+V.items.length;
 const tb=$('rows');tb.replaceChildren();
 if(!items.length){
  const tr=document.createElement('tr'),td=el('td','','muted');td.colSpan=8;
  td.appendChild(document.createTextNode('No startup entries match your current filter. '));
  const rst=el('button','Reset filters');rst.onclick=()=>{$('q').value='';$('f-src').value='';$('f-state').value='';render()};
  td.appendChild(rst);tr.appendChild(td);tb.appendChild(tr);
 }
 items.forEach(i=>{const tr=document.createElement('tr');if(!i.enabled)tr.className='off-row';
  const c0=el('td');if(i.can_toggle){const cb=document.createElement('input');cb.type='checkbox';cb.checked=picked.has(i.key);cb.ariaLabel='Select '+i.name;cb.onchange=()=>{cb.checked?picked.add(i.key):picked.delete(i.key)};c0.appendChild(cb)}tr.appendChild(c0);
  const c1=el('td');if(i.can_toggle){const sw=el('button',i.enabled?'ON':'OFF','sw '+(i.enabled?'on':''));
   const locked=!V.allow_changes||(i.needs_admin&&!V.admin);sw.disabled=locked;
   sw.title=!V.allow_changes?'read-only mode':i.needs_admin&&!V.admin?'needs administrator':i.protected&&i.enabled?'protected: cannot be turned off here':'click to '+(i.enabled?'disable':'enable');
   if(i.protected&&i.enabled)sw.disabled=true;
   sw.onclick=()=>act('/api/startup/toggle',{key:i.key,enabled:!i.enabled},null,true,sw);c1.appendChild(sw)}else c1.appendChild(el('span','inspect','muted'));tr.appendChild(c1);
  const c2=el('td');c2.appendChild(el('div',i.name));
  if(i.command){const cr=el('div','','cmd-row');
   cr.appendChild(el('span',i.command.length>110?i.command.slice(0,110)+'...':i.command,'note'));
   const cp=el('button','Copy','copy');cp.title='Copy full command';
   cp.onclick=()=>{if(navigator.clipboard)navigator.clipboard.writeText(i.command).then(()=>{cp.textContent='Copied';setTimeout(()=>cp.textContent='Copy',1200)}).catch(()=>{})};
   cr.appendChild(cp);c2.appendChild(cr)}
  if(i.note)c2.appendChild(el('div',i.note,'note'));
  i.suspicious.forEach(s=>c2.appendChild(el('span',s,'tag flag')));if(i.dead)c2.appendChild(el('span','target missing','tag flag'));
  if(i.protected)c2.appendChild(el('span','protected','tag'));if(i.needs_admin&&i.can_toggle)c2.appendChild(el('span','admin','tag'));
  if(i.unused_days)c2.appendChild(el('span','unused '+i.unused_days+' d','tag'));if(i.duplicates)c2.appendChild(el('span','duplicate','tag'));tr.appendChild(c2);
  tr.appendChild(el('td',i.source+' / '+i.scope));
  tr.appendChild(el('td',i.publisher||(i.signed===false?'unsigned':'-'),i.signed===false?'high':''));
  tr.appendChild(el('td',i.ram?hb(i.ram)+(i.ram_procs>1?' ('+i.ram_procs+' procs)':''):'-','num'+(i.ram>=314572800?' medium':'')));
  tr.appendChild(el('td',i.impact+(i.impact_ms?' ('+(i.impact_source==='estimate'||!i.impact_source?'~':'')+(i.impact_ms/1000).toFixed(1)+' s'+(i.impact_source&&i.impact_source!=='estimate'?', '+i.impact_source:'')+')':''),i.impact));
  tr.appendChild(el('td',i.verdict+(i.category!=='other'?' / '+i.category:''),i.verdict));tb.appendChild(tr)});
 const sb=$('sugg-box'),sg=$('sugg');sg.replaceChildren();sb.hidden=!V.suggestions.length||!V.allow_changes;
 V.suggestions.slice(0,12).forEach(s=>sg.appendChild(el('div',s.name+': '+s.why,'note')));
 if(V.suggestions.length>12)sg.appendChild(el('div','...and '+(V.suggestions.length-12)+' more','note'));
 const ps=$('prof'),cur=ps.value;ps.replaceChildren();V.profiles.forEach(p=>{const o=el('option',p.name+(p.builtin?'':' (saved)'));o.value=p.name;ps.appendChild(o)});if(cur)ps.value=cur;profAbout();
 renderBoot();const lg=$('log');lg.replaceChildren();if(!V.log.length)lg.textContent='none';
 V.log.forEach(e=>lg.appendChild(el('div',ago(e.ts)+'  '+e.action+(e.dry_run?' [preview]':'')+'  '+e.name+'  '+(e.dry_run?'':e.undone?'undone':e.ok?'ok':'FAILED '+(e.detail||'')),'note')))}
function profAbout(){const p=V&&V.profiles.find(x=>x.name===$('prof').value);$('prof-about').textContent=p?p.about:''}
function chosen(){return V.items.filter(i=>picked.has(i.key)&&i.can_toggle)}
async function load(refresh){const btn=$('refresh');if(refresh){btn.disabled=true;btn.textContent='Scanning...'}
 try{V=await api('/api/startup'+(refresh?'?refresh=1':''));render()}
 catch(e){toast('Scan failed: '+e.message,false)}
 finally{btn.disabled=false;btn.textContent='Rescan'}}
$('refresh').onclick=()=>load(true);['q','f-src','f-state'].forEach(id=>$(id).oninput=()=>V&&render());
$('all').onchange=e=>{visible().filter(i=>i.can_toggle).forEach(i=>e.target.checked?picked.add(i.key):picked.delete(i.key));render()};
document.querySelectorAll('th[data-s]').forEach(th=>{
 const go=()=>{const k=th.dataset.s;sortDir=sortKey===k?-sortDir:1;sortKey=k;render()};
 th.onclick=go;th.onkeydown=e=>{if(e.key==='Enter'||e.key===' '){e.preventDefault();go()}}});
document.addEventListener('keydown',e=>{
 if(e.key==='/'&&document.activeElement!==$('q')&&document.activeElement.tagName!=='INPUT'){e.preventDefault();$('q').focus();$('q').select()}
 else if(e.key==='Escape'){if(!$('confirm-bar').hidden)closeConfirm();else if($('q').value){$('q').value='';render()}}});
function bulk(on){const c=chosen();if(!c.length)return toast('Tick some rows first.',false);
 askConfirm((on?'Enable ':'Disable ')+c.length+' selected entries? (Undo restores them.)',
  ()=>act('/api/startup/bulk',{changes:c.map(i=>({key:i.key,enabled:on}))}).then(()=>picked.clear()),
  {okLabel:on?'Enable':'Disable'})}
$('bulk-off').onclick=()=>bulk(false);$('bulk-on').onclick=()=>bulk(true);
$('undo').onclick=()=>askConfirm('Revert the last startup change?',()=>act('/api/startup/undo',{count:1},'reverted',false),{okLabel:'Undo'});
$('prof').onchange=profAbout;
$('prof-prev').onclick=()=>act('/api/startup/profile/apply',{name:$('prof').value,dry_run:true},'nothing to change',false,$('prof-prev'));
$('prof-apply').onclick=()=>askConfirm('Apply profile "'+$('prof').value+'"? Preview first if unsure.',
 ()=>act('/api/startup/profile/apply',{name:$('prof').value},'nothing to change',true,$('prof-apply')),{okLabel:'Apply profile'});
$('prof-save').onclick=()=>askConfirm('Save the current startup on/off state as a profile:',
 n=>{if(n)act('/api/startup/profile/save',{name:n},'saved '+n,false,$('prof-save'))},{promptInput:true,okLabel:'Save'});
$('prof-del').onclick=()=>{const p=V.profiles.find(x=>x.name===$('prof').value);if(!p||p.builtin)return toast('Built-in profiles cannot be deleted.',false);
 askConfirm('Delete saved profile "'+p.name+'"?',()=>act('/api/startup/profile/delete',{name:p.name},'deleted',false,$('prof-del')),{danger:true,okLabel:'Delete'})};
function suggested(brokenOnly){const keys=V.suggestions.filter(s=>!brokenOnly||s.why.startsWith('broken')).map(s=>s.key);
 if(!keys.length)return toast('Nothing matches.',false);
 askConfirm('Disable '+keys.length+' suggested entr'+(keys.length===1?'y':'ies')+'? (Reversible via Undo.)',
  ()=>act('/api/startup/bulk',{changes:keys.map(k=>({key:k,enabled:false}))}),{okLabel:'Disable'})}
$('sugg-all').onclick=()=>suggested(false);$('sugg-broken').onclick=()=>suggested(true);
load(false);
</script></body></html>
"""
