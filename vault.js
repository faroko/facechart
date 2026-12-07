/* FaceChart vault: all data encrypted with AES-GCM 256 in IndexedDB.
   Data key (DEK) is random, wrapped by a key derived from the PIN (PBKDF2-SHA256)
   and separately by a key derived from the recovery code. */
(function(){
const ITER=600000,PINLEN=6;
const te=new TextEncoder(),td=new TextDecoder();
const b64=u=>btoa(String.fromCharCode(...new Uint8Array(u)));
const ub64=s=>Uint8Array.from(atob(s),c=>c.charCodeAt(0));
const rnd=n=>crypto.getRandomValues(new Uint8Array(n));
let idb,DEK=null,meta=null;

function open(){return new Promise((res,rej)=>{const r=indexedDB.open('facechart',1);
 r.onupgradeneeded=()=>{const d=r.result;d.createObjectStore('kv');d.createObjectStore('photos')};
 r.onsuccess=()=>res(r.result);r.onerror=()=>rej(r.error)})}
function tx(store,mode,fn){return new Promise((res,rej)=>{const t=idb.transaction(store,mode),s=t.objectStore(store);let out;const q=fn(s);if(q)q.onsuccess=()=>{out=q.result};t.oncomplete=()=>res(out);t.onerror=t.onabort=()=>rej(t.error)})}
const get=(st,k)=>tx(st,'readonly',s=>s.get(k));
const put=(st,k,v)=>tx(st,'readwrite',s=>s.put(v,k));
const del=(st,k)=>tx(st,'readwrite',s=>s.delete(k));
const keys=st=>tx(st,'readonly',s=>s.getAllKeys());

async function kek(secret,salt){
 const base=await crypto.subtle.importKey('raw',te.encode(secret),'PBKDF2',false,['deriveKey']);
 return crypto.subtle.deriveKey({name:'PBKDF2',salt,iterations:ITER,hash:'SHA-256'},base,{name:'AES-GCM',length:256},false,['wrapKey','unwrapKey']);
}
async function wrap(secret){const salt=rnd(16),iv=rnd(12),k=await kek(secret,salt);
 return {salt:b64(salt),iv:b64(iv),ct:b64(await crypto.subtle.wrapKey('raw',DEK,k,{name:'AES-GCM',iv}))}}
async function unwrap(secret,w){const k=await kek(secret,ub64(w.salt));
 return crypto.subtle.unwrapKey('raw',ub64(w.ct),k,{name:'AES-GCM',iv:ub64(w.iv)},{name:'AES-GCM',length:256},true,['encrypt','decrypt','wrapKey','unwrapKey'])}
async function enc(bytes){const iv=rnd(12);return {iv:b64(iv),ct:await crypto.subtle.encrypt({name:'AES-GCM',iv},DEK,bytes)}}
async function dec(o){return crypto.subtle.decrypt({name:'AES-GCM',iv:ub64(o.iv)},DEK,o.ct)}
const normCode=s=>String(s||'').toUpperCase().replace(/[^A-Z0-9]/g,'');
function newCode(){const A='ABCDEFGHJKLMNPQRSTUVWXYZ23456789',r=rnd(20);let s='';for(let i=0;i<20;i++){s+=A[r[i]%32];if(i%4===3&&i<19)s+='-'}return s}

/* ---- data API used by the app ---- */
let chain=Promise.resolve(),pending=null;
function saveDb(db){pending=JSON.stringify(db);chain=chain.then(async()=>{if(pending===null)return;const j=pending;pending=null;await put('kv','db',await enc(te.encode(j)))}).catch(e=>{console.error(e);alertSave()});return chain}
let warned=false;function alertSave(){if(warned)return;warned=true;alert('Údaje sa nepodarilo uložiť. Skontrolujte voľné miesto v zariadení.')}
async function loadDb(){const o=await get('kv','db');if(!o)return null;return JSON.parse(td.decode(await dec(o)))}
async function putPhoto(blob){const id='p'+Date.now().toString(36)+b64(rnd(6)).replace(/[^a-z0-9]/gi,'');const o=await enc(await blob.arrayBuffer());o.type=blob.type;await put('photos',id,o);return id}
const urls={};
async function photoUrl(id){if(urls[id])return urls[id];const o=await get('photos',id);if(!o)return '';urls[id]=URL.createObjectURL(new Blob([await dec(o)],{type:o.type||'image/jpeg'}));return urls[id]}
function hydrate(root){return Promise.all([...root.querySelectorAll('img[data-pid]')].map(async im=>{if(!im.dataset.pid)return;if(urls[im.dataset.pid]){if(im.src!==urls[im.dataset.pid])im.src=urls[im.dataset.pid];im.dataset.ok=1}else{const u=await photoUrl(im.dataset.pid);if(u){im.src=u;im.dataset.ok=1}}if(im.src&&im.decode)try{await im.decode()}catch(e){}}))}
function usedPhotos(db){const used=new Set();const walk=(f,sm)=>{(sm||[]).forEach(x=>x&&x.img&&used.add(x.img));if(!f)return;const p=f.photos;if(p)for(const k of ['pred','po'])(p[k]||[]).forEach(x=>x.pid&&used.add(x.pid));const pr=f.prods||{};for(const k in pr)for(const n in pr[k])(pr[k][n]||[]).forEach(b=>b&&b.img&&used.add(b.img))};
 (db.clients||[]).forEach(c=>{(c.recs||[]).forEach(r=>walk(r.f,r.sm));if(c.draft)walk(c.draft.f,c.draft.sm)});return used}
async function gcPhotos(db){const used=usedPhotos(db);
 for(const k of await keys('photos'))if(!used.has(k))await del('photos',k)}
function flush(){return chain}
/* ---- backup: a copy of the already-encrypted data plus the wrapped keys; opens only with the PIN or recovery code valid when it was made ---- */
const bufB64=buf=>{const u=new Uint8Array(buf);let s='';for(let i=0;i<u.length;i+=0x8000)s+=String.fromCharCode.apply(null,u.subarray(i,i+0x8000));return btoa(s)};
/* sub: optional plain db with only some workplaces (partial backup); it is encrypted with this device's key and carries only its own photos */
async function exportBackup(sub){await flush();const m=await get('kv','meta');let d,used=null;const ph={};
 if(sub){d=await enc(te.encode(JSON.stringify(sub)));used=usedPhotos(sub)}else d=await get('kv','db');
 for(const k of await keys('photos')){if(used&&!used.has(k))continue;const o=await get('photos',k);ph[k]={iv:o.iv,ct:bufB64(o.ct),type:o.type}}
 const out={facechart:1,created:new Date().toISOString(),meta:{v:m.v,pin:m.pin,rec:m.rec},db:d?{iv:d.iv,ct:bufB64(d.ct)}:null,photos:ph};if(sub)out.part=1;
 return new Blob([JSON.stringify(out)],{type:'application/octet-stream'})}
async function readBackup(file){let o;try{o=JSON.parse(await file.text())}catch(e){throw new Error('Súbor nie je záloha FaceChart.')}if(!o||o.facechart!==1||!o.meta)throw new Error('Súbor nie je záloha FaceChart.');return o}
/* keep: this device's form settings {set,prac}; they replace the backup's unless adopt is set and the backup is a full one with settings.
   Workplaces used by the backup's records are always added, so its records keep a valid choice in the menu. */
async function importBackup(o,secret,keep,adopt){await flush();let key=null;
 try{key=await unwrap(secret,o.meta.pin)}catch(e){try{key=await unwrap(normCode(secret),o.meta.rec)}catch(e2){}}
 if(!key)throw new Error('PIN ani záchranný kód k tejto zálohe nesedí.');
 const test=o.db?await crypto.subtle.decrypt({name:'AES-GCM',iv:ub64(o.db.iv)},key,ub64(o.db.ct)).catch(()=>null):true;if(!test)throw new Error('Záloha je poškodená.');
 let dbo=o.db?{iv:o.db.iv,ct:ub64(o.db.ct).buffer}:null;
 if(o.db&&keep&&keep.set){const d=JSON.parse(td.decode(test));
  if(!(adopt&&!o.part&&d.set&&d.set.vol)){const bp=d.prac||[],used=new Set();for(const c of (d.clients||[]))for(const r of (c.recs||[]))if(r.f&&r.f.p_prac)used.add(r.f.p_prac);
   d.set=keep.set;d.prac=[...(keep.prac||[])];for(const p of bp)if(p&&used.has(p)&&!d.prac.includes(p))d.prac.push(p)}
  else if(keep.set.backup)d.set.backup=keep.set.backup;
  const iv=rnd(12);dbo={iv:b64(iv),ct:await crypto.subtle.encrypt({name:'AES-GCM',iv},key,te.encode(JSON.stringify(d)))}}
 await tx('photos','readwrite',s=>s.clear());await del('kv','db');
 for(const k in o.photos){const p=o.photos[k];await put('photos',k,{iv:p.iv,ct:ub64(p.ct).buffer,type:p.type})}
 if(dbo)await put('kv','db',dbo);
 meta={v:1,pin:o.meta.pin,rec:o.meta.rec,fails:0};await put('kv','meta',meta);return true}
/* open a backup with its own PIN/recovery code and return plain data, for merging into this device (re-encrypted here with this device's key) */
async function openBackup(o,secret){let key=null;
 try{key=await unwrap(secret,o.meta.pin)}catch(e){try{key=await unwrap(normCode(secret),o.meta.rec)}catch(e2){}}
 if(!key)throw new Error('PIN ani záchranný kód k tejto zálohe nesedí.');
 const d=o.db?await crypto.subtle.decrypt({name:'AES-GCM',iv:ub64(o.db.iv)},key,ub64(o.db.ct)).catch(()=>null):null;if(o.db&&!d)throw new Error('Záloha je poškodená.');
 const db=d?JSON.parse(td.decode(d)):null;
 const photo=async id=>{const p=o.photos&&o.photos[id];if(!p)return null;try{return new Blob([await crypto.subtle.decrypt({name:'AES-GCM',iv:ub64(p.iv)},key,ub64(p.ct))],{type:p.type||'image/jpeg'})}catch(e){return null}};
 return {db,photo}}
window.FCV={saveDb,putPhoto,hydrate,photoUrl,flush,lock,lockUI,changePin,exportBackup,readBackup,importBackup,openBackup,restoreUI};

/* ---- lock screen ---- */
const L=document.getElementById('lock'),A=document.getElementById('app');
const $=id=>document.getElementById(id);
let mode,first='',buf='',busy=false;
function show(m,msg){mode=m;buf='';$('lk_msg').textContent=msg||'';
 const t={unlock:'Zadajte PIN',set1:'Zvoľte si PIN (6 číslic)',set2:'Zopakujte PIN',old:'Zadajte súčasný PIN',new1:'Zadajte nový PIN',new2:'Zopakujte nový PIN'}[m];
 $('lk_title').textContent=m==='restore'?'Obnovenie zo zálohy':(t||'');$('lk_pad').hidden=!t;$('lk_dots').hidden=!t;$('lk_code').hidden=m!=='code';$('lk_rec').hidden=m!=='rec';
 $('lk_forgot').hidden=m!=='unlock';$('lk_rs').hidden=m!=='restore';$('lk_restore').hidden=m!=='set1';$('lk_cancel').hidden=!(m==='old'||m==='new1'||m==='new2');dots()}
function dots(){$('lk_dots').innerHTML=Array.from({length:PINLEN},(_,i)=>`<i class="${i<buf.length?'on':''}"></i>`).join('')}
function key(d){if(busy||$('lk_pad').hidden)return;if(d==='del'){buf=buf.slice(0,-1);dots();return}if(buf.length>=PINLEN)return;buf+=d;dots();if(buf.length===PINLEN)setTimeout(done,120)}
async function wait(){const f=meta.fails||0;if(f<5)return 0;const sec=Math.min(30*2**(f-5),3600);const left=Math.ceil(((meta.failAt||0)+sec*1000-Date.now())/1000);return left>0?left:0}
async function done(){const p=buf;buf='';busy=true;$('lk_msg').textContent='Overujem…';
 try{
 if(mode==='unlock'){const w=await wait();if(w){$('lk_msg').textContent=`Príliš veľa pokusov. Skúste o ${w} s.`;return}
  try{DEK=await unwrap(p,meta.pin)}catch(e){meta.fails=(meta.fails||0)+1;meta.failAt=Date.now();await put('kv','meta',meta);const w2=await wait();show('unlock',w2?`Nesprávny PIN. Ďalší pokus o ${w2} s.`:`Nesprávny PIN (${meta.fails}. pokus).`);return}
  if(meta.fails){meta.fails=0;await put('kv','meta',meta)}await start();return}
 if(mode==='set1'||mode==='new1'){if(/^(\d)\1+$/.test(p)||'0123456789'.includes(p)||'9876543210'.includes(p)){show(mode,'Príliš jednoduchý PIN, zvoľte iný.');return}first=p;show(mode==='set1'?'set2':'new2');return}
 if(mode==='set2'){if(p!==first){show('set1','PIN sa nezhoduje, skúste znova.');return}
  DEK=await crypto.subtle.generateKey({name:'AES-GCM',length:256},true,['encrypt','decrypt','wrapKey','unwrapKey']);
  const code=newCode();meta={v:1,pin:await wrap(p),rec:await wrap(normCode(code)),fails:0};await put('kv','meta',meta);
  $('lk_codev').textContent=code;show('code');return}
 if(mode==='old'){try{await unwrap(p,meta.pin);show('new1')}catch(e){show('old','Nesprávny PIN.')}return}
 if(mode==='new2'){if(p!==first){show('new1','PIN sa nezhoduje, skúste znova.');return}meta.pin=await wrap(p);meta.fails=0;await put('kv','meta',meta);
  if(afterPin){const f=afterPin;afterPin=null;f()}else{L.hidden=true;A.hidden=false;window.FCtoast&&FCtoast('PIN je zmenený.')}return}
 }finally{busy=false}
}
let afterPin=null,started=false;
async function start(){L.hidden=true;A.hidden=false;if(started)return;started=true;
 const db=await loadDb();if(db)gcPhotos(db).catch(()=>{});window.FC_MAIN(db);armIdle()}
let locking=false;
function lock(){if(locking)return;locking=true;FCV.flush().then(()=>location.reload(),()=>location.reload())}
function changePin(){A.hidden=true;L.hidden=false;show('old')}
/* auto-lock settings (minutes, 0 = never). Not secret, so kept in localStorage; the data key lives only in memory,
   so closing the app (or the OS killing it) always locks, whatever is set here. */
const LK_IDLE=[2,5,10,15,30,60,0],LK_AWAY=[1,5,15,30,60,0];
function lkGet(){let o={};try{o=JSON.parse(localStorage.getItem('fc-lock')||'{}')||{}}catch(e){}
 return {idle:LK_IDLE.includes(o.idle)?o.idle:5,away:LK_AWAY.includes(o.away)?o.away:1}}
let LK=lkGet();
const lkDur=m=>m===60?'1 hodine':m===1?'1 minúte':m+' minútach';
function lkNote(){const n=$('locknote');if(!n)return;
 n.textContent='Údaje sú šifrované a uložené len v tomto zariadení. '+(LK.idle?`Aplikácia sa po ${lkDur(LK.idle)} nečinnosti zamkne.`:'Pri nečinnosti sa aplikácia nezamyká.')+(LK.away?'':' Po odchode z aplikácie ostáva odomknutá, kým ju nezavriete.')}
function armIdle(){let last=Date.now(),hid=0;
 ['pointerdown','keydown','scroll','input'].forEach(e=>addEventListener(e,()=>{last=Date.now()},{passive:true,capture:true}));
 /* timestamps instead of one long timer: timers are paused or delayed while the app is in the background */
 setInterval(()=>{if(!document.hidden&&LK.idle&&Date.now()-last>LK.idle*60000)lock()},5000);
 document.addEventListener('visibilitychange',()=>{if(document.hidden){hid=Date.now();FCV.flush();return}
  if(hid&&LK.away&&Date.now()-hid>LK.away*60000){lock();return}
  hid=0;last=Date.now()})}
/* settings dialog */
function lkSync(){const keep=$('lkopen').checked;$('lkidle').disabled=$('lkaway').disabled=keep;
 const idle=keep?0:+$('lkidle').value,away=keep?0:+$('lkaway').value;
 $('lkwarn').hidden=!!(idle&&away);
 $('lkwarn').textContent=!idle&&!away?'Aplikácia ostane odomknutá, kým ju nezavriete. Údaje klientov uvidí každý, kto vezme do ruky odomknutý telefón či počítač. Majte zapnutý zámok obrazovky zariadenia a pri odchode od neho aplikáciu zamknite ručne (Menu → Zamknúť).'
  :!idle?'Bez zamknutia pri nečinnosti ostanú údaje klientov na obrazovke, aj keď zariadenie necháte ležať. Majte zapnutý zámok obrazovky zariadenia.'
  :'Po odchode z aplikácie ostane odomknutá, kým ju nezavriete. Kto sa dostane k odomknutému telefónu, po návrate do aplikácie uvidí údaje klientov. Majte zapnutý zámok obrazovky telefónu.'}
function lockUI(){$('lkopen').checked=!LK.idle&&!LK.away;$('lkidle').value=LK.idle;$('lkaway').value=LK.away;lkSync();$('lkdlg').hidden=false}
if($('lkdlg')){
 $('lkopen').onchange=()=>{if($('lkopen').checked){$('lkidle').value=0;$('lkaway').value=0}else if(!+$('lkidle').value&&!+$('lkaway').value){$('lkidle').value=5;$('lkaway').value=1}lkSync()};
 $('lkidle').onchange=$('lkaway').onchange=lkSync;
 $('lkback').onclick=()=>{$('lkdlg').hidden=true};
 $('lkok').onclick=()=>{const keep=$('lkopen').checked;LK={idle:keep?0:+$('lkidle').value,away:keep?0:+$('lkaway').value};
  try{localStorage.setItem('fc-lock',JSON.stringify(LK))}catch(e){}$('lkdlg').hidden=true;lkNote();window.FCtoast&&FCtoast('Nastavenie zamknutia je uložené.')};
 document.addEventListener('keydown',e=>{if(e.key==='Escape'&&!$('lkdlg').hidden)$('lkback').click()});
}
lkNote();

$('lk_pad').addEventListener('click',e=>{const b=e.target.closest('[data-k]');if(b)key(b.dataset.k)});
addEventListener('keydown',e=>{if(L.hidden)return;if(/^\d$/.test(e.key))key(e.key);else if(e.key==='Backspace')key('del')});
$('lk_codeok').onclick=()=>{if(!$('lk_codechk').checked){$('lk_msg').textContent='Najprv potvrďte, že máte kód zapísaný.';return}start()};
$('lk_forgot').onclick=()=>show('rec');
$('lk_recback').onclick=()=>show('unlock');
$('lk_cancel').onclick=()=>{L.hidden=true;A.hidden=false};
let partOk=null;
let keepFn=null;
function restoreUI(fn){keepFn=fn||null;A.hidden=true;L.hidden=false;show('restore');$('lk_rssetw').hidden=!(started&&keepFn);$('lk_rsset').checked=true}
$('lk_restore').onclick=()=>{keepFn=null;$('lk_rssetw').hidden=true;show('restore')};
$('lk_rsback').onclick=()=>{if(started){L.hidden=true;A.hidden=false}else show(meta?'unlock':'set1')};
$('lk_rsok').onclick=async()=>{const f=$('lk_rsfile').files[0],sec=$('lk_rssec').value.trim();
 if(!f){$('lk_msg').textContent='Vyberte súbor so zálohou.';return}if(!sec){$('lk_msg').textContent='Zadajte PIN alebo záchranný kód platný v čase zálohy.';return}
 $('lk_msg').textContent='Obnovujem…';
 try{const o=await readBackup(f);
  if(o.part&&meta&&partOk!==f){partOk=f;$('lk_msg').textContent='Táto záloha obsahuje len vybrané pracoviská. Po nahradení zostanú v zariadení len ich klienti, všetko ostatné sa vymaže. Ak ich chcete len pridať, vráťte sa a zvoľte Pridať zo zálohy. Na potvrdenie nahradenia ťuknite Obnoviť ešte raz.';return}
  await importBackup(o,sec,started&&keepFn?keepFn():null,$('lk_rsset').checked);$('lk_msg').textContent='Záloha je obnovená. Odomknite PIN-om, ktorý platil v čase zálohy.';setTimeout(()=>location.reload(),1800)}catch(e){$('lk_msg').textContent=e.message||'Obnovenie zlyhalo.'}};
$('lk_recok').onclick=async()=>{const c=normCode($('lk_recin').value);if(c.length!==20){$('lk_msg').textContent='Kód má 20 znakov.';return}
 $('lk_msg').textContent='Overujem…';try{DEK=await unwrap(c,meta.rec)}catch(e){$('lk_msg').textContent='Kód nesedí.';return}
 afterPin=start;$('lk_recin').value='';show('new1','Kód je správny. Nastavte nový PIN.')};

(async()=>{
 if(!window.isSecureContext||!crypto.subtle){$('lk_msg').textContent='Aplikácia musí bežať na zabezpečenej adrese (https).';return}
 try{idb=await open();meta=await get('kv','meta')}catch(e){$('lk_msg').textContent='Úložisko nie je dostupné (súkromné okno prehliadača?).';return}
 if(navigator.storage&&navigator.storage.persist)navigator.storage.persist().catch(()=>{});
 show(meta?'unlock':'set1',meta?'':'Vitajte vo FaceChart. Údaje budú v tomto zariadení šifrované.');
})();
})();
