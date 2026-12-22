"""Phone web client served by the relay at /p (scan QR -> pair -> use).

手机网页客户端：扫码打开、配对、看状态和文件。Crypto runs in the browser
(X25519 + ChaCha20-Poly1305 in JS, HKDF via WebCrypto); the pairing
payload is in the URL fragment, which browsers never send to the server,
and the relay only forwards ciphertext. Identity + token stay in
localStorage on the phone.
"""
from __future__ import annotations

PAGE = r"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>DonkeyLink — Pair / 配对</title>
<style>
body{font-family:system-ui,sans-serif;background:#0b0b1c;color:#f4f4fb;
margin:0;padding:20px;max-width:560px;margin:auto}
.card{background:#1b1b33;border-radius:14px;padding:18px;margin:14px 0}
button{background:#7c5cff;color:#fff;border:0;border-radius:10px;
padding:12px 20px;font-size:16px;font-weight:700;width:100%;margin:6px 0}
button.ghost{background:#2a2a4a}input{width:100%;padding:12px;border-radius:10px;
border:1px solid #444;background:#14142e;color:#fff;font-size:16px;
box-sizing:border-box}pre{white-space:pre-wrap;word-break:break-word;
background:#14142e;padding:12px;border-radius:10px;max-height:50vh;overflow:auto}
.muted{color:#a5a7c4}.err{color:#f87171}.ok{color:#34d399}
</style></head><body>
<h1>🐴 DonkeyLink</h1>
<div class="card" id="pairCard">
<p id="pairInfo">Reading pairing code… / 读取配对码…</p>
<input id="deviceName" placeholder="Device name / 设备名 (e.g. My Phone)">
<button id="pairBtn">Pair / 配对</button>
<p class="muted">Scanned the QR code? Just tap Pair — no 6-digit code to
type and no link to copy.<br>
扫了二维码就点「配对」，不用输 6 位码，也不用传链接。</p>
<p class="muted">End-to-end encrypted. The relay cannot read your data.<br>
端到端加密，中继看不到你的数据。</p>
</div>
<div class="card" id="mainCard" style="display:none">
<p id="statusLine" class="ok"></p>
<button id="statusBtn">Status / 状态</button>
<button id="listBtn" class="ghost">List files / 文件列表</button>
<input id="readPath" placeholder="file path / 文件路径">
<button id="readBtn" class="ghost">Read file / 读文件</button>
<pre id="out"></pre>
</div>
<div class="card" id="approvalCard" style="display:none">
<p><b>Approvals / 审批</b></p>
<p class="muted">Owner device + PIN set on the PC. PIN is never stored here.<br>
主人设备 + 电脑上设置的 PIN。PIN 不保存在手机上。</p>
<input id="pinInput" type="password" inputmode="numeric" autocomplete="off"
 placeholder="PIN">
<button id="approvalsBtn" class="ghost">List approvals / 待审批列表</button>
<div id="approvalList"></div>
<button id="grantBtn" class="ghost">Auto-approve low risk 30 min / 低风险免批30分钟</button>
<button id="revokeGrantBtn" class="ghost">Stop auto-approve / 停止免批</button>
</div>
<p id="msg"></p>
<script>
"use strict";
// ---------- byte helpers
const enc=new TextEncoder(),dec=new TextDecoder();
function b64e(u8){let s="";for(const b of u8)s+=String.fromCharCode(b);
 return btoa(s).replace(/\+/g,"-").replace(/\//g,"_").replace(/=+$/,"");}
function b64d(t){t=t.replace(/-/g,"+").replace(/_/g,"/");
 while(t.length%4)t+="=";const s=atob(t),u=new Uint8Array(s.length);
 for(let i=0;i<s.length;i++)u[i]=s.charCodeAt(i);return u;}
function concat(...parts){let n=0;for(const p of parts)n+=p.length;
 const out=new Uint8Array(n);let o=0;for(const p of parts){out.set(p,o);o+=p.length;}
 return out;}
// ---------- X25519 (BigInt)
const P=(1n<<255n)-19n;
function mod(a){a%=P;return a<0n?a+P:a;}
function powmod(a,e){let r=1n;a=mod(a);while(e>0n){if(e&1n)r=mod(r*a);a=mod(a*a);e>>=1n;}return r;}
function leToBig(u8){let n=0n;for(let i=u8.length-1;i>=0;i--)n=(n<<8n)|BigInt(u8[i]);return n;}
function bigToLe(n,len){const u=new Uint8Array(len);
 for(let i=0;i<len;i++){u[i]=Number(n&255n);n>>=8n;}return u;}
function x25519(priv,pub){
 const k=new Uint8Array(priv);k[0]&=248;k[31]&=127;k[31]|=64;
 const scalar=leToBig(k);
 const x1=leToBig(pub)&((1n<<255n)-1n);
 let x2=1n,z2=0n,x3=x1,z3=1n,swap=0n;
 for(let t=254;t>=0;t--){
  const bit=(scalar>>BigInt(t))&1n;swap^=bit;
  if(swap===1n){[x2,x3]=[x3,x2];[z2,z3]=[z3,z2];}
  swap=bit;
  const A=mod(x2+z2),AA=mod(A*A),B=mod(x2-z2),BB=mod(B*B),E=mod(AA-BB);
  const C=mod(x3+z3),D=mod(x3-z3),DA=mod(D*A),CB=mod(C*B);
  x3=mod((DA+CB)*(DA+CB));z3=mod(x1*mod((DA-CB)*(DA-CB)));
  x2=mod(AA*BB);z2=mod(E*mod(AA+121665n*E));
 }
 if(swap===1n){[x2,x3]=[x3,x2];[z2,z3]=[z3,z2];}
 const out=bigToLe(mod(x2*powmod(z2,P-2n)),32);
 if(out.every(b=>b===0))throw new Error("small-order key");
 return out;}
function keypair(){const priv=crypto.getRandomValues(new Uint8Array(32));
 const base=new Uint8Array(32);base[0]=9;
 return {priv,pub:x25519(priv,base)};}
// ---------- ChaCha20-Poly1305
function rotl(v,n){return ((v<<n)|(v>>>(32-n)))>>>0;}
function quarter(x,a,b,c,d){
 x[a]=(x[a]+x[b])>>>0;x[d]=rotl(x[d]^x[a],16);
 x[c]=(x[c]+x[d])>>>0;x[b]=rotl(x[b]^x[c],12);
 x[a]=(x[a]+x[b])>>>0;x[d]=rotl(x[d]^x[a],8);
 x[c]=(x[c]+x[d])>>>0;x[b]=rotl(x[b]^x[c],7);}
function words(u8){const v=new DataView(u8.buffer,u8.byteOffset,u8.byteLength);
 const out=[];for(let i=0;i<u8.length;i+=4)out.push(v.getUint32(i,true));return out;}
function chachaBlock(key,counter,nonce){
 const st=[0x61707865,0x3320646e,0x79622d32,0x6b206574,
  ...words(key),counter,...words(nonce)];
 const w=[...st];
 for(let i=0;i<10;i++){quarter(w,0,4,8,12);quarter(w,1,5,9,13);
  quarter(w,2,6,10,14);quarter(w,3,7,11,15);quarter(w,0,5,10,15);
  quarter(w,1,6,11,12);quarter(w,2,7,8,13);quarter(w,3,4,9,14);}
 const out=new Uint8Array(64),v=new DataView(out.buffer);
 for(let i=0;i<16;i++)v.setUint32(i*4,(w[i]+st[i])>>>0,true);
 return out;}
function chacha(key,nonce,counter,data){const out=new Uint8Array(data.length);
 for(let o=0;o<data.length;o+=64){const block=chachaBlock(key,counter++,nonce);
  for(let i=0;i<Math.min(64,data.length-o);i++)out[o+i]=data[o+i]^block[i];}
 return out;}
function poly1305(msg,key){
 let r=leToBig(key.slice(0,16))&0x0ffffffc0ffffffc0ffffffc0fffffffn;
 const s=leToBig(key.slice(16,32)),p=(1n<<130n)-5n;let acc=0n;
 for(let o=0;o<msg.length;o+=16){const chunk=msg.slice(o,o+16);
  const n=leToBig(chunk)+(1n<<BigInt(8*chunk.length));
  acc=((acc+n)*r)%p;}
 return bigToLe((acc+s)%(1n<<128n),16);}
function pad16(u8){return u8.length%16?new Uint8Array(16-u8.length%16):new Uint8Array(0);}
function len64(n){const u=new Uint8Array(8);new DataView(u.buffer).setUint32(0,n,true);return u;}
function aeadEncrypt(key,nonce,pt,aad){
 const polyKey=chachaBlock(key,0,nonce).slice(0,32);
 const ct=chacha(key,nonce,1,pt);
 const mac=concat(aad,pad16(aad),ct,pad16(ct),len64(aad.length),len64(ct.length));
 return concat(ct,poly1305(mac,polyKey));}
function aeadDecrypt(key,nonce,data,aad){
 const ct=data.slice(0,data.length-16),tag=data.slice(data.length-16);
 const polyKey=chachaBlock(key,0,nonce).slice(0,32);
 const mac=concat(aad,pad16(aad),ct,pad16(ct),len64(aad.length),len64(ct.length));
 const expect=poly1305(mac,polyKey);
 let diff=0;for(let i=0;i<16;i++)diff|=expect[i]^tag[i];
 if(diff)throw new Error("AEAD authentication failed");
 return chacha(key,nonce,1,ct);}
// ---------- HKDF + seal/open (WebCrypto HMAC)
async function hmac(key,data){
 const k=await crypto.subtle.importKey("raw",key,{name:"HMAC",hash:"SHA-256"},false,["sign"]);
 return new Uint8Array(await crypto.subtle.sign("HMAC",k,data));}
async function hkdf(ikm,salt,info){
 const prk=await hmac(salt.length?salt:new Uint8Array(32),ikm);
 let out=new Uint8Array(0),block=new Uint8Array(0),counter=1;
 while(out.length<32){block=await hmac(prk,concat(block,info,new Uint8Array([counter++])));
  out=concat(out,block);}
 return out.slice(0,32);}
async function sessionKey(shared,salt,kind,sender,recipient){
 const info=concat(enc.encode("donkeylink/v1/"+kind+"/"),sender,
  enc.encode("/"),recipient);
 return hkdf(shared,salt,info);}
async function seal(priv,sender,recipient,salt,kind,plaintext){
 const shared=x25519(priv,recipient);
 const key=await sessionKey(shared,salt,kind,sender,recipient);
 const nonce=crypto.getRandomValues(new Uint8Array(12));
 const aad=concat(enc.encode(kind+"|"),sender,enc.encode("|"),recipient);
 return {v:1,kind,from:b64e(sender),nonce:b64e(nonce),
  ct:b64e(aeadEncrypt(key,nonce,plaintext,aad))};}
async function openEnvelope(priv,recipient,salt,envelope,expectKind){
 if(envelope.kind!==expectKind)throw new Error("bad kind");
 const sender=b64d(envelope.from);
 const shared=x25519(priv,sender);
 const key=await sessionKey(shared,salt,envelope.kind,sender,recipient);
 const aad=concat(enc.encode(envelope.kind+"|"),sender,enc.encode("|"),recipient);
 return {sender,plaintext:aeadDecrypt(key,b64d(envelope.nonce),b64d(envelope.ct),aad)};}
// ---------- display safety: secrets never reach the screen
const SECRET_KEYS=new Set(["token","access_token","refresh_token","priv",
 "private_key","privateKey","secret","secret_key","pair_secret",
 "pairing_secret","relay_auth","auth","authorization","api_key","pin",
 "password","device_id","deviceId","id","channel","channel_id","channelId",
 "agent_pub","agentPub","public_key","pub","code","pairing_code","salt"]);
// Internal preset keys stay in the protocol; only friendly bilingual
// labels are ever shown. / 内部键不变，界面只显示友好名。
const PRESET_LABELS={readonly:"Read-only / 只看",code:"Code / 写代码",
 studio:"Studio / 工作室",owner:"Full access / 完全放行"};
function presetLabel(preset){
 if(PRESET_LABELS[preset])return PRESET_LABELS[preset];
 // Already a label (pairSummary output fed back in): keep as-is.
 if(Object.values(PRESET_LABELS).includes(preset))return preset;
 return preset?"Custom / 自定义":"";}
function safeForDisplay(value){
 if(Array.isArray(value))return value.map(safeForDisplay);
 if(value&&typeof value==="object"){
  const out={};
  for(const [key,item] of Object.entries(value)){
   if(SECRET_KEYS.has(key))continue;
   out[key]=key==="preset"?presetLabel(item):safeForDisplay(item);}
  return out;}
 return value;}
function pairSummary(result){
 if(!result)return null;
 return safeForDisplay({ok:!!result.ok,preset:result.preset,
  preset_label:presetLabel(result.preset),
  scopes:result.scopes,machine_name:result.machine_name,
  expires_at:result.expires_at,folder_scope:result.folder_scope});}
// ---------- payload + relay client
const PRESETS=["readonly","code","studio","owner"];
function parsePayload(fragment,origin){
 const raw=b64d(fragment);
 if(dec.decode(raw.slice(0,3))!=="DL1")throw new Error("not DonkeyLink");
 let pos=3;const embedded=raw[pos++];
 let relay=origin;
 if(embedded){const len=raw[pos++];relay=dec.decode(raw.slice(pos,pos+len));pos+=len;}
 const channel=raw.slice(pos,pos+16),agentPub=raw.slice(pos+16,pos+48),
  secret=raw.slice(pos+48,pos+64);pos+=64;
 const code=dec.decode(raw.slice(pos,pos+6));
 const preset=PRESETS[raw[pos+6]];
 const machine=dec.decode(raw.slice(pos+8,pos+8+raw[pos+7]));
 return {relay,channelId:b64e(channel),agentPub,secret,code,preset,machine};}
class Client{
 constructor(info,priv,token){this.info=info;this.priv=priv;
  const base=new Uint8Array(32);base[0]=9;this.pub=x25519(priv,base);
  this.token=token||"";this.cursor=0;}
 async api(method,path,body){
  const r=await fetch(this.info.relay+path,{method,
   headers:{"Content-Type":"application/json"},
   body:body?JSON.stringify(body):undefined});
  if(!r.ok)throw new Error("relay HTTP "+r.status);
  return r.json();}
 async syncCursor(){try{const r=await this.api("GET",
   `/v1/channels/${this.info.channelId}/messages?box=client&after=0&wait=0`);
  for(const m of r.messages)this.cursor=Math.max(this.cursor,m.seq);}catch(e){}}
 async roundTrip(kind,resultKind,salt,payload,timeoutMs){
  const id=[...crypto.getRandomValues(new Uint8Array(16))]
   .map(b=>b.toString(16).padStart(2,"0")).join("");
  payload={...payload,id};
  const envelope=await seal(this.priv,this.pub,this.info.agentPub,salt,kind,
   enc.encode(JSON.stringify(payload)));
  await this.api("POST",`/v1/channels/${this.info.channelId}/messages`,
   {box:"agent",body:JSON.stringify(envelope)});
  const deadline=Date.now()+(timeoutMs||30000);
  while(Date.now()<deadline){
   const wait=Math.min(10,Math.max(0,(deadline-Date.now())/1000));
   const r=await this.api("GET",
    `/v1/channels/${this.info.channelId}/messages?box=client&after=${this.cursor}&wait=${wait}`);
   for(const m of r.messages){this.cursor=Math.max(this.cursor,m.seq);
    try{const opened=await openEnvelope(this.priv,this.pub,salt,
      JSON.parse(m.body),resultKind);
     const result=JSON.parse(dec.decode(opened.plaintext));
     if(result.id===id)return result;}catch(e){/* not ours */}}}
  throw new Error("Timed out — is DonkeyLink running on the PC? / 等不到电脑，DonkeyLink 开着吗？");}
 async pair(name){
  const r=await this.roundTrip("pair","pair_result",this.info.secret,
   {code:this.info.code,device_name:name,machine_name:this.info.machine});
  if(!r.ok)throw new Error(r.error||"pairing failed");
  this.token=r.token;return pairSummary(r);}
 async call(method,params){
  const r=await this.roundTrip("rpc","rpc_result",b64d(this.info.channelId),
   {ts:Date.now()/1000,token:this.token,method,params:params||{}},60000);
  if(!r.ok)throw new Error(r.error||"call failed");
  return r.result;}
}
if(typeof module!=="undefined"&&module.exports){
 module.exports={x25519,keypair,aeadEncrypt,aeadDecrypt,seal,openEnvelope,
  parsePayload,b64e,b64d,enc,dec,safeForDisplay,pairSummary,
  presetLabel,PRESET_LABELS};}
// ---------- UI
if(typeof document!=="undefined"){
 const $=id=>document.getElementById(id);
 const msg=(t,cls)=>{$("msg").textContent=t;$("msg").className=cls||"";};
 let info=null,client=null;
 try{
  info=parsePayload(location.hash.slice(1),location.origin);
  $("pairInfo").textContent=
   `Pair with “${info.machine}” · ${presetLabel(info.preset)}`;
 }catch(e){$("pairInfo").textContent="Scan the QR code on your PC. / 请扫电脑上的二维码。";}
 async function showMain(result){
  $("pairCard").style.display="none";$("mainCard").style.display="block";
  $("approvalCard").style.display="block";
  $("statusLine").textContent="Connected to "+info.machine+" / 已连接";
  if(result){const safe=pairSummary(result);
   $("out").textContent="Paired / 配对成功\n"+
    "Machine / 机器: "+(safe.machine_name||info.machine)+"\n"+
    "Preset / 权限: "+presetLabel(safe.preset)+"\n"+
    "Scopes / 范围: "+((safe.scopes||[]).join(", "));}}
 $("pairBtn").onclick=async()=>{
  try{msg("Pairing… / 配对中…");
   const kp=keypair();
   client=new Client(info,kp.priv,"");await client.syncCursor();
   const name=$("deviceName").value.trim()||"My Phone";
   const result=await client.pair(name);
   localStorage.setItem("donkeylink:"+info.channelId,JSON.stringify({
    priv:b64e(kp.priv),token:client.token,
    info:{relay:info.relay,channelId:info.channelId,
     agentPub:b64e(info.agentPub),machine:info.machine}}));
   msg("Paired! / 配对成功！","ok");showMain(result);
  }catch(e){msg(e.message,"err");}};
 // Returning visit with a saved pairing (no QR fragment needed)
 if(!info||!location.hash){
  for(let i=0;i<localStorage.length;i++){
   const key=localStorage.key(i);
   if(key&&key.startsWith("donkeylink:")){
    const saved=JSON.parse(localStorage.getItem(key));
    info={relay:saved.info.relay,channelId:saved.info.channelId,
     agentPub:b64d(saved.info.agentPub),machine:saved.info.machine};
    client=new Client(info,b64d(saved.priv),saved.token);
    client.syncCursor().then(()=>showMain(null));break;}}}
 const run=async(fn)=>{try{$("out").textContent="…";
   $("out").textContent=JSON.stringify(safeForDisplay(await fn()),null,2);}
  catch(e){msg(e.message,"err");}};
 $("statusBtn").onclick=()=>run(()=>client.call("status"));
 $("listBtn").onclick=()=>run(()=>client.call("file.list",{path:"."}));
 $("readBtn").onclick=()=>run(()=>client.call("file.read",
  {path:$("readPath").value.trim()}));
 // Approvals: action text is untrusted — always textContent, never HTML
 async function listApprovals(){
  const r=await client.call("approval.list");
  const box=$("approvalList");box.textContent="";
  if(!r.remote_approval){box.textContent=
   "Remote approval off: set a PIN on the PC first. / 远程审批未开启，先在电脑上设 PIN。";return;}
  if(!r.approvals.length){box.textContent="No pending approvals. / 没有待审批项。";return;}
  for(const item of r.approvals){
   const row=document.createElement("div");
   const label=document.createElement("p");
   label.textContent="["+item.risk+"] "+item.action+" — "+item.source;
   row.appendChild(label);
   for(const [text,approve] of [["Approve / 批准",true],["Deny / 拒绝",false]]){
    const b=document.createElement("button");
    b.textContent=text;if(!approve)b.className="ghost";
    b.disabled=!item.can_decide;
    b.onclick=()=>run(async()=>{
     const d=await client.call("approval.decide",
      {request_id:item.request_id,approve,pin:$("pinInput").value});
     await listApprovals();return d;});
    row.appendChild(b);}
   if(!item.can_decide){const note=document.createElement("p");
    note.className="muted";
    note.textContent="Your own request — cannot self-approve. / 自己提的不能自己批。";
    row.appendChild(note);}
   box.appendChild(row);}}
 $("approvalsBtn").onclick=()=>run(listApprovals);
 $("grantBtn").onclick=()=>run(()=>client.call("approval.grant_timed",
  {max_risk:"low",minutes:30,pin:$("pinInput").value}));
 $("revokeGrantBtn").onclick=()=>run(()=>client.call("approval.revoke_timed",
  {pin:$("pinInput").value}));

}
</script></body></html>
"""
