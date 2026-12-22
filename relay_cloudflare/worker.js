// DonkeyLink blind relay on Cloudflare Workers + Durable Objects.
// 盲中继：只存密文信封，几分钟过期，看不到内容。
// Deploy: npx wrangler deploy  (see README.md in this folder)
// The phone page HTML is injected by build_worker.py from relay_web.py.
const PAGE = "<!DOCTYPE html>\n<html lang=\"en\"><head><meta charset=\"utf-8\">\n<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n<title>DonkeyLink \u2014 Pair / \u914d\u5bf9</title>\n<style>\nbody{font-family:system-ui,sans-serif;background:#0b0b1c;color:#f4f4fb;\nmargin:0;padding:20px;max-width:560px;margin:auto}\n.card{background:#1b1b33;border-radius:14px;padding:18px;margin:14px 0}\nbutton{background:#7c5cff;color:#fff;border:0;border-radius:10px;\npadding:12px 20px;font-size:16px;font-weight:700;width:100%;margin:6px 0}\nbutton.ghost{background:#2a2a4a}input{width:100%;padding:12px;border-radius:10px;\nborder:1px solid #444;background:#14142e;color:#fff;font-size:16px;\nbox-sizing:border-box}pre{white-space:pre-wrap;word-break:break-word;\nbackground:#14142e;padding:12px;border-radius:10px;max-height:50vh;overflow:auto}\n.muted{color:#a5a7c4}.err{color:#f87171}.ok{color:#34d399}\n</style></head><body>\n<h1>\ud83d\udc34 DonkeyLink</h1>\n<div class=\"card\" id=\"pairCard\">\n<p id=\"pairInfo\">Reading pairing code\u2026 / \u8bfb\u53d6\u914d\u5bf9\u7801\u2026</p>\n<input id=\"deviceName\" placeholder=\"Device name / \u8bbe\u5907\u540d (e.g. My Phone)\">\n<button id=\"pairBtn\">Pair / \u914d\u5bf9</button>\n<p class=\"muted\">Scanned the QR code? Just tap Pair \u2014 no 6-digit code to\ntype and no link to copy.<br>\n\u626b\u4e86\u4e8c\u7ef4\u7801\u5c31\u70b9\u300c\u914d\u5bf9\u300d\uff0c\u4e0d\u7528\u8f93 6 \u4f4d\u7801\uff0c\u4e5f\u4e0d\u7528\u4f20\u94fe\u63a5\u3002</p>\n<p class=\"muted\">End-to-end encrypted. The relay cannot read your data.<br>\n\u7aef\u5230\u7aef\u52a0\u5bc6\uff0c\u4e2d\u7ee7\u770b\u4e0d\u5230\u4f60\u7684\u6570\u636e\u3002</p>\n</div>\n<div class=\"card\" id=\"mainCard\" style=\"display:none\">\n<p id=\"statusLine\" class=\"ok\"></p>\n<button id=\"statusBtn\">Status / \u72b6\u6001</button>\n<button id=\"listBtn\" class=\"ghost\">List files / \u6587\u4ef6\u5217\u8868</button>\n<input id=\"readPath\" placeholder=\"file path / \u6587\u4ef6\u8def\u5f84\">\n<button id=\"readBtn\" class=\"ghost\">Read file / \u8bfb\u6587\u4ef6</button>\n<pre id=\"out\"></pre>\n</div>\n<div class=\"card\" id=\"approvalCard\" style=\"display:none\">\n<p><b>Approvals / \u5ba1\u6279</b></p>\n<p class=\"muted\">Owner device + PIN set on the PC. PIN is never stored here.<br>\n\u4e3b\u4eba\u8bbe\u5907 + \u7535\u8111\u4e0a\u8bbe\u7f6e\u7684 PIN\u3002PIN \u4e0d\u4fdd\u5b58\u5728\u624b\u673a\u4e0a\u3002</p>\n<input id=\"pinInput\" type=\"password\" inputmode=\"numeric\" autocomplete=\"off\"\n placeholder=\"PIN\">\n<button id=\"approvalsBtn\" class=\"ghost\">List approvals / \u5f85\u5ba1\u6279\u5217\u8868</button>\n<div id=\"approvalList\"></div>\n<button id=\"grantBtn\" class=\"ghost\">Auto-approve low risk 30 min / \u4f4e\u98ce\u9669\u514d\u627930\u5206\u949f</button>\n<button id=\"revokeGrantBtn\" class=\"ghost\">Stop auto-approve / \u505c\u6b62\u514d\u6279</button>\n</div>\n<p id=\"msg\"></p>\n<script>\n\"use strict\";\n// ---------- byte helpers\nconst enc=new TextEncoder(),dec=new TextDecoder();\nfunction b64e(u8){let s=\"\";for(const b of u8)s+=String.fromCharCode(b);\n return btoa(s).replace(/\\+/g,\"-\").replace(/\\//g,\"_\").replace(/=+$/,\"\");}\nfunction b64d(t){t=t.replace(/-/g,\"+\").replace(/_/g,\"/\");\n while(t.length%4)t+=\"=\";const s=atob(t),u=new Uint8Array(s.length);\n for(let i=0;i<s.length;i++)u[i]=s.charCodeAt(i);return u;}\nfunction concat(...parts){let n=0;for(const p of parts)n+=p.length;\n const out=new Uint8Array(n);let o=0;for(const p of parts){out.set(p,o);o+=p.length;}\n return out;}\n// ---------- X25519 (BigInt)\nconst P=(1n<<255n)-19n;\nfunction mod(a){a%=P;return a<0n?a+P:a;}\nfunction powmod(a,e){let r=1n;a=mod(a);while(e>0n){if(e&1n)r=mod(r*a);a=mod(a*a);e>>=1n;}return r;}\nfunction leToBig(u8){let n=0n;for(let i=u8.length-1;i>=0;i--)n=(n<<8n)|BigInt(u8[i]);return n;}\nfunction bigToLe(n,len){const u=new Uint8Array(len);\n for(let i=0;i<len;i++){u[i]=Number(n&255n);n>>=8n;}return u;}\nfunction x25519(priv,pub){\n const k=new Uint8Array(priv);k[0]&=248;k[31]&=127;k[31]|=64;\n const scalar=leToBig(k);\n const x1=leToBig(pub)&((1n<<255n)-1n);\n let x2=1n,z2=0n,x3=x1,z3=1n,swap=0n;\n for(let t=254;t>=0;t--){\n  const bit=(scalar>>BigInt(t))&1n;swap^=bit;\n  if(swap===1n){[x2,x3]=[x3,x2];[z2,z3]=[z3,z2];}\n  swap=bit;\n  const A=mod(x2+z2),AA=mod(A*A),B=mod(x2-z2),BB=mod(B*B),E=mod(AA-BB);\n  const C=mod(x3+z3),D=mod(x3-z3),DA=mod(D*A),CB=mod(C*B);\n  x3=mod((DA+CB)*(DA+CB));z3=mod(x1*mod((DA-CB)*(DA-CB)));\n  x2=mod(AA*BB);z2=mod(E*mod(AA+121665n*E));\n }\n if(swap===1n){[x2,x3]=[x3,x2];[z2,z3]=[z3,z2];}\n const out=bigToLe(mod(x2*powmod(z2,P-2n)),32);\n if(out.every(b=>b===0))throw new Error(\"small-order key\");\n return out;}\nfunction keypair(){const priv=crypto.getRandomValues(new Uint8Array(32));\n const base=new Uint8Array(32);base[0]=9;\n return {priv,pub:x25519(priv,base)};}\n// ---------- ChaCha20-Poly1305\nfunction rotl(v,n){return ((v<<n)|(v>>>(32-n)))>>>0;}\nfunction quarter(x,a,b,c,d){\n x[a]=(x[a]+x[b])>>>0;x[d]=rotl(x[d]^x[a],16);\n x[c]=(x[c]+x[d])>>>0;x[b]=rotl(x[b]^x[c],12);\n x[a]=(x[a]+x[b])>>>0;x[d]=rotl(x[d]^x[a],8);\n x[c]=(x[c]+x[d])>>>0;x[b]=rotl(x[b]^x[c],7);}\nfunction words(u8){const v=new DataView(u8.buffer,u8.byteOffset,u8.byteLength);\n const out=[];for(let i=0;i<u8.length;i+=4)out.push(v.getUint32(i,true));return out;}\nfunction chachaBlock(key,counter,nonce){\n const st=[0x61707865,0x3320646e,0x79622d32,0x6b206574,\n  ...words(key),counter,...words(nonce)];\n const w=[...st];\n for(let i=0;i<10;i++){quarter(w,0,4,8,12);quarter(w,1,5,9,13);\n  quarter(w,2,6,10,14);quarter(w,3,7,11,15);quarter(w,0,5,10,15);\n  quarter(w,1,6,11,12);quarter(w,2,7,8,13);quarter(w,3,4,9,14);}\n const out=new Uint8Array(64),v=new DataView(out.buffer);\n for(let i=0;i<16;i++)v.setUint32(i*4,(w[i]+st[i])>>>0,true);\n return out;}\nfunction chacha(key,nonce,counter,data){const out=new Uint8Array(data.length);\n for(let o=0;o<data.length;o+=64){const block=chachaBlock(key,counter++,nonce);\n  for(let i=0;i<Math.min(64,data.length-o);i++)out[o+i]=data[o+i]^block[i];}\n return out;}\nfunction poly1305(msg,key){\n let r=leToBig(key.slice(0,16))&0x0ffffffc0ffffffc0ffffffc0fffffffn;\n const s=leToBig(key.slice(16,32)),p=(1n<<130n)-5n;let acc=0n;\n for(let o=0;o<msg.length;o+=16){const chunk=msg.slice(o,o+16);\n  const n=leToBig(chunk)+(1n<<BigInt(8*chunk.length));\n  acc=((acc+n)*r)%p;}\n return bigToLe((acc+s)%(1n<<128n),16);}\nfunction pad16(u8){return u8.length%16?new Uint8Array(16-u8.length%16):new Uint8Array(0);}\nfunction len64(n){const u=new Uint8Array(8);new DataView(u.buffer).setUint32(0,n,true);return u;}\nfunction aeadEncrypt(key,nonce,pt,aad){\n const polyKey=chachaBlock(key,0,nonce).slice(0,32);\n const ct=chacha(key,nonce,1,pt);\n const mac=concat(aad,pad16(aad),ct,pad16(ct),len64(aad.length),len64(ct.length));\n return concat(ct,poly1305(mac,polyKey));}\nfunction aeadDecrypt(key,nonce,data,aad){\n const ct=data.slice(0,data.length-16),tag=data.slice(data.length-16);\n const polyKey=chachaBlock(key,0,nonce).slice(0,32);\n const mac=concat(aad,pad16(aad),ct,pad16(ct),len64(aad.length),len64(ct.length));\n const expect=poly1305(mac,polyKey);\n let diff=0;for(let i=0;i<16;i++)diff|=expect[i]^tag[i];\n if(diff)throw new Error(\"AEAD authentication failed\");\n return chacha(key,nonce,1,ct);}\n// ---------- HKDF + seal/open (WebCrypto HMAC)\nasync function hmac(key,data){\n const k=await crypto.subtle.importKey(\"raw\",key,{name:\"HMAC\",hash:\"SHA-256\"},false,[\"sign\"]);\n return new Uint8Array(await crypto.subtle.sign(\"HMAC\",k,data));}\nasync function hkdf(ikm,salt,info){\n const prk=await hmac(salt.length?salt:new Uint8Array(32),ikm);\n let out=new Uint8Array(0),block=new Uint8Array(0),counter=1;\n while(out.length<32){block=await hmac(prk,concat(block,info,new Uint8Array([counter++])));\n  out=concat(out,block);}\n return out.slice(0,32);}\nasync function sessionKey(shared,salt,kind,sender,recipient){\n const info=concat(enc.encode(\"donkeylink/v1/\"+kind+\"/\"),sender,\n  enc.encode(\"/\"),recipient);\n return hkdf(shared,salt,info);}\nasync function seal(priv,sender,recipient,salt,kind,plaintext){\n const shared=x25519(priv,recipient);\n const key=await sessionKey(shared,salt,kind,sender,recipient);\n const nonce=crypto.getRandomValues(new Uint8Array(12));\n const aad=concat(enc.encode(kind+\"|\"),sender,enc.encode(\"|\"),recipient);\n return {v:1,kind,from:b64e(sender),nonce:b64e(nonce),\n  ct:b64e(aeadEncrypt(key,nonce,plaintext,aad))};}\nasync function openEnvelope(priv,recipient,salt,envelope,expectKind){\n if(envelope.kind!==expectKind)throw new Error(\"bad kind\");\n const sender=b64d(envelope.from);\n const shared=x25519(priv,sender);\n const key=await sessionKey(shared,salt,envelope.kind,sender,recipient);\n const aad=concat(enc.encode(envelope.kind+\"|\"),sender,enc.encode(\"|\"),recipient);\n return {sender,plaintext:aeadDecrypt(key,b64d(envelope.nonce),b64d(envelope.ct),aad)};}\n// ---------- display safety: secrets never reach the screen\nconst SECRET_KEYS=new Set([\"token\",\"access_token\",\"refresh_token\",\"priv\",\n \"private_key\",\"privateKey\",\"secret\",\"secret_key\",\"pair_secret\",\n \"pairing_secret\",\"relay_auth\",\"auth\",\"authorization\",\"api_key\",\"pin\",\n \"password\",\"device_id\",\"deviceId\",\"id\",\"channel\",\"channel_id\",\"channelId\",\n \"agent_pub\",\"agentPub\",\"public_key\",\"pub\",\"code\",\"pairing_code\",\"salt\"]);\n// Internal preset keys stay in the protocol; only friendly bilingual\n// labels are ever shown. / \u5185\u90e8\u952e\u4e0d\u53d8\uff0c\u754c\u9762\u53ea\u663e\u793a\u53cb\u597d\u540d\u3002\nconst PRESET_LABELS={readonly:\"Read-only / \u53ea\u770b\",code:\"Code / \u5199\u4ee3\u7801\",\n studio:\"Studio / \u5de5\u4f5c\u5ba4\",owner:\"Full access / \u5b8c\u5168\u653e\u884c\"};\nfunction presetLabel(preset){\n if(PRESET_LABELS[preset])return PRESET_LABELS[preset];\n // Already a label (pairSummary output fed back in): keep as-is.\n if(Object.values(PRESET_LABELS).includes(preset))return preset;\n return preset?\"Custom / \u81ea\u5b9a\u4e49\":\"\";}\nfunction safeForDisplay(value){\n if(Array.isArray(value))return value.map(safeForDisplay);\n if(value&&typeof value===\"object\"){\n  const out={};\n  for(const [key,item] of Object.entries(value)){\n   if(SECRET_KEYS.has(key))continue;\n   out[key]=key===\"preset\"?presetLabel(item):safeForDisplay(item);}\n  return out;}\n return value;}\nfunction pairSummary(result){\n if(!result)return null;\n return safeForDisplay({ok:!!result.ok,preset:result.preset,\n  preset_label:presetLabel(result.preset),\n  scopes:result.scopes,machine_name:result.machine_name,\n  expires_at:result.expires_at,folder_scope:result.folder_scope});}\n// ---------- payload + relay client\nconst PRESETS=[\"readonly\",\"code\",\"studio\",\"owner\"];\nfunction parsePayload(fragment,origin){\n const raw=b64d(fragment);\n if(dec.decode(raw.slice(0,3))!==\"DL1\")throw new Error(\"not DonkeyLink\");\n let pos=3;const embedded=raw[pos++];\n let relay=origin;\n if(embedded){const len=raw[pos++];relay=dec.decode(raw.slice(pos,pos+len));pos+=len;}\n const channel=raw.slice(pos,pos+16),agentPub=raw.slice(pos+16,pos+48),\n  secret=raw.slice(pos+48,pos+64);pos+=64;\n const code=dec.decode(raw.slice(pos,pos+6));\n const preset=PRESETS[raw[pos+6]];\n const machine=dec.decode(raw.slice(pos+8,pos+8+raw[pos+7]));\n return {relay,channelId:b64e(channel),agentPub,secret,code,preset,machine};}\nclass Client{\n constructor(info,priv,token){this.info=info;this.priv=priv;\n  const base=new Uint8Array(32);base[0]=9;this.pub=x25519(priv,base);\n  this.token=token||\"\";this.cursor=0;}\n async api(method,path,body){\n  const r=await fetch(this.info.relay+path,{method,\n   headers:{\"Content-Type\":\"application/json\"},\n   body:body?JSON.stringify(body):undefined});\n  if(!r.ok)throw new Error(\"relay HTTP \"+r.status);\n  return r.json();}\n async syncCursor(){try{const r=await this.api(\"GET\",\n   `/v1/channels/${this.info.channelId}/messages?box=client&after=0&wait=0`);\n  for(const m of r.messages)this.cursor=Math.max(this.cursor,m.seq);}catch(e){}}\n async roundTrip(kind,resultKind,salt,payload,timeoutMs){\n  const id=[...crypto.getRandomValues(new Uint8Array(16))]\n   .map(b=>b.toString(16).padStart(2,\"0\")).join(\"\");\n  payload={...payload,id};\n  const envelope=await seal(this.priv,this.pub,this.info.agentPub,salt,kind,\n   enc.encode(JSON.stringify(payload)));\n  await this.api(\"POST\",`/v1/channels/${this.info.channelId}/messages`,\n   {box:\"agent\",body:JSON.stringify(envelope)});\n  const deadline=Date.now()+(timeoutMs||30000);\n  while(Date.now()<deadline){\n   const wait=Math.min(10,Math.max(0,(deadline-Date.now())/1000));\n   const r=await this.api(\"GET\",\n    `/v1/channels/${this.info.channelId}/messages?box=client&after=${this.cursor}&wait=${wait}`);\n   for(const m of r.messages){this.cursor=Math.max(this.cursor,m.seq);\n    try{const opened=await openEnvelope(this.priv,this.pub,salt,\n      JSON.parse(m.body),resultKind);\n     const result=JSON.parse(dec.decode(opened.plaintext));\n     if(result.id===id)return result;}catch(e){/* not ours */}}}\n  throw new Error(\"Timed out \u2014 is DonkeyLink running on the PC? / \u7b49\u4e0d\u5230\u7535\u8111\uff0cDonkeyLink \u5f00\u7740\u5417\uff1f\");}\n async pair(name){\n  const r=await this.roundTrip(\"pair\",\"pair_result\",this.info.secret,\n   {code:this.info.code,device_name:name,machine_name:this.info.machine});\n  if(!r.ok)throw new Error(r.error||\"pairing failed\");\n  this.token=r.token;return pairSummary(r);}\n async call(method,params){\n  const r=await this.roundTrip(\"rpc\",\"rpc_result\",b64d(this.info.channelId),\n   {ts:Date.now()/1000,token:this.token,method,params:params||{}},60000);\n  if(!r.ok)throw new Error(r.error||\"call failed\");\n  return r.result;}\n}\nif(typeof module!==\"undefined\"&&module.exports){\n module.exports={x25519,keypair,aeadEncrypt,aeadDecrypt,seal,openEnvelope,\n  parsePayload,b64e,b64d,enc,dec,safeForDisplay,pairSummary,\n  presetLabel,PRESET_LABELS};}\n// ---------- UI\nif(typeof document!==\"undefined\"){\n const $=id=>document.getElementById(id);\n const msg=(t,cls)=>{$(\"msg\").textContent=t;$(\"msg\").className=cls||\"\";};\n let info=null,client=null;\n try{\n  info=parsePayload(location.hash.slice(1),location.origin);\n  $(\"pairInfo\").textContent=\n   `Pair with \u201c${info.machine}\u201d \u00b7 ${presetLabel(info.preset)}`;\n }catch(e){$(\"pairInfo\").textContent=\"Scan the QR code on your PC. / \u8bf7\u626b\u7535\u8111\u4e0a\u7684\u4e8c\u7ef4\u7801\u3002\";}\n async function showMain(result){\n  $(\"pairCard\").style.display=\"none\";$(\"mainCard\").style.display=\"block\";\n  $(\"approvalCard\").style.display=\"block\";\n  $(\"statusLine\").textContent=\"Connected to \"+info.machine+\" / \u5df2\u8fde\u63a5\";\n  if(result){const safe=pairSummary(result);\n   $(\"out\").textContent=\"Paired / \u914d\u5bf9\u6210\u529f\\n\"+\n    \"Machine / \u673a\u5668: \"+(safe.machine_name||info.machine)+\"\\n\"+\n    \"Preset / \u6743\u9650: \"+presetLabel(safe.preset)+\"\\n\"+\n    \"Scopes / \u8303\u56f4: \"+((safe.scopes||[]).join(\", \"));}}\n $(\"pairBtn\").onclick=async()=>{\n  try{msg(\"Pairing\u2026 / \u914d\u5bf9\u4e2d\u2026\");\n   const kp=keypair();\n   client=new Client(info,kp.priv,\"\");await client.syncCursor();\n   const name=$(\"deviceName\").value.trim()||\"My Phone\";\n   const result=await client.pair(name);\n   localStorage.setItem(\"donkeylink:\"+info.channelId,JSON.stringify({\n    priv:b64e(kp.priv),token:client.token,\n    info:{relay:info.relay,channelId:info.channelId,\n     agentPub:b64e(info.agentPub),machine:info.machine}}));\n   msg(\"Paired! / \u914d\u5bf9\u6210\u529f\uff01\",\"ok\");showMain(result);\n  }catch(e){msg(e.message,\"err\");}};\n // Returning visit with a saved pairing (no QR fragment needed)\n if(!info||!location.hash){\n  for(let i=0;i<localStorage.length;i++){\n   const key=localStorage.key(i);\n   if(key&&key.startsWith(\"donkeylink:\")){\n    const saved=JSON.parse(localStorage.getItem(key));\n    info={relay:saved.info.relay,channelId:saved.info.channelId,\n     agentPub:b64d(saved.info.agentPub),machine:saved.info.machine};\n    client=new Client(info,b64d(saved.priv),saved.token);\n    client.syncCursor().then(()=>showMain(null));break;}}}\n const run=async(fn)=>{try{$(\"out\").textContent=\"\u2026\";\n   $(\"out\").textContent=JSON.stringify(safeForDisplay(await fn()),null,2);}\n  catch(e){msg(e.message,\"err\");}};\n $(\"statusBtn\").onclick=()=>run(()=>client.call(\"status\"));\n $(\"listBtn\").onclick=()=>run(()=>client.call(\"file.list\",{path:\".\"}));\n $(\"readBtn\").onclick=()=>run(()=>client.call(\"file.read\",\n  {path:$(\"readPath\").value.trim()}));\n // Approvals: action text is untrusted \u2014 always textContent, never HTML\n async function listApprovals(){\n  const r=await client.call(\"approval.list\");\n  const box=$(\"approvalList\");box.textContent=\"\";\n  if(!r.remote_approval){box.textContent=\n   \"Remote approval off: set a PIN on the PC first. / \u8fdc\u7a0b\u5ba1\u6279\u672a\u5f00\u542f\uff0c\u5148\u5728\u7535\u8111\u4e0a\u8bbe PIN\u3002\";return;}\n  if(!r.approvals.length){box.textContent=\"No pending approvals. / \u6ca1\u6709\u5f85\u5ba1\u6279\u9879\u3002\";return;}\n  for(const item of r.approvals){\n   const row=document.createElement(\"div\");\n   const label=document.createElement(\"p\");\n   label.textContent=\"[\"+item.risk+\"] \"+item.action+\" \u2014 \"+item.source;\n   row.appendChild(label);\n   for(const [text,approve] of [[\"Approve / \u6279\u51c6\",true],[\"Deny / \u62d2\u7edd\",false]]){\n    const b=document.createElement(\"button\");\n    b.textContent=text;if(!approve)b.className=\"ghost\";\n    b.disabled=!item.can_decide;\n    b.onclick=()=>run(async()=>{\n     const d=await client.call(\"approval.decide\",\n      {request_id:item.request_id,approve,pin:$(\"pinInput\").value});\n     await listApprovals();return d;});\n    row.appendChild(b);}\n   if(!item.can_decide){const note=document.createElement(\"p\");\n    note.className=\"muted\";\n    note.textContent=\"Your own request \u2014 cannot self-approve. / \u81ea\u5df1\u63d0\u7684\u4e0d\u80fd\u81ea\u5df1\u6279\u3002\";\n    row.appendChild(note);}\n   box.appendChild(row);}}\n $(\"approvalsBtn\").onclick=()=>run(listApprovals);\n $(\"grantBtn\").onclick=()=>run(()=>client.call(\"approval.grant_timed\",\n  {max_risk:\"low\",minutes:30,pin:$(\"pinInput\").value}));\n $(\"revokeGrantBtn\").onclick=()=>run(()=>client.call(\"approval.revoke_timed\",\n  {pin:$(\"pinInput\").value}));\n\n}\n</script></body></html>\n";
const MAX_BODY = 1600000;
const TTL_MS = 300000;
const MAX_QUEUE = 100;

function json(obj, status = 200) {
  return new Response(JSON.stringify(obj), {
    status,
    headers: {
      "Content-Type": "application/json",
      "Cache-Control": "no-store",
      "Access-Control-Allow-Origin": "*",
      "Access-Control-Allow-Headers": "Content-Type, Authorization",
      "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
    },
  });
}

async function sha256Hex(text) {
  const digest = await crypto.subtle.digest(
    "SHA-256", new TextEncoder().encode(text));
  return [...new Uint8Array(digest)]
    .map((b) => b.toString(16).padStart(2, "0")).join("");
}

export class RelayChannel {
  constructor(state) {
    this.state = state;
    this.waiters = [];
  }

  async load() {
    if (!this.data) {
      this.data = (await this.state.storage.get("data")) || null;
    }
    return this.data;
  }

  async save() {
    await this.state.storage.put("data", this.data);
  }

  prune() {
    const cutoff = Date.now() - TTL_MS;
    for (const box of ["agent", "client"]) {
      this.data[box] = this.data[box].filter((m) => m.ts >= cutoff);
    }
  }

  notify() {
    const waiters = this.waiters;
    this.waiters = [];
    for (const resolve of waiters) resolve();
  }

  async fetch(request) {
    const url = new URL(request.url);
    const auth = (request.headers.get("Authorization") || "")
      .replace(/^Bearer\s+/i, "");
    if (request.method === "POST" && url.pathname === "/register") {
      const body = await request.json();
      const data = await this.load();
      if (!data) {
        this.data = { authHash: body.auth_hash, seq: 0, agent: [], client: [] };
        await this.save();
        return json({ ok: true });
      }
      return data.authHash === body.auth_hash
        ? json({ ok: true })
        : json({ error: "channel owned by another agent" }, 409);
    }
    const data = await this.load();
    if (!data) return json({ error: "unknown channel" }, 404);
    const isAgent = auth && (await sha256Hex(auth)) === data.authHash;
    if (request.method === "POST" && url.pathname === "/messages") {
      const body = await request.json();
      if (!["agent", "client"].includes(body.box)
          || typeof body.body !== "string" || body.body.length > MAX_BODY) {
        return json({ error: "bad message" }, 400);
      }
      if (body.box === "client" && !isAgent) {
        return json({ error: "bad channel auth" }, 403);
      }
      this.prune();
      if (data[body.box].length >= MAX_QUEUE) {
        return json({ error: "mailbox full" }, 429);
      }
      data.seq += 1;
      data[body.box].push({ seq: data.seq, ts: Date.now(), body: body.body });
      await this.save();
      this.notify();
      return json({ ok: true, seq: data.seq });
    }
    if (request.method === "GET" && url.pathname === "/messages") {
      const box = url.searchParams.get("box");
      const after = parseInt(url.searchParams.get("after") || "0", 10);
      const wait = Math.min(
        parseFloat(url.searchParams.get("wait") || "0") || 0, 30);
      if (!["agent", "client"].includes(box)) {
        return json({ error: "bad box" }, 400);
      }
      if (box === "agent" && !isAgent) {
        return json({ error: "bad channel auth" }, 403);
      }
      const deadline = Date.now() + wait * 1000;
      while (true) {
        this.prune();
        if (box === "agent") {
          data.agent = data.agent.filter((m) => m.seq > after);
        }
        const messages = data[box].filter((m) => m.seq > after).slice(0, 20);
        if (messages.length || Date.now() >= deadline) {
          await this.save();
          return json({ messages });
        }
        await new Promise((resolve) => {
          this.waiters.push(resolve);
          setTimeout(resolve, Math.max(50, deadline - Date.now()));
        });
        await this.load();
      }
    }
    return json({ error: "not found" }, 404);
  }
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (request.method === "OPTIONS") return json({ ok: true });
    if (url.pathname === "/" || url.pathname === "/p") {
      return new Response(PAGE, {
        headers: { "Content-Type": "text/html; charset=utf-8",
                   "Cache-Control": "no-store" },
      });
    }
    if (url.pathname === "/healthz") {
      return json({ ok: true, service: "donkeylink-relay" });
    }
    if (request.method === "POST" && url.pathname === "/v1/channels") {
      const body = await request.clone().json().catch(() => null);
      if (!body || typeof body.channel_id !== "string"
          || body.channel_id.length < 16 || body.channel_id.length > 64
          || typeof body.auth_hash !== "string"
          || body.auth_hash.length !== 64) {
        return json({ error: "bad channel registration" }, 400);
      }
      const stub = env.RELAY.get(env.RELAY.idFromName(body.channel_id));
      return stub.fetch(new Request("https://relay/register", {
        method: "POST", body: JSON.stringify(body),
        headers: { "Content-Type": "application/json" },
      }));
    }
    const match = url.pathname.match(/^\/v1\/channels\/([A-Za-z0-9_-]{16,64})\/messages$/);
    if (match) {
      const stub = env.RELAY.get(env.RELAY.idFromName(match[1]));
      const target = new URL("https://relay/messages");
      target.search = url.search;
      return stub.fetch(new Request(target, request));
    }
    return json({ error: "not found" }, 404);
  },
};
