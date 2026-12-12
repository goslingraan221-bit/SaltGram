const http=require('http'),crypto=require('crypto'),{WebSocketServer}=require('ws');
const URL_=process.env.UPSTASH_REDIS_REST_URL,KEY=process.env.UPSTASH_REDIS_REST_TOKEN,SECRET=process.env.SECRET||crypto.randomBytes(16).toString('hex');
const mem=new Map(),online=new Map(),fails=new Map();
// без Upstash всё хранится в памяти и пропадает при перезапуске
async function db(...c){
 if(URL_){const r=await fetch(URL_,{method:'POST',headers:{Authorization:'Bearer '+KEY},body:JSON.stringify(c)}),j=await r.json();if(j.error)throw Error(j.error);return j.result}
 const[op,k,v]=c;if(op=='GET')return mem.get(k)||null;if(op=='SET')return mem.set(k,v);if(op=='DEL')return mem.delete(k);
 if(op=='RPUSH')return mem.set(k,[...(mem.get(k)||[]),v].slice(-100));if(op=='LRANGE')return mem.get(k)||[];
}
const hash=(p,s)=>crypto.scryptSync(p,s,32).toString('hex'),token=u=>crypto.createHmac('sha256',SECRET).update(u.h).digest('hex');
const send=(ws,o)=>ws&&ws.readyState==1&&ws.send(JSON.stringify(o));
const server=http.createServer((q,r)=>r.end('SaltGram server OK'));
const wss=new WebSocketServer({server,maxPayload:500000});
async function auth(ws,m){
 const login=String(m.login||'').toLowerCase();
 if(!/^[a-z0-9_]{3,20}$/.test(login)||login=='saved'||login in {})return send(ws,{a:'err',t:'Недопустимый логин'});
 const f=fails.get(login)||{n:0,t:0};if(f.n>=5&&Date.now()-f.t<60000)return send(ws,{a:'err',t:'Слишком много попыток, подождите минуту'});
 let u=JSON.parse(await db('GET','u:'+login));
 if(!u){if(String(m.pass||'').length<6)return send(ws,{a:'err',t:'Аккаунта нет. Введите пароль от 6 символов'});const s=crypto.randomBytes(8).toString('hex');u={s,h:hash(m.pass,s)};await db('SET','u:'+login,JSON.stringify(u))}
 else if(!(m.token?m.token===token(u):hash(String(m.pass||''),u.s)===u.h)){fails.set(login,{n:f.n+1,t:Date.now()});return send(ws,{a:'err',t:'Неверный пароль или логин занят'})}
 fails.delete(login);const old=online.get(login);if(old&&old!==ws){send(old,{a:'kick'});old.close()}
 ws.login=login;online.set(login,ws);send(ws,{a:'ok',login,token:token(u)});
 const q=await db('LRANGE','q:'+login,0,-1);if(q.length){await db('DEL','q:'+login);for(const data of q)send(ws,{a:'msg',data})}
}
async function handle(ws,m){
 if(m.a=='auth')return auth(ws,m);
 if(!ws.login)return;
 if(m.a=='au'){if(ws.peer&&typeof m.d=='string'&&m.d.length<5000)send(ws.peer,{a:'au',d:m.d});return}
 if(m.a=='who'){ws.info=m.info;for(const l of (m.logins||[]).slice(0,200)){const o=online.get(l);if(o)send(ws,{a:'msg',data:JSON.stringify({...o.info,app:'volna',t:'hi',id:l,login:l})})}return}
 if(m.a=='find'){const l=String(m.login).toLowerCase();return send(ws,{a:'found',login:l,ok:l!=ws.login&&!!await db('GET','u:'+l)})}
 if(m.a=='send'){
  const to=String(m.to),p=JSON.parse(m.data);if(to==ws.login||!await db('GET','u:'+to))return send(ws,{a:'sent',mid:m.mid,ok:false});
  const data=JSON.stringify({...p,id:ws.login,login:ws.login}),o=online.get(to);
  if(p.t=='call'){ws.ring=to;if(!o)return send(ws,{a:'msg',data:JSON.stringify({app:'volna',t:'end',id:to,name:to})})}
  if(p.t=='accept'&&o&&o.ring==ws.login){ws.peer=o;o.peer=ws}
  if(p.t=='end'){if(ws.peer){ws.peer.peer=null;ws.peer=null}ws.ring=null}
  if(o)send(o,{a:'msg',data});else if(['msg','edit','del','react','read'].includes(p.t))await db('RPUSH','q:'+to,data);
  send(ws,{a:'sent',mid:m.mid,ok:true});
 }
}
wss.on('connection',ws=>{ws.live=true;ws.on('pong',()=>ws.live=true);ws.on('error',()=>{});
 ws.on('message',async d=>{try{await handle(ws,JSON.parse(d))}catch(e){console.error(e.message)}});
 ws.on('close',()=>{if(online.get(ws.login)===ws)online.delete(ws.login);if(ws.peer){send(ws.peer,{a:'msg',data:JSON.stringify({app:'volna',t:'end',id:ws.login,name:ws.login})});ws.peer.peer=null}})});
setInterval(()=>wss.clients.forEach(ws=>{if(!ws.live)return ws.terminate();ws.live=false;ws.ping()}),30000);
server.listen(process.env.PORT||3000);
