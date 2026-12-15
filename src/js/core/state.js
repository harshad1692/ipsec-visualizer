'use strict';
// Lab state (gateways, SPD/SAD/PAD defaults) and the event stream the UI replays.
// Classic script: shares the page's global scope with the other files in src/js, loaded in order by index.html.

/* ---------- lab state ---------- */
const PROT={peer:'',sec:'esp',mode:'tunnel',enc:'aes256gcm16',integ:'sha256',df:'copy',dscp:'copy',ecn:true,sfc:false,pfp:{l:false,r:false,p:false,ports:false},win:32,esn:false,life:{soft:3000,hard:3600,softB:1000000,hardB:1200000}};
const E=(o)=>({...clone(PROT),lp:'ANY',rp:'ANY',proto:'ANY',...o});
function mkGW(n){const A=n==='A',me=A?ADDR.gA:ADDR.gB,peer=A?ADDR.gB:ADDR.gA,lan=A?'10.1.0.0/24':'10.2.0.0/24',plan=A?'10.2.0.0/24':'10.1.0.0/24';
 const spd=[E({name:'IKE',action:'BYPASS',l:me+'/32',r:peer+'/32',proto:'UDP',lp:'500',rp:'500'}),
  E({name:'site-to-site',action:'PROTECT',l:lan,r:plan,peer:A?'site-b.lab':'site-a.lab'})];
 if(A)spd.push(E({name:'quarantine',action:'DISCARD',l:lan,r:'10.66.0.0/16'}));
 spd.push(E({name:'internet',action:'BYPASS',l:lan,r:'ANY'}));
 return{name:n,node:'g'+n,label:'GW '+n,id:A?'site-a.lab':'site-b.lab',out:me,in:A?'10.1.0.1':'10.2.0.1',lan,lanR:addrR(lan),spd,
  pad:[{id:A?'site-b.lab':'site-a.lab',gw:peer,auth:'psk',secret:'Lab-Secret-2026',ike:'aes256-sha256-modp2048',ts:plan}],
  icmp:{frag:true,unreach:true,timex:false,payload:true,minPmtu:1280,aging:10},frag:'pre',sad:[],cache:new Map(),decor:false,fsOut:new Map(),fsIn:new Set()}}
let GW,CH,IKES,IKEL,AUD,TR,NET,clock,EV,QUIET,stats,chId;
function resetState(){GW={A:mkGW('A'),B:mkGW('B')};CH=[];IKES=[];IKEL=[];AUD=[];TR=[];clock=0;chId=0;EV=[];QUIET=false;stats={ok:0,drop:0};
 NET={mtu:1500,ce:false,reply:true,flip:false,lastEsp:null,anim:NET?NET.anim:true}}
NET=null;resetState();

/* ---------- event helpers ---------- */
const ev=o=>{if(!QUIET)EV.push(o)};
const tr=(n,s,m,k='info')=>ev({tr:{n,s,m,k}});
const seg=(a,b,c)=>ev({seg:[a,b,c]});
const kindOf=p=>p.proto==='ESP'||p.proto==='AH'?'esp':p.proto==='UDP'&&p.dport===500?'ike':isErr(p)?'icmp':'plain';
const drop=()=>{stats.drop++};
const fmtT=t=>`T+${String(Math.floor(t/3600)).padStart(2,'0')}:${String(Math.floor(t/60)%60).padStart(2,'0')}:${String(t%60).padStart(2,'0')}`;
function audit(g,sec,evt,p,spi){AUD.unshift({t:clock,g:g?g.label:'—',sec,evt,spi:spi||'',flow:p?`${p.src} → ${p.dst}`:'',proto:p?pdesc(p):''});if(AUD.length>400)AUD.pop();
 tr(g?g.node:'R',`§${sec}`,`Auditable event: ${evt}.`,'bad')}
