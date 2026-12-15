'use strict';
// IPv4 addresses, selector ranges and multi-dimensional boxes (RFC 4301 §4.4.1.1).
// Classic script: shares the page's global scope with the other files in src/js, loaded in order by index.html.

/* ---------- addresses, selectors, boxes ---------- */
const ip2n=s=>s.split('.').reduce((a,o)=>a*256+(+o),0);
const n2ip=n=>[24,16,8,0].map(s=>(n>>>s)&255).join('.');
const IPRE=/^\d{1,3}(\.\d{1,3}){3}$/;
function addrR(s){s=String(s).trim();if(/^any$/i.test(s))return[0,4294967295];
 if(s.includes('-')){const[a,b]=s.split('-').map(x=>x.trim());if(!IPRE.test(a)||!IPRE.test(b))throw Error(`bad address range “${s}”`);return[ip2n(a),ip2n(b)]}
 const[a,m]=s.split('/');if(!IPRE.test(a)||a.split('.').some(o=>+o>255))throw Error(`bad address “${s}”`);
 const b=m===undefined?32:+m;if(!(b>=0&&b<=32))throw Error(`bad prefix “${s}”`);const size=2**(32-b),n=ip2n(a),lo=Math.floor(n/size)*size;return[lo,lo+size-1]}
const PN={ICMP:1,TCP:6,UDP:17,ESP:50,AH:51};
const PNAME=Object.fromEntries(Object.entries(PN).map(([k,v])=>[v,k]));
function protoR(s){s=String(s).trim().toUpperCase();if(s==='ANY')return[0,255];if(PN[s])return[PN[s],PN[s]];const n=+s;if(Number.isInteger(n)&&n>=0&&n<=255)return[n,n];throw Error(`bad protocol “${s}”`)}
function portR(s){s=String(s).trim().toUpperCase();if(s==='ANY')return[-1,65535];if(s==='OPAQUE')return[-1,-1];
 const[a,b]=s.includes('-')?s.split('-'):[s,s];const x=+a,y=+b;if(!Number.isInteger(x)||!Number.isInteger(y)||x<0||y>65535||x>y)throw Error(`bad port “${s}”`);return[x,y]}
const DIMS=['l','r','p','lp','rp'];
const ebox=e=>({l:addrR(e.l),r:addrR(e.r),p:protoR(e.proto),lp:portR(e.lp),rp:portR(e.rp)});
const inR=(v,[a,b])=>v>=a&&v<=b;
const boxHas=(b,t)=>DIMS.every(d=>inR(t[d],b[d]));
const boxX=(a,b)=>{const o={};for(const d of DIMS){const lo=Math.max(a[d][0],b[d][0]),hi=Math.min(a[d][1],b[d][1]);if(lo>hi)return null;o[d]=[lo,hi]}return o};
const boxIn=(a,b)=>DIMS.every(d=>a[d][0]>=b[d][0]&&a[d][1]<=b[d][1]);
function boxSub(a,b){if(!boxX(a,b))return[a];const out=[];let c={...a};
 for(const d of DIMS){if(b[d][0]>c[d][0]){out.push({...c,[d]:[c[d][0],b[d][0]-1]});c={...c,[d]:[b[d][0],c[d][1]]}}
  if(b[d][1]<c[d][1]){out.push({...c,[d]:[b[d][1]+1,c[d][1]]});c={...c,[d]:[c[d][0],b[d][1]]}}}return out}
const flip=b=>({l:b.r,r:b.l,p:b.p,lp:b.rp,rp:b.lp});
function rS([lo,hi]){if(lo===0&&hi===4294967295)return'ANY';if(lo===hi)return n2ip(lo);const sz=hi-lo+1,lg=Math.log2(sz);
 if(Number.isInteger(lg)&&lo%sz===0)return`${n2ip(lo)}/${32-lg}`;return`${n2ip(lo)}–${n2ip(hi)}`}
function pS([lo,hi]){if(lo===-1&&hi===65535)return'ANY';if(lo===-1&&hi===-1)return'OPAQUE';if(lo===-1)return`OPAQUE,0–${hi}`;return lo===hi?String(lo):`${lo}–${hi}`}
const prS=([lo,hi])=>lo===0&&hi===255?'ANY':lo===hi?(PNAME[lo]||String(lo)):`${lo}–${hi}`;
const selS=b=>`${rS(b.l)} ⇄ ${rS(b.r)} · ${prS(b.p)}${b.lp[0]===-1&&b.lp[1]===65535&&b.rp[0]===-1&&b.rp[1]===65535?'':` · ports ${pS(b.lp)} → ${pS(b.rp)}`}`;
const trivialPorts=b=>b.lp[0]===-1&&b.lp[1]===65535&&b.rp[0]===-1&&b.rp[1]===65535;
function padAllows(pad,range){return pad.ts.split(',').some(x=>{try{const r=addrR(x);return range[0]>=r[0]&&range[1]<=r[1]}catch(_){return false}})}
