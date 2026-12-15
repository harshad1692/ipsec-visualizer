'use strict';
// Packet model and the 5-tuple a gateway extracts for SPD/SAD matching.
// Classic script: shares the page's global scope with the other files in src/js, loaded in order by index.html.

/* ---------- packets ---------- */
const ADDR={hA:'10.1.0.10',hB:'10.2.0.20',rB:'10.2.0.254',web:'198.18.0.5',atk:'198.18.0.66',R:'192.0.2.1',gA:'203.0.113.1',gB:'198.51.100.1'};
const NODE={hA:'Host A',gA:'GW A',R:'Router',gB:'GW B',hB:'Host B',rB:'LAN-B router',web:'Web host',atk:'Attacker',sys:'Lab',clock:'Clock'};
let pid=0;
const mk=o=>({id:++pid,src:'0.0.0.0',dst:'0.0.0.0',proto:'ICMP',sport:0,dport:0,icmpType:8,icmpCode:0,len:84,df:false,dscp:0,ecn:'Not-ECT',ttl:64,frag:'none',ipid:4242,...o});
const isErr=p=>p.proto==='ICMP'&&[3,11,12].includes(p.icmpType);
function pdesc(p){if(p.proto==='ICMP')return p.icmpType===8?'ICMP echo':p.icmpType===0?'ICMP echo reply':`ICMP ${p.icmpType}/${p.icmpCode}`;
 if(p.proto==='TCP'||p.proto==='UDP')return p.frag==='non'?`${p.proto} (ports opaque)`:`${p.proto} ${p.sport}→${p.dport}`;
 if(p.proto==='ESP'||p.proto==='AH')return`${p.proto} SPI 0x${p.spi}`;return p.proto}
function tuple(p,dir){const out=dir==='out';let lp,rp;
 if(p.frag==='non'){lp=rp=-1}else if(p.proto==='ICMP'){lp=p.icmpType??0;rp=p.icmpCode??0}
 else if(p.proto==='TCP'||p.proto==='UDP'){lp=out?p.sport:p.dport;rp=out?p.dport:p.sport}else{lp=rp=0}
 return{l:ip2n(out?p.src:p.dst),r:ip2n(out?p.dst:p.src),p:PN[p.proto]??0,lp,rp}}
const hdrOf=p=>({src:p.src,dst:p.dst,proto:p.proto,sport:p.sport,dport:p.dport,spi:p.spi,icmpType:p.icmpType,icmpCode:p.icmpCode});
