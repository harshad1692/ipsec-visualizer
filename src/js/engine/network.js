'use strict';
// The unprotected network: router MTU, ECN marking, DF handling, routing.
// Classic script: shares the page's global scope with the other files in src/js, loaded in order by index.html.

/* ---------- the unprotected network ---------- */
function wan(p,from){seg(from,'R',kindOf(p));p.ttl--;
 if(p.ttl<=0){drop();tr('R','—','TTL expired: router drops the packet.','bad');return}
 if(p.len>NET.mtu&&!p.frags){
  if(p.df){drop();tr('R','§8.2',`${p.len} B is over the ${NET.mtu} B link MTU and DF is set: the router drops it and returns ICMP 3/4 (MTU ${NET.mtu}) to ${p.src}.`,'bad');
   const ic=mk({src:ADDR.R,dst:p.src,proto:'ICMP',icmpType:3,icmpCode:4,mtu:NET.mtu,len:56,orig:hdrOf(p)});routeR(ic);return}
  p.frags=Math.ceil((p.len-20)/(Math.floor((NET.mtu-20)/8)*8));tr('R','§8.1',`DF clear: the router fragments the ${p.len} B packet into ${p.frags} pieces.`,'warn')}
 if(NET.ce&&(p.ecn==='ECT(0)'||p.ecn==='ECT(1)')){p.ecn='CE';tr('R','RFC 3168','The queue is congested, so the router marks ECN CE on this header instead of dropping.','warn')}
 if(p.proto==='ESP'||p.proto==='AH'){NET.lastEsp=clone(p);if(NET.flip&&!QUIET){p.icvOk=false;NET.flip=false;tr('atk','—','The attacker flips one bit of this packet as it crosses the router.','bad')}}
 routeR(p)}
function routeR(p){const k=kindOf(p),n=ip2n(p.dst);
 if(p.dst===GW.A.out||inR(n,GW.A.lanR)){seg('R','gA',k);inbound(GW.A,p)}
 else if(p.dst===GW.B.out||inR(n,GW.B.lanR)){seg('R','gB',k);inbound(GW.B,p)}
 else if(p.dst===ADDR.web){seg('R','web',k);hostIn('web',p)}
 else if(p.dst===ADDR.atk){seg('R','atk',k);hostIn('atk',p)}
 else{drop();tr('R','—',`No route to ${p.dst}.`,'bad')}}
