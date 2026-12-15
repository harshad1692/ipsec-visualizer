'use strict';
// Inbound processing, unprotected to protected (§5.2, §6.1.1, §6.2, §7.3).
// Classic script: shares the page's global scope with the other files in src/js, loaded in order by index.html.

/* ---------- inbound processing (§5.2) ---------- */
function inbound(g,p){const N=g.node;
 if(p.frags)tr(N,'§5.2',`Reassembles ${p.frags} fragments first: IPsec only processes whole packets.`);
 if((p.proto==='ESP'||p.proto==='AH')&&p.dst===g.out){
  tr(N,'§5.2 step 2',`Addressed to this gateway with protocol ${p.proto==='ESP'?50:51}, so it goes to IPsec processing.`);
  const s=g.sad.find(x=>x.dir==='in'&&x.spi===p.spi&&x.tdst===p.dst&&x.sec===p.proto.toLowerCase());
  if(!s){drop();tr(N,'§4.1',`SAD lookup on SPI 0x${p.spi} + destination ${p.dst}: no entry.`,'bad');audit(g,'5.2 step 3a','no SAD entry for inbound IPsec packet; discarded',p,p.spi);return}
  tr(N,'§4.1',`SAD lookup on SPI 0x${p.spi} + destination ${p.dst} finds the inbound SA.`);
  const r=replayCheck(s,p.seq);if(r){drop();audit(g,'4.4.2.1',`anti-replay window rejects the packet: ${r}`,p,s.spi);return}
  if(!p.icvOk){drop();audit(g,'4.4.2.1',`integrity check value fails on SA 0x${s.spi}; packet dropped before decryption`,p,s.spi);return}
  replayCommit(s,p.seq);
  tr(N,'§5.2 step 4',`Sequence ${p.seq} fits the anti-replay window and the ICV verifies; ${p.proto==='AH'?'authenticated':'decrypted'} with ${s.sec==='ah'?s.integ:childProp(s)}.`,'ok');
  const i={...p.inner};s.bytes+=i.len;
  if(s.mode==='tunnel'){
   if(p.ecn==='CE'&&(i.ecn==='ECT(0)'||i.ecn==='ECT(1)')){i.ecn='CE';tr(N,'§5.1.2.1 note 6','Outer header arrived CE and the inner one is ECT, so the inner header is set to CE: the congestion signal survives decapsulation (RFC 6040).','warn')}
   tr(N,'§5.1.2.1',`Outer header removed. Outer DSCP ${p.dscp} is not copied inward and is not checked inbound (§4.4.2.1).`)}
  ev({pk:{t:`After ${p.proto} processing at ${g.label}`,p:{...i}}});
  const t=tuple(i,'in');let ok=boxHas(s.sel,t);
  if(!ok&&i.frag==='non'&&s.sfc&&g.fsIn.has(`${i.src}|${i.dst}|${i.ipid}`)){ok=true;tr(N,'§7.3','Stateful fragment checking: this non-initial fragment follows an initial fragment that passed the selector check.','ok')}
  if(!ok){drop();audit(g,'5.2 step 5',`inner packet ${i.src} → ${i.dst} (${pdesc(i)}) is outside SA 0x${s.spi}'s selectors ${selS(s.sel)}`,i,s.spi);
   const peer=GW[s.peer];ikeMsg(g,peer,'INFORMATIONAL request',['SK {','  N(INVALID_SELECTORS)',`  SPI=${s.spi}`,'}'],'Tells the peer the packet broke its selectors (the RFC says SHOULD, rate-limited).','warn');return}
  if(i.frag==='init'&&s.sfc)g.fsIn.add(`${i.src}|${i.dst}|${i.ipid}`);
  if(isErr(i)&&i.orig&&g.icmp.payload){const ot=tuple(i.orig,'out');
   if(!boxHas(s.sel,ot)){drop();audit(g,'6.2',`ICMP error through SA 0x${s.spi} quotes ${i.orig.src} → ${i.orig.dst}, which does not match the SA's selectors; not forwarded`,i,s.spi);return}
   tr(N,'§6.2','The quoted header inside the ICMP error also fits the SA\'s selectors.','ok')}
  tr(N,'§5.2 step 4',`Inner packet matches the SA selectors (${selS(s.sel)}).`,'ok');
  if(s.mode==='transport'){stats.ok++;tr(N,'§5.2','Delivered to the gateway\'s own stack.','ok');return}
  i.ttl--;toLan(g,i);return}
 if(p.proto==='ICMP'&&p.dst===g.out&&isErr(p)){gwIcmp(g,p);return}
 tr(N,'§5.2 step 2',`${pdesc(p)} from ${p.src} is not IPsec for this gateway, so it is checked against SPD-I.`);
 const L=lookup(g,'in',p),e=L.e;
 tr(N,'§5.2 step 3b',`${L.how}${e?`: entry ${g.spd.indexOf(e)+1} “${e.name}” → ${e.action}`:''}.`,e&&e.action==='BYPASS'?'info':'bad');
 if(!e){drop();audit(g,'5.2 step 3b','unprotected inbound packet matches no SPD-I entry; discarded',p);return}
 if(e.action==='PROTECT'){drop();audit(g,'5.2 step 3b',`unprotected packet matches PROTECT entry “${e.name}”; traffic in that range must arrive inside an SA`,p);return}
 if(e.action==='DISCARD'){drop();tr(N,'§5.2 step 3b','DISCARD.','bad');return}
 if(p.dst===g.out){stats.ok++;tr(N,'§5.2','BYPASS: delivered to the gateway itself.','ok');return}
 tr(N,'§5.2 step 3b','BYPASS: forwarded to the protected side unchanged.','ok');p.ttl--;toLan(g,p)}
function gwIcmp(g,p){const N=g.node,fn=p.icmpType===3&&p.icmpCode===4;
 tr(N,'§5.2 step 3c',`Unprotected ICMP ${p.icmpType}/${p.icmpCode} from ${p.src}. It is unauthenticated, so the local ICMP policy decides (§6.1.1).`,'warn');
 const acc=fn?g.icmp.frag:p.icmpType===3?g.icmp.unreach:p.icmpType===11?g.icmp.timex:false;
 if(!acc){drop();audit(g,'6.1.1',`unauthenticated ICMP ${p.icmpType}/${p.icmpCode} rejected by policy`,p);return}
 if(!fn){stats.ok++;tr(N,'§6.1.1','Accepted by policy and logged for diagnosis.','ok');return}
 const s=g.sad.find(x=>x.dir==='out'&&x.spi===(p.orig&&p.orig.spi));
 if(!s){tr(N,'§8.2.1','Accepted, but the quoted header names no outbound SA here, so it is ignored.','warn');return}
 let m=p.mtu;if(m<g.icmp.minPmtu){tr(N,'§6.1.1',`Reported MTU ${m} B is below this gateway's minimum of ${g.icmp.minPmtu} B, so it is clamped. That is the defence against spoofed PMTU messages.`,'warn');m=g.icmp.minPmtu}
 s.pmtu=m;s.pmtuAt=clock;stats.ok++;
 tr(N,'§8.2.1',`Path MTU of SA 0x${s.spi} set to ${m} B (SAD field). After ${s.sec.toUpperCase()} overhead the largest inner packet is ${maxInner(s,m)} B. The packet that triggered this was lost; send again to see the new behaviour.`,'ok')}
function toLan(g,p){const node=g.name==='A'?'hA':p.dst===ADDR.rB?'rB':'hB';
 if(!inR(ip2n(p.dst),g.lanR)){tr(g.node,'—',`${p.dst} is not on this gateway's LAN; nothing to deliver to.`,'warn');return}
 seg(g.node,node,kindOf(p));hostIn(node,p)}
function hostIn(node,p){stats.ok++;const who=`${NODE[node]} (${p.dst})`;
 if(p.proto==='ICMP'&&p.icmpType===8){tr(node,'—',`${who} receives the echo request: TTL ${p.ttl}, DSCP ${p.dscp}, ECN ${p.ecn}${p.frag!=='none'?`, ${p.frag==='init'?'first':'later'} fragment`:''}.`,'ok');
  if(NET.reply&&!QUIET&&p.frag==='none'){const r=mk({src:p.dst,dst:p.src,proto:'ICMP',icmpType:0,len:p.len,dscp:p.dscp,ecn:p.ecn==='CE'?'ECT(0)':p.ecn,df:p.df});tr(node,'—','Replies with an echo reply.');sendFrom(r,node)}}
 else if(isErr(p))tr(node,'—',`${who} receives ICMP ${p.icmpType}/${p.icmpCode}${p.mtu?`, next-hop MTU ${p.mtu}`:''} from ${p.src}.`,'warn');
 else tr(node,'—',`${who} receives ${pdesc(p)}, ${p.len} B, TTL ${p.ttl}, DSCP ${p.dscp}, ECN ${p.ecn}.`,'ok')}
function sendFrom(p,from){
 if(from==='hA'){seg('hA','gA',kindOf(p));outbound(GW.A,p,'hA')}
 else if(from==='hB'||from==='rB'){seg(from,'gB',kindOf(p));outbound(GW.B,p,from)}
 else if(from==='web'||from==='atk')wan(p,from);
 else if(from==='gA'||from==='gB')outbound(GW[from[1]],p,from)}
