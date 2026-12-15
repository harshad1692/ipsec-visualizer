'use strict';
// Outbound processing, protected to unprotected (§5.1, §5.1.1, §5.1.2.1, §7, §8.2.1).
// Classic script: shares the page's global scope with the other files in src/js, loaded in order by index.html.

/* ---------- outbound processing (§5.1) ---------- */
function icmpBack(g,p,from,type,code,why,mtu){if(isErr(p)){tr(g.node,'§5.1.1','No ICMP is sent about an ICMP error.');return}
 if(from===g.node){tr(g.node,'§5.1.1',`The gateway's own stack is told: ${why}.`,'warn');return}
 const ic=mk({src:g.in,dst:p.src,proto:'ICMP',icmpType:type,icmpCode:code,mtu,len:56,orig:hdrOf(p)});
 tr(g.node,type===3&&code===4?'§8.2.1':'§5.1.1',`Sends ICMP ${type}/${code} (${why}) back to ${p.src}. Real stacks rate-limit these.`,'warn');
 seg(g.node,from,'icmp');hostIn(from,ic)}
function outbound(g,p,from){const N=g.node;
 tr(N,'§5.1 step 1',`${pdesc(p)} ${p.src} → ${p.dst}, ${p.len} B, arrives from the protected side. This gateway has one SPD, so selecting it is trivial.`);
 if(p.frag==='non')tr(N,'§4.4.1','Non-initial fragment: its port selectors are OPAQUE. An entry needs ANY (which includes OPAQUE) or OPAQUE to match.');
 const L=lookup(g,'out',p),e=L.e,pos=e?g.spd.indexOf(e)+1:0;
 tr(N,'§5.1 step 2–3',`${L.how}${e?`: entry ${pos} “${e.name}” → ${e.action}`:''}.`,e?'info':'bad');
 if(p.frag==='non'&&!L.sfc){const lim=e?g.spd.indexOf(e):g.spd.length,t=tuple(p,'out');
  const hit=g.spd.slice(0,lim).find(x=>x.action==='PROTECT'&&!trivialPorts(ebox(x))&&boxHas({...ebox(x),lp:[-1,65535],rp:[-1,65535]},t));
  if(hit){drop();audit(g,'7.3',`non-initial fragment would fall past PROTECT entry “${hit.name}”, whose port selectors it cannot be checked against; stateful fragment checking is off, so it is discarded rather than matched by a later entry`,p);return}}
 if(!e||e.action==='DISCARD'){drop();
  tr(N,'§5.1 step 3a',e?'DISCARD.':'Nothing matched, so the packet is discarded (an SPD must decide every packet).','bad');icmpBack(g,p,from,3,13,'communication administratively prohibited');return}
 if(e.action==='BYPASS'){tr(N,'§5.1 step 3a','BYPASS: forwarded in the clear.','ok');if(isErr(p)&&p.orig)tr(N,'§6.2','ICMP error bypassed in the clear, as its SPD entry allows.');p.ttl--;wan(p,N);return}
 if(e.mode==='transport'&&p.src!==g.out){drop();tr(N,'§4.1','A security gateway may use transport mode only for traffic it originates itself. Discarded.','bad');return}
 if(e.mode==='transport'&&p.frag!=='none'){drop();tr(N,'§4.1','Transport-mode SAs cannot carry IPv4 fragments. Discarded.','bad');return}
 if(p.frag==='non'&&e.pfp.ports){drop();tr(N,'§4.4.1','PFP on ports cannot populate an SA from OPAQUE values. Discarded.','bad');return}
 let s=findOut(g,e,p,L.sfc);
 if(isErr(p)&&p.orig&&g.icmp.payload){const ot=tuple(p.orig,'in');
  if(!s||!boxHas(s.sel,ot)){drop();audit(g,'6.2',`outbound ICMP error quotes ${p.orig.src} → ${p.orig.dst}, which no SA carries; no SA may be created for it`,p,s?s.spi:'');return}
  tr(N,'§6.2',`The quoted header (${p.orig.src} → ${p.orig.dst}), reversed, fits SA 0x${s.spi}: the error goes back on the SA carrying that flow.`,'ok')}
 if(!s){tr(N,'§5.1 step 3b','No SA matches. The packet is held and IKE is asked to create one (ACQUIRE).','warn');s=negotiate(g,e,p);
  if(!s){drop();tr(N,'§5.1 step 3b','SA negotiation failed, so the held packet is discarded.','bad');icmpBack(g,p,from,3,1,'host unreachable: SA negotiation failed');return}}
 else tr(N,'§4.4.2',`Outbound SA 0x${s.spi} already exists for these selectors.`);
 if(p.frag==='init'&&s.sfc)g.fsOut.set(`${p.src}|${p.dst}|${p.ipid}`,e);
 if(p.frag!=='none'&&trivialPorts(s.sel))tr(N,'§7.1','Fragment is carried because the SA\'s port selectors are ANY.');
 const max=s.esn?Number.MAX_SAFE_INTEGER:4294967295;
 if(s.seq>=max){audit(g,'4.4.2.1',`sequence number counter overflow on SA 0x${s.spi}; it must not be used further`,p,s.spi);const ch=CH.find(c=>c.id===s.ch);if(ch)rekey(ch,'sequence counter was exhausted');s=findOut(g,e,p);if(!s){drop();return}}
 const ol=outerLen(s,p.len);
 if(ol>s.pmtu){const mi=maxInner(s,s.pmtu);
  if(p.df){drop();tr(N,'§8.2.1 case 1',`Encapsulated size ${ol} B exceeds the SA's path MTU ${s.pmtu} B and DF is set: discard and tell the sender the usable MTU is ${mi} B.`,'bad');icmpBack(g,p,from,3,4,`fragmentation needed, MTU ${mi}`,mi);return}
  if(g.frag==='pre'){const fs=fragment(p,mi);tr(N,'§8.2.1 case 2',`DF is clear, so the inner packet is fragmented before IPsec into ${fs.length} pieces of at most ${mi} B. Each piece travels as its own ${s.sec.toUpperCase()} packet on the same SA.`,'warn');
   fs.forEach((f,i)=>emit(g,s,f,i>0));return}
  tr(N,'§8.1',`DF is clear and this gateway fragments after IPsec: the whole packet is encrypted and the ${ol} B outer packet will be fragmented on the unprotected side.`,'warn');emit(g,s,p,false,true);return}
 emit(g,s,p)}
function fragment(p,mi){const data=p.len-20,per=Math.floor((mi-20)/8)*8,out=[];for(let o=0;o<data;o+=per){const n=Math.min(per,data-o);out.push({...p,len:20+n,frag:o===0?(p.frag==='non'?'non':'init'):'non',df:false,fo:o})}return out}
function emit(g,s,p,quiet,post){const N=g.node,tun=s.mode==='tunnel';
 const inner={...p,ttl:tun?p.ttl-1:p.ttl};s.seq++;
 const o={id:++pid,src:tun?s.tsrc:p.src,dst:tun?s.tdst:p.dst,proto:s.sec==='ah'?'AH':'ESP',spi:s.spi,seq:s.seq,len:outerLen(s,p.len),ttl:tun?64:p.ttl,
  dscp:tun?(s.dscp==='copy'?p.dscp:+s.dscp):p.dscp,ecn:tun?(s.ecn?p.ecn:'Not-ECT'):p.ecn,df:post?false:tun?(s.df==='copy'?p.df:s.df==='set'):p.df,inner,sa:{sec:s.sec,mode:s.mode,enc:s.enc,integ:s.integ},icvOk:true,frag:'none'};
 if(!quiet){ev({pk:{t:`Plaintext at ${g.label}, before IPsec`,p:{...p}}});
  if(tun)tr(N,'§5.1.2.1',`Tunnel header built: src ${o.src} → dst ${o.dst} from the SAD; TTL 64 (constructed) while the inner TTL goes ${p.ttl}→${inner.ttl}; DS field ${s.dscp==='copy'?'copied':'set to the SA\'s value'} (${o.dscp}); ECN ${s.ecn?'copied':'not copied'} (${o.ecn}); DF ${s.df} → ${o.df?1:0}; protocol ${o.proto==='ESP'?50:51}; options never copied.`);
  else tr(N,'§4.1',`Transport mode: the ${o.proto} header goes between the original IP header and its payload.`);
  tr(N,'§4.4.2.1',`${o.proto} with SPI 0x${s.spi}, sequence ${s.seq} (${s.esn?'64-bit ESN':'32-bit counter'}), ${s.sec==='ah'?`AH ${s.integ}`:childProp(s)}. ${p.len} B in, ${o.len} B on the wire.`,'ok');
  ev({pk:{t:`On the wire, ${g.label} → peer`,p:o}})}
 s.bytes+=p.len;stats.bytes=(stats.bytes||0)+p.len;
 if(post){const per=Math.floor((s.pmtu-20)/8)*8;o.frags=Math.ceil((o.len-20)/per);tr(N,'§8.1',`Outer packet split into ${o.frags} fragments (outer DF clear).`)}
 wan(o,N);
 const ch=CH.find(c=>c.id===s.ch);
 if(ch&&g.sad.includes(s)){if(s.bytes>=s.life.hardB)expire(ch,'hard byte lifetime');else if(s.life.softB>0&&s.bytes>=s.life.softB&&!ch.soft){ch.soft=true;rekey(ch,'soft byte lifetime was reached')}}}
