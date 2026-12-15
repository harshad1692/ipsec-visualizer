'use strict';
// Renderers: trace, inspector, databases, IKE log, audit log, coverage, strongSwan configs.
// Classic script: shares the page's global scope with the other files in src/js, loaded in order by index.html.

/* ---------- renderers ---------- */
function layersOf(p){const ip=(t,x)=>({t,d:`${x.src} → ${x.dst} · TTL ${x.ttl} · DSCP ${x.dscp} · ${x.ecn} · DF ${x.df?1:0} · ${x.len} B${x.frag&&x.frag!=='none'?` · ${x.frag==='init'?'MF=1, offset 0':'offset '+(x.fo||1480)}`:''}`,c:'ip'});
 const l4=x=>x.proto==='ICMP'?{t:'ICMP',d:`type ${x.icmpType} code ${x.icmpCode}${x.mtu?` · MTU ${x.mtu}`:''}${x.orig?` · quotes ${x.orig.src} → ${x.orig.dst}`:''}`,c:'l4'}:x.frag==='non'?{t:'Fragment data',d:'no transport header (ports OPAQUE)',c:'pay'}:{t:x.proto,d:`${x.sport} → ${x.dport}`,c:'l4'};
 if(p.proto!=='ESP'&&p.proto!=='AH')return{L:[ip('IPv4',p),l4(p),{t:'Payload',d:`${Math.max(0,p.len-28)} B`,c:'pay'}]};
 const s=p.sa||{sec:'esp',mode:'tunnel',enc:'?',integ:'?'},i=p.inner||{},tun=s.mode==='tunnel';
 const inner=[...(tun?[ip('Inner IPv4',i)]:[]),l4(i),{t:'Payload',d:`${Math.max(0,(i.len||0)-28)} B`,c:'pay'}];
 const L=[ip(tun?'Outer IPv4':'IPv4 (original)',{...p,frag:p.frags?'none':p.frag})];
 if(s.sec==='ah')return{L:[...L,{t:'AH',d:`SPI 0x${p.spi} · seq ${p.seq} · ICV`,c:'esp'}],g:{auth:1,l:'Visible, but covered by the AH ICV',items:inner}};
 return{L:[...L,{t:'ESP header',d:`SPI 0x${p.spi} · seq ${p.seq}`,c:'esp'},{t:'IV',d:s.enc==='null'?'none':s.enc.includes('gcm')?'8 B':'16 B',c:'esp'}],g:{l:s.enc==='null'?'NULL encryption: readable':`Encrypted · ${s.enc}`,items:[...inner,{t:'ESP trailer',d:`pad · next header ${tun?4:PN[i.proto]||1}`,c:'pay'}]},A:[{t:'ICV',d:p.icvOk===false?'corrupted':s.enc.includes('gcm')?'16 B tag':`${s.integ}`,c:'icv'}]}}
function lyH(x){return`<div class="ly c-${x.c}"><b>${esc(x.t)}</b><span>${esc(x.d)}</span></div>`}
function renderInsp(){const el=$('#insp'),T=TR[0];
 if(!T||!T.pk.length){el.innerHTML='<p class="empty">No packets yet. Send one, or run a scenario.</p>';return}
 el.innerHTML=T.pk.map(k=>{const v=layersOf(k.p);return`<div class="pk"><h4>${esc(k.t)}</h4><div class="layers">${v.L.map(lyH).join('')}${v.g?`<div class="encg${v.g.auth?' auth':''}" data-l="${esc(v.g.l)}">${v.g.items.map(lyH).join('')}</div>`:''}${(v.A||[]).map(lyH).join('')}</div></div>`}).join('')}
function renderTrace(){const el=$('#trc');
 if(!TR.length){el.innerHTML='<p class="empty">Nothing sent yet. Try “Send packet” above, or pick a scenario.</p>';return}
 el.innerHTML=TR.map((T,j)=>`<details class="tjob"${j===0?' open':''}><summary>${esc(T.title)}</summary>${T.lines.length?T.lines.map(l=>`<div class="tl ${l.k}"><span class="n">${esc(NODE[l.n]||l.n)}</span><span class="m">${l.s?`<span class="s">${esc(l.s)}</span>`:''}${esc(l.m)}</span></div>`).join(''):'<p class="empty">…</p>'}</details>`).join('')}
function renderStatus(){const nIn=GW.A.sad.length+GW.B.sad.length,nIke=IKES.filter(x=>x.up).length;
 $('#status').innerHTML=`<span><b>${nIke}</b> IKE SA${nIke===1?'':'s'}</span><span><b>${CH.length}</b> Child SA${CH.length===1?'':'s'} (${nIn} SAD entries)</span><span><b>${AUD.length}</b> audit event${AUD.length===1?'':'s'}</span>${busy?'<span>Processing…</span>':''}`;
 $('#clk').textContent=fmtT(clock)}
let tab='A',editing=null,edErr='';
function spdRow(g,e,i){const pr=e.action==='PROTECT'?`${e.sec.toUpperCase()} ${e.mode} ${childProp(e)} → ${esc(e.peer)}${Object.entries(e.pfp).filter(x=>x[1]).length?` · PFP ${Object.entries(e.pfp).filter(x=>x[1]).map(x=>x[0]).join(',')}`:''}${e.sfc?' · SFC':''}`:'—';
 return`<tr><td class="m">${i+1}</td><td>${esc(e.name)}</td><td><span class="act a-${e.action}">${e.action}</span></td><td class="m">${esc(e.l)}</td><td class="m">${esc(e.r)}</td><td class="m">${esc(e.proto)}</td><td class="m">${esc(e.lp)}</td><td class="m">${esc(e.rp)}</td><td>${pr}</td><td><div class="rb"><button data-s="up" data-i="${i}" aria-label="Move entry ${i+1} up"${i?'':' disabled'}>↑</button><button data-s="down" data-i="${i}" aria-label="Move entry ${i+1} down"${i<g.spd.length-1?'':' disabled'}>↓</button><button data-s="edit" data-i="${i}">Edit</button><button data-s="del" data-i="${i}" aria-label="Delete entry ${i+1}">Delete</button></div></td></tr>`}
const opt=(v,list)=>list.map(o=>{const[a,b]=Array.isArray(o)?o:[o,o];return`<option value="${esc(a)}"${String(a)===String(v)?' selected':''}>${esc(b)}</option>`}).join('');
function editor(g){if(editing===null)return'';const e=editing.e,p=e.action==='PROTECT';const f=(id,l,v)=>`<div><label for="ed-${id}">${l}</label><input type="text" id="ed-${id}" value="${esc(v)}" spellcheck="false"></div>`;
 const s=(id,l,v,list)=>`<div><label for="ed-${id}">${l}</label><select id="ed-${id}">${opt(v,list)}</select></div>`;
 const c=(id,l,v)=>`<label class="chk"><input type="checkbox" id="ed-${id}"${v?' checked':''}> ${l}</label>`;
 return`<div class="ed"><h3 style="margin-top:0">${editing.i<0?'New SPD entry':`Edit entry ${editing.i+1}`} on ${g.label}</h3><div class="edg">
 ${f('name','Name',e.name)}${s('action','Action',e.action,['PROTECT','BYPASS','DISCARD'])}${f('l','Local address (CIDR, range or ANY)',e.l)}${f('r','Remote address',e.r)}
 ${f('proto','Next-layer protocol (ANY, TCP, UDP, ICMP or number)',e.proto)}${f('lp','Local port, or ICMP type',e.lp)}${f('rp','Remote port, or ICMP code',e.rp)}
 ${p?`${s('peer','Peer (PAD entry)',e.peer,g.pad.map(x=>x.id))}${s('sec','Protocol',e.sec,[['esp','ESP'],['ah','AH']])}${s('mode','Mode',e.mode,['tunnel','transport'])}
 ${s('enc','ESP encryption',e.enc,[['aes256gcm16','aes256gcm16 (AEAD)'],['aes256','aes256 (CBC)'],['aes128','aes128 (CBC)'],['null','null']])}${s('integ','Integrity',e.integ,[['sha256','sha256'],['sha384','sha384'],['sha1','sha1'],['none','none']])}
 ${s('df','DF bit (§8.1)',e.df,['copy','set','clear'])}${s('dscp','Outer DSCP (§5.1.2.1)',e.dscp,[['copy','copy from inner'],['0','set 0'],['46','set 46 (EF)']])}
 <div><label for="ed-win">Anti-replay window</label><input type="number" id="ed-win" min="0" max="1024" value="${e.win}"></div>
 <div><label for="ed-soft">Soft lifetime (s, 0 = never rekey)</label><input type="number" id="ed-soft" min="0" value="${e.life.soft}"></div><div><label for="ed-hard">Hard lifetime (s)</label><input type="number" id="ed-hard" min="1" value="${e.life.hard}"></div>
 <div><label for="ed-softb">Soft lifetime (bytes)</label><input type="number" id="ed-softb" min="0" value="${e.life.softB}"></div><div><label for="ed-hardb">Hard lifetime (bytes)</label><input type="number" id="ed-hardb" min="1" value="${e.life.hardB}"></div>
 <div class="full" style="display:flex;flex-wrap:wrap;gap:0 18px">${c('ecn','Copy ECN',e.ecn)}${c('esn','64-bit ESN',e.esn)}${c('sfc','Stateful fragment checking (§7.3)',e.sfc)}<span class="note" style="align-self:center">Populate from packet:</span>${c('pfl','local addr',e.pfp.l)}${c('pfr','remote addr',e.pfp.r)}${c('pfpr','protocol',e.pfp.p)}${c('pfpo','ports',e.pfp.ports)}</div>`:''}
 </div>${edErr?`<div class="err" role="alert">${esc(edErr)}</div>`:''}<div class="bar"><button class="pri" data-s="save" style="background:var(--g);color:var(--lime);border-color:var(--g)">Save entry</button><button data-s="cancel">Cancel</button></div></div>`}
function saCard(s){const g=GW[s.g],tun=s.mode==='tunnel';const age=clock-s.born,lt=s.life,tp=Math.min(100,age/lt.hard*100),bp=Math.min(100,s.bytes/lt.hardB*100);
 const win=s.dir==='in'?(()=>{const n=Math.min(s.win,64),lo=Math.max(1,s.T-n+1);let h='';for(let q=lo;q<lo+n;q++)h+=`<i class="${q<=s.T&&s.rx.includes(q)?'on':''}" title="seq ${q}"></i>`;return`<dt>Replay</dt><dd>window ${s.win}, right edge ${s.T}<div class="win" aria-label="Anti-replay window">${h}</div></dd>`})():`<dt>Seq counter</dt><dd>${s.seq.toLocaleString('en-US')}${s.esn?' (ESN)':' of 4,294,967,295'}</dd><dt>Path MTU</dt><dd>${s.pmtu} B (inner max ${maxInner(s,s.pmtu)} B)</dd>`;
 return`<div class="sa"><h4><span>SPI 0x${s.spi}</span><span class="note">${s.dir==='out'?`outbound → GW ${s.peer}`:`inbound ← GW ${s.peer}`}</span></h4><dl class="kv">
 <dt>Selectors</dt><dd>${esc(selS(s.sel))}</dd><dt>Protocol</dt><dd>${s.sec.toUpperCase()} ${s.mode} · ${s.sec==='ah'?s.integ:childProp(s)}</dd>${tun?`<dt>Tunnel</dt><dd>${s.tsrc} → ${s.tdst}</dd>`:''}
 ${win}<dt>Flags</dt><dd>DF ${s.df} · DSCP ${s.dscp} · ECN ${s.ecn?'copy':'off'} · SFC ${s.sfc?'on':'off'}</dd>
 <dt>Lifetime</dt><dd>${age}s / ${lt.hard}s<div class="meter"><i style="width:${tp}%"></i>${lt.soft?`<s style="left:${Math.min(100,lt.soft/lt.hard*100)}%"></s>`:''}</div>${s.bytes.toLocaleString('en-US')} / ${lt.hardB.toLocaleString('en-US')} B<div class="meter"><i style="width:${bp}%"></i>${lt.softB?`<s style="left:${Math.min(100,lt.softB/lt.hardB*100)}%"></s>`:''}</div></dd>
 </dl>${s.dir==='out'&&g.name?`<button data-sa="${s.spi}" data-g="${s.g}">Set counter to 2³²−1</button>`:''}</div>`}
function renderDB(){const g=GW[tab];$('#tabA').setAttribute('aria-selected',tab==='A');$('#tabB').setAttribute('aria-selected',tab==='B');
 const ov=overlaps(g),dc=g.decor?decor(g):null;
 const cache=[...g.cache.values()].filter(c=>g.spd.includes(c.e));
 const ike=IKES.filter(x=>x.up&&(x.i===g.name||x.r===g.name));
 $('#dbv').innerHTML=`
 <h3>Security Policy Database (§4.4.1)</h3><p class="sub">Ordered: the first matching entry decides. Ports accept ANY, OPAQUE, a number or a range. For ICMP, the local port holds the type and the remote port the code. Packets that match nothing are discarded.</p>
 <div class="scroll"><table><thead><tr><th>#</th><th>Name</th><th>Action</th><th>Local</th><th>Remote</th><th>Proto</th><th>Local port</th><th>Remote port</th><th>Protection</th><th></th></tr></thead><tbody>${g.spd.map((e,i)=>spdRow(g,e,i)).join('')}</tbody></table></div>
 <div class="bar"><button data-s="add">Add SPD entry</button></div>${editor(g)}
 <h3>Decorrelation and caches (§4.4.1, Appendix B)</h3>
 <p class="sub">${ov.length?`Entries ${ov.map(x=>x.join('↔')).join(', ')} overlap, so this SPD is <b>correlated</b>: ${g.decor?'the decorrelated form below is searched, which makes caching safe.':'it must be searched in order and caching is off.'}`:'No entries overlap, so this SPD is already decorrelated and can be cached.'}</p>
 <label class="chk"><input type="checkbox" id="decor"${g.decor?' checked':''}> Search the decorrelated SPD and enable the cache</label>
 ${dc?`<details><summary style="cursor:pointer;min-height:40px;display:flex;align-items:center">Decorrelated SPD: ${dc.length} non-overlapping entries</summary><div class="scroll"><table><thead><tr><th>From</th><th>Action</th><th>Local</th><th>Remote</th><th>Proto</th><th>Local port</th><th>Remote port</th></tr></thead><tbody>${dc.map(x=>`<tr><td>${x.i+1} ${esc(x.e.name)}</td><td><span class="act a-${x.e.action}">${x.e.action}</span></td><td class="m">${rS(x.b.l)}</td><td class="m">${rS(x.b.r)}</td><td class="m">${prS(x.b.p)}</td><td class="m">${pS(x.b.lp)}</td><td class="m">${pS(x.b.rp)}</td></tr>`).join('')}</tbody></table></div></details>`:''}
 <div class="scroll" style="margin-top:8px">${cache.length?`<table class="stack"><thead><tr><th>Cache</th><th>Local</th><th>Remote</th><th>Proto</th><th>Ports</th><th>Entry</th><th>Hits</th></tr></thead><tbody>${cache.map(c=>`<tr><td>${c.dir==='in'?'SPD-I':c.e.action==='PROTECT'?'SPD-S':'SPD-O'}</td><td class="m">${n2ip(c.t.l)}</td><td class="m">${n2ip(c.t.r)}</td><td class="m">${PNAME[c.t.p]||c.t.p}</td><td class="m">${c.t.lp<0?'OPAQUE':c.t.lp} → ${c.t.rp<0?'OPAQUE':c.t.rp}</td><td>${esc(c.e.name)}</td><td class="m">${c.hits}</td></tr>`).join('')}</tbody></table>`:'<p class="note">Cache is empty.</p>'}</div>
 <h3>Security Association Database (§4.4.2)</h3>
 ${g.sad.length?`<div class="sas">${g.sad.map(saCard).join('')}</div>`:'<p class="note">No SAs. They are created on demand when a packet hits a PROTECT entry.</p>'}
 ${ike.length?`<p class="note" style="margin-top:10px">IKE SA with GW ${ike[0].i===g.name?ike[0].r:ike[0].i}: SPIs ${ike[0].si} / ${ike[0].sr}, ${esc(ike[0].prop)}, ${g.name===ike[0].i?'this gateway initiated':'peer initiated'}.</p>`:''}
 <h3>Peer Authorization Database (§4.4.3)</h3><p class="sub">Who may talk IKE to this gateway, how they authenticate, and which addresses they may claim for Child SAs. IKE checks it before the SPD.</p>
 <div class="scroll"><table><thead><tr><th>Peer ID (FQDN)</th><th>Gateway address</th><th>Auth</th><th>Pre-shared key</th><th>IKE proposal</th><th>Child SA addresses it may assert</th><th></th></tr></thead><tbody>${g.pad.map((p,i)=>`<tr>
  <td><input type="text" aria-label="Peer ID" data-pad="${i}" data-f="id" value="${esc(p.id)}"></td><td><input type="text" aria-label="Gateway address" data-pad="${i}" data-f="gw" value="${esc(p.gw)}"></td><td class="m">PSK</td>
  <td><input type="text" aria-label="Pre-shared key" data-pad="${i}" data-f="secret" value="${esc(p.secret)}"></td>
  <td><select aria-label="IKE proposal" data-pad="${i}" data-f="ike">${opt(p.ike,['aes256-sha256-modp2048','aes256-sha256-ecp256','aes128-sha256-modp2048','aes256-sha384-ecp384'])}</select></td>
  <td><input type="text" aria-label="Authorized child SA addresses" data-pad="${i}" data-f="ts" value="${esc(p.ts)}"></td><td><button data-pdel="${i}">Delete</button></td></tr>`).join('')}</tbody></table></div>
 <div class="bar"><button data-s="padadd">Add PAD entry</button></div>
 <h3>ICMP, fragment and PMTU policy (§6, §7, §8)</h3><div class="pol">
  <label class="chk"><input type="checkbox" data-ic="frag"${g.icmp.frag?' checked':''}> Accept unprotected ICMP 3/4 (PMTU)</label>
  <label class="chk"><input type="checkbox" data-ic="unreach"${g.icmp.unreach?' checked':''}> Accept other unprotected type 3</label>
  <label class="chk"><input type="checkbox" data-ic="timex"${g.icmp.timex?' checked':''}> Accept unprotected type 11</label>
  <label class="chk"><input type="checkbox" data-ic="payload"${g.icmp.payload?' checked':''}> Check headers quoted in ICMP errors (§6.2)</label>
  <div><label for="ic-min">Minimum accepted PMTU (B)</label><input type="number" id="ic-min" min="68" max="9000" value="${g.icmp.minPmtu}"></div>
  <div><label for="ic-age">PMTU aging period (min)</label><input type="number" id="ic-age" min="1" max="600" value="${g.icmp.aging}"></div>
  <div><label for="ic-frag">Fragment oversized DF-clear packets</label><select id="ic-frag">${opt(g.frag,[['pre','before IPsec (protected side)'],['post','after IPsec (unprotected side)']])}</select></div></div>`}
function renderIKE(){$('#ikel').innerHTML=IKEL.length?IKEL.map(m=>`<details><summary><span class="k k-${m.kind==='fail'?'fail':m.kind==='warn'?'warn':'ike'}">${m.kind==='fail'?'failed':m.kind==='warn'?'notice':'IKE'}</span><b>${esc(m.name)}</b><span class="note">GW ${m.from} → GW ${m.to} · ${fmtT(m.t)}</span></summary><div class="f">${m.fields.map(esc).join('\n')}</div><p class="note" style="margin:0">${esc(m.note)}</p></details>`).join(''):'<p class="empty">No IKE traffic yet.</p>'}
function renderAudit(){$('#aud').innerHTML=AUD.length?`<table class="stack"><thead><tr><th>Time</th><th>Where</th><th>§</th><th>Event</th><th>SPI</th><th>Flow</th></tr></thead><tbody>${AUD.map(a=>`<tr><td class="m">${fmtT(a.t)}</td><td>${esc(a.g)}</td><td class="m">${esc(a.sec)}</td><td>${esc(a.evt)}</td><td class="m">${a.spi?'0x'+esc(a.spi):''}</td><td class="m">${esc(a.flow)} · ${esc(a.proto)}</td></tr>`).join('')}</tbody></table>`:'<p class="empty">No auditable events yet. The attacker buttons generate some.</p>'}
const COV=[
 ['§3, §4.1','SAs, SPIs, tunnel vs transport; transport only for the gateway\'s own traffic, no IPv4 fragments in transport mode','y'],
 ['§4.1','Inbound SAD lookup by SPI + destination; miss is discarded and audited','y'],
 ['§4.2','ESP with NULL encryption and no integrity refused and audited','y'],
 ['§4.3, App. E','Combining SAs: nested or bundled SAs','n','Optional in the RFC'],
 ['§4.4.1','Ordered SPD with PROTECT / BYPASS / DISCARD, implicit discard, SPD-S / SPD-O / SPD-I behaviour','y'],
 ['§4.4.1','ANY and OPAQUE selector values, populate-from-packet (PFP) flags','y'],
 ['§4.4.1, App. B','Overlap detection, decorrelation algorithm, SPD caches allowed only when decorrelated','y'],
 ['§4.4.1.1','Selectors: local and remote address ranges, next-layer protocol, ports, ICMP type and code','p','Name and Mobility Header selectors and IPv6 are not modelled'],
 ['§4.4.2.1','SAD fields: SPI, sequence counter, overflow handling, anti-replay window, algorithms, lifetimes (time and bytes, soft and hard), mode, tunnel addresses, DF, DSCP, ECN, PMTU, stateful fragment checking','y','No real cryptography: keys and ciphertext are simulated'],
 ['§4.4.3','PAD: peer IDs, peer address, PSK authentication, child SA authorization ranges, checked before the SPD','p','PSK only; certificates and other ID types are not modelled'],
 ['§4.5','SA management via IKEv2: IKE_SA_INIT, IKE_AUTH, CREATE_CHILD_SA, rekey, delete, narrowing, INVALID_SELECTORS','p','Simplified IKEv2 (RFC 7296); manual keying not modelled'],
 ['§5.1','Outbound processing steps 1–4, ACQUIRE on a missing SA, held packet discarded on failure','y'],
 ['§5.1.1','ICMP 3/13 on policy discard, 3/1 on negotiation failure','y','Rate limiting is only mentioned'],
 ['§5.1.2.1','IPv4 tunnel header: TTL, DSCP copy or set, ECN copy, DF copy / set / clear, CE propagation on decapsulation','y'],
 ['§5.1.2.2','IPv6 tunnel header','n'],
 ['§5.2','Inbound processing steps 1–5: demux, SAD and SPD-I lookups, selector check, INVALID_SELECTORS','y'],
 ['§6.1.1','Unprotected ICMP errors filtered by type and code; minimum PMTU','y'],
 ['§6.1.2','Protected-side ICMP errors addressed to the gateway','n'],
 ['§6.2','Transit ICMP errors: quoted header checked against SA selectors on both sides; no SA created for errors','y'],
 ['§7.1','Fragments carried on SAs with ANY ports','y'],
 ['§7.2','Separate tunnel SAs for non-initial fragments','p','Possible with OPAQUE port entries; minimum-offset check not modelled'],
 ['§7.3, §7.4','Stateful fragment checking flag; non-initial fragments discarded and audited without it','y'],
 ['§8.1','DF bit copy / set / clear per SA','y'],
 ['§8.2–§8.2.2','PMTU discovery, propagation into the SAD, cases 1 and 2, PMTU aging','y','Case 3 (IPv6) not modelled'],
 ['§9','Audit log with time, gateway, SPI, addresses and protocol','y'],
 ['Elsewhere','Multiple SPDs and interfaces, BITS / BITW, multicast SAs, IPv6','n','The lab has one SPD per gateway on IPv4']];
function renderCov(){$('#cov').innerHTML=`<thead><tr><th>Section</th><th>What the lab does</th><th>Status</th><th>Limits</th></tr></thead><tbody>${COV.map(([s,w,st,n])=>`<tr><td>${s}</td><td>${esc(w)}</td><td><span class="st st-${st}">${st==='y'?'Implemented':st==='p'?'Partial':'Not modelled'}</span></td><td class="note">${esc(n||'')}</td></tr>`).join('')}</tbody>`}
function tsC(addr,proto,port){const a=/^any$/i.test(addr)?'0.0.0.0/0':addr.replace(/\s/g,'');const pr=String(proto).toUpperCase();const po=String(port).toUpperCase();
 if(pr==='ANY')return a;const pn=pr.toLowerCase();return`${a}[${pn}${po==='ANY'||po==='OPAQUE'?'':'/'+po}]`}
function conf(g){const out=[];out.push('# Generated from the lab. Every RFC 4301 SPD entry maps to a child or a shunt.','connections {');
 for(const pad of g.pad){const kids=g.spd.filter(e=>e.action==='PROTECT'&&e.peer===pad.id);
  out.push(`  ${pad.id.split('.')[0]} {`,'    version = 2',`    local_addrs  = ${g.out}`,`    remote_addrs = ${pad.gw}`,`    proposals = ${pad.ike}`,'    local {','      auth = psk',`      id = ${g.id}`,'    }','    remote {','      auth = psk',`      id = ${pad.id}`,`      # PAD child authorization (§4.4.3.3): ${pad.ts}`,'    }','    children {');
  for(const e of kids){const tr=e.mode==='transport';out.push(`      ${e.name.replace(/[^a-z0-9-]/gi,'-')} {`,`        local_ts  = ${tr&&e.l.endsWith('/32')?'dynamic':tsC(e.l,e.proto,e.lp)}`,`        remote_ts = ${tr&&e.r.endsWith('/32')?'dynamic':tsC(e.r,e.proto,e.rp)}`,
   `        ${e.sec==='ah'?'ah_proposals ':'esp_proposals'} = ${childProp(e)}${e.esn?'-esn':''}`,`        mode = ${e.mode}`,'        start_action = trap          # ACQUIRE on first packet, §5.1 step 3b',
   ...(e.life.soft?[`        rekey_time = ${e.life.soft}s`]:['        rekey_time = 0               # soft lifetime off']),`        life_time = ${e.life.hard}s`,...(e.life.softB?[`        rekey_bytes = ${e.life.softB}`]:[]),`        life_bytes = ${e.life.hardB}`,
   `        replay_window = ${e.win}`,`        copy_df = ${e.df==='copy'?'yes':'no'}${e.df==='set'?'                # "set": no direct option, needs a firewall rule':''}`,`        copy_ecn = ${e.ecn?'yes':'no'}`,`        copy_dscp = ${e.dscp==='copy'?'out':'no'}${e.dscp!=='copy'?`               # fixed DSCP ${e.dscp}: set with a mangle rule`:''}`,
   ...(Object.values(e.pfp).some(Boolean)?['        # PFP: strongSwan narrows trap policies to the triggering packet with trap'+' + narrowing; no 1:1 flag']:[]),...(e.sfc?['        # stateful fragment checking (§7.3): no strongSwan option']:[]),'      }')}
  out.push('    }','  }')}
 const sh=g.spd.filter(e=>e.action!=='PROTECT'&&e.name!=='IKE');
 if(sh.length){out.push('  shunts {','    remote_addrs = 127.0.0.1   # shunts never negotiate','    children {');
  for(const e of sh)out.push(`      ${e.name.replace(/[^a-z0-9-]/gi,'-')} {`,`        local_ts  = ${tsC(e.l,e.proto,e.lp)}`,`        remote_ts = ${tsC(e.r,e.proto,e.rp)}`,`        mode = ${e.action==='BYPASS'?'pass':'drop'}`,'        start_action = trap','      }');
  out.push('    }','  }')}
 out.push('}','# IKE (UDP 500/4500) BYPASS: charon installs its own socket bypass policies.','','secrets {');
 g.pad.forEach((p,i)=>out.push(`  ike-${i+1} {`,`    id = ${p.id}`,`    secret = "${p.secret}"`,'  }'));out.push('}');
 out.push('# Order caveat: the kernel orders policies by priority (most specific first), not by','# list position, so a correlated SPD may behave differently than the ordered search here.');
 return out.join('\n')}
function renderConf(){$('#cfA').textContent=conf(GW.A);$('#cfB').textContent=conf(GW.B)}
function syncControls(){$('#n-mtu').value=NET.mtu;$('#n-ce').checked=NET.ce;$('#n-rep').checked=NET.reply;$('#n-anim').checked=NET.anim}
function renderAll(){draw();renderStatus();renderTrace();renderInsp();renderDB();renderIKE();renderAudit();renderConf();syncControls()}
