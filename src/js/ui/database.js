'use strict';
// SPD/PAD/policy editing.
// Classic script: shares the page's global scope with the other files in src/js, loaded in order by index.html.

/* ---------- database editing ---------- */
const dbv=$('#dbv');
function readEditor(){const v=id=>{const x=$('#ed-'+id);return x?x.value.trim():undefined},c=id=>{const x=$('#ed-'+id);return x?x.checked:undefined};
 const e=clone(editing.e);Object.assign(e,{name:v('name')||'entry',action:v('action'),l:v('l'),r:v('r'),proto:v('proto').toUpperCase(),lp:v('lp').toUpperCase(),rp:v('rp').toUpperCase()});
 if($('#ed-peer')){Object.assign(e,{peer:v('peer')||'',sec:v('sec'),mode:v('mode'),enc:v('enc'),integ:v('integ'),df:v('df'),dscp:v('dscp'),win:+v('win')||0,ecn:c('ecn'),esn:c('esn'),sfc:c('sfc'),pfp:{l:c('pfl'),r:c('pfr'),p:c('pfpr'),ports:c('pfpo')},
  life:{soft:+v('soft')||0,hard:+v('hard')||1,softB:+v('softb')||0,hardB:+v('hardb')||1}})}
 return e}
dbv.addEventListener('click',e=>{const b=e.target.closest('button');if(!b)return;const g=GW[tab];
 if(b.dataset.sa){const s=GW[b.dataset.g].sad.find(x=>x.spi===b.dataset.sa);if(s){s.seq=4294967295;renderDB()}return}
 if(b.dataset.pdel!==undefined){g.pad.splice(+b.dataset.pdel,1);renderDB();renderConf();return}
 const a=b.dataset.s,i=+b.dataset.i;if(!a)return;
 if(a==='up'&&i>0){[g.spd[i-1],g.spd[i]]=[g.spd[i],g.spd[i-1]];g.cache.clear()}
 else if(a==='down'&&i<g.spd.length-1){[g.spd[i+1],g.spd[i]]=[g.spd[i],g.spd[i+1]];g.cache.clear()}
 else if(a==='del'){g.spd.splice(i,1);g.cache.clear();editing=null}
 else if(a==='edit'){editing={i,e:clone(g.spd[i])};edErr=''}
 else if(a==='add'){editing={i:-1,e:E({name:'new-entry',action:'BYPASS',l:g.lan,r:'ANY',peer:g.pad[0]?g.pad[0].id:''})};edErr=''}
 else if(a==='cancel'){editing=null;edErr=''}
 else if(a==='padadd'){g.pad.push({id:'peer.lab',gw:'192.0.2.200',auth:'psk',secret:'change-me',ike:'aes256-sha256-modp2048',ts:'0.0.0.0/0'})}
 else if(a==='save'){const ne=readEditor();try{ebox(ne);if(ne.action==='PROTECT'){if(!ne.peer)throw Error('PROTECT needs a peer from the PAD.');if(ne.sec==='ah'&&ne.integ==='none')throw Error('AH always needs an integrity algorithm.');if(ne.life.hard<=ne.life.soft&&ne.life.soft)throw Error('The hard lifetime must be longer than the soft one.')}}catch(err){edErr=err.message;renderDB();return}
  if(editing.i<0)g.spd.push(ne);else{const old=g.spd[editing.i];Object.assign(old,ne)}g.cache.clear();editing=null;edErr=''}
 renderDB();renderConf()});
dbv.addEventListener('change',e=>{const t=e.target,g=GW[tab];
 if(t.id==='decor'){g.decor=t.checked;g.cache.clear();renderDB();return}
 if(t.dataset.pad!==undefined){g.pad[+t.dataset.pad][t.dataset.f]=t.value.trim();renderConf();return}
 if(t.dataset.ic){g.icmp[t.dataset.ic]=t.checked;return}
 if(t.id==='ic-min'){const v=parseInt(t.value,10);if(v>=68)g.icmp.minPmtu=v;return}
 if(t.id==='ic-age'){const v=parseInt(t.value,10);if(v>=1)g.icmp.aging=v;return}
 if(t.id==='ic-frag'){g.frag=t.value}});
document.querySelectorAll('[data-copy]').forEach(b=>b.onclick=async()=>{try{await navigator.clipboard.writeText($('#'+b.dataset.copy).textContent);b.textContent='Copied'}catch(_){b.textContent='Select the text to copy'}setTimeout(()=>b.textContent='Copy',1600)});
