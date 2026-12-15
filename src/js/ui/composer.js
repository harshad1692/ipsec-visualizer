'use strict';
// Packet composer and top-level controls.
// Classic script: shares the page's global scope with the other files in src/js, loaded in order by index.html.

/* ---------- composer ---------- */
function compUI(){const pr=$('#c-proto').value,err=pr==='err';$('#c-errbox').hidden=!err;$('#c-q1').hidden=!err;$('#c-q2').hidden=!err;
 const ports=pr==='TCP'||pr==='UDP';$('#c-sp').disabled=!ports;$('#c-dp').disabled=!ports}
function compPkt(){const pr=$('#c-proto').value,num=(id,d)=>{const v=parseInt($(id).value,10);return Number.isFinite(v)?v:d};
 const src=$('#c-src').value.trim(),dst=$('#c-dst').value.trim();if(!IPRE.test(src)||!IPRE.test(dst))throw Error('Source and destination must be IPv4 addresses.');
 const o={src,dst,len:Math.max(28,Math.min(9000,num('#c-len',84))),dscp:+$('#c-dscp').value,ecn:$('#c-ecn').value,df:$('#c-df').checked,frag:$('#c-frag').value};
 if(pr==='echo')Object.assign(o,{proto:'ICMP',icmpType:8,icmpCode:0});
 else if(pr==='err'){const[t,c]=$('#c-et').value.split('/').map(Number);const qs=$('#c-qs').value.trim(),qd=$('#c-qd').value.trim();if(!IPRE.test(qs)||!IPRE.test(qd))throw Error('Quoted addresses must be IPv4 addresses.');Object.assign(o,{proto:'ICMP',icmpType:t,icmpCode:c,orig:{src:qs,dst:qd,proto:'TCP',sport:50000,dport:80}})}
 else Object.assign(o,{proto:pr,sport:num('#c-sp',50000),dport:num('#c-dp',443)});return mk(o)}
function compSend(n){let p;try{p=compPkt()}catch(e){job('Packet not sent',()=>tr('sys','—',e.message,'bad'));return}const from=$('#c-from').value;
 if(n===1)job(`${pdesc(p)} ${p.src} → ${p.dst} (${p.len} B)`,()=>sendFrom(p,from));
 else job(`Burst: 1000 × ${pdesc(p)} ${p.src} → ${p.dst}`,()=>{QUIET=true;stats={ok:0,drop:0,bytes:0};const rep=NET.reply;NET.reply=false;let ike=IKEL.length,au=AUD.length;
  for(let k=0;k<1000;k++)sendFrom({...clone(p),id:++pid},from);NET.reply=rep;QUIET=false;
  tr('sys','—',`Sent 1000 packets: ${stats.ok} delivered, ${stats.drop} dropped, ${(stats.bytes||0).toLocaleString('en-US')} B through SAs. ${IKEL.length-ike} IKE messages, ${AUD.length-au} audit events. Check the SAD for byte lifetimes.`,stats.drop?'warn':'ok')})}
$('#c-from').onchange=()=>{const f=$('#c-from').value;$('#c-src').value=ADDR[f]};
$('#c-proto').onchange=compUI;
$('#bSend').onclick=()=>compSend(1);$('#bBurst').onclick=()=>compSend(1000);
$('#t1').onclick=()=>job('Clock +1 min',()=>advance(60));$('#t10').onclick=()=>job('Clock +10 min',()=>advance(600));$('#t60').onclick=()=>job('Clock +1 h',()=>advance(3600));
$('#bReset').onclick=()=>job('Lab reset',()=>{resetState();tr('sys','—','Both gateways are back to their default SPD, SAD (empty) and PAD.')});
$('#n-mtu').onchange=e=>{const v=parseInt(e.target.value,10);if(v>=576&&v<=9000)NET.mtu=v;draw()};
$('#n-ce').onchange=e=>{NET.ce=e.target.checked;draw()};$('#n-rep').onchange=e=>{NET.reply=e.target.checked};$('#n-anim').onchange=e=>{NET.anim=e.target.checked};
document.querySelectorAll('[data-atk]').forEach(b=>b.onclick=()=>ATK[b.dataset.atk]());
$('#chips').innerHTML=SC.map(s=>`<button data-sc="${s.k}">${esc(s.n)}</button>`).join('');
$('#scen').innerHTML=SC.map(s=>`<div class="sc"><b>${esc(s.n)}</b><span class="r">${esc(s.r)}</span><p>${esc(s.d)}</p><button data-sc="${s.k}">Run</button></div>`).join('');
document.addEventListener('click',e=>{const b=e.target.closest('[data-sc]');if(b)runScenario(b.dataset.sc)});
$('#tabA').onclick=()=>{tab='A';editing=null;renderDB()};$('#tabB').onclick=()=>{tab='B';editing=null;renderDB()};
