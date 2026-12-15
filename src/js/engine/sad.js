'use strict';
// SAD entries, ESP/AH sizing, anti-replay window and lifetimes (§4.4.2).
// Classic script: shares the page's global scope with the other files in src/js, loaded in order by index.html.

/* ---------- SAD helpers ---------- */
const ICV={none:0,sha1:12,sha256:16,sha384:24};
const childProp=e=>e.sec==='ah'?e.integ:e.enc.includes('gcm')?e.enc:`${e.enc}-${e.integ}`;
function icvLen(s){return s.sec==='esp'&&s.enc.includes('gcm')?16:ICV[s.integ]||0}
function outerLen(s,L){if(s.sec==='ah')return(s.mode==='tunnel'?20+L:L)+12+icvLen(s);
 const iv=s.enc==='null'?0:s.enc.includes('gcm')?8:16,blk=s.enc==='null'||s.enc.includes('gcm')?4:16,pl=s.mode==='tunnel'?L:L-20;
 return 20+8+iv+Math.ceil((pl+2)/blk)*blk+icvLen(s)}
function maxInner(s,mtu){let L=mtu;while(L>28&&outerLen(s,L)>mtu)L--;return L}
function findOut(g,e,p,np){const t=tuple(p,'out');return g.sad.find(s=>s.dir==='out'&&s.e===e&&(np?boxHas({...s.sel,lp:[-1,65535],rp:[-1,65535]},t):boxHas(s.sel,t)))}
function mkSA(g,peer,dir,spi,sel,e,ch){const s={spi,dir,g:g.name,peer:peer.name,sel,e,sec:e.sec,mode:e.mode,enc:e.enc,integ:e.integ,tsrc:dir==='out'?g.out:peer.out,tdst:dir==='out'?peer.out:g.out,
 seq:0,T:0,rx:[],win:+e.win||32,esn:e.esn,df:e.df,dscp:e.dscp,ecn:e.ecn,sfc:e.sfc,pmtu:1500,pmtuAt:clock,born:clock,bytes:0,life:{...e.life},ch:ch.id};g.sad.push(s);return s}
const chSAs=ch=>[...GW.A.sad,...GW.B.sad].filter(s=>s.ch===ch.id);
function delSAs(ch){for(const g of Object.values(GW))g.sad=g.sad.filter(s=>s.ch!==ch.id)}
function replayCheck(s,seq){if(seq<1)return'sequence number 0 is never valid';if(seq>s.T)return null;if(seq<=s.T-s.win)return`sequence ${seq} is left of the ${s.win}-packet window`;if(s.rx.includes(seq))return`sequence ${seq} was already received (duplicate)`;return null}
function replayCommit(s,seq){if(seq>s.T)s.T=seq;s.rx.push(seq);s.rx=s.rx.filter(x=>x>s.T-s.win)}
