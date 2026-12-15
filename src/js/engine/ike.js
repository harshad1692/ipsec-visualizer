'use strict';
// Simplified IKEv2: IKE_SA_INIT, IKE_AUTH, CREATE_CHILD_SA, rekey, delete; PAD checks (§4.4.3, §4.5).
// Classic script: shares the page's global scope with the other files in src/js, loaded in order by index.html.

/* ---------- IKEv2 ---------- */
function ikeMsg(gF,gT,name,fields,note,kind){seg(gF.node,'R','ike');seg('R',gT.node,'ike');IKEL.unshift({t:clock,from:gF.name,to:gT.name,name,fields,note,kind});if(IKEL.length>200)IKEL.pop();
 tr(gF.node,'IKEv2',`${name} → ${gT.label}. ${note}`,kind==='fail'?'bad':kind==='warn'?'warn':'info')}
function ikePath(gI,gR){const ik=mk({src:gI.out,dst:gR.out,proto:'UDP',sport:500,dport:500,len:400});
 const o=lookup(gI,'out',ik).e;if(!o||o.action!=='BYPASS')return`${gI.label}'s SPD does not BYPASS IKE (UDP 500) to ${gR.out}${o?`: entry “${o.name}” says ${o.action}`:''}. The IKE packet is dropped before it leaves`;
 const ikr=mk({...ik,src:gI.out,dst:gR.out});const i=lookup(gR,'in',ikr).e;
 if(!i||i.action!=='BYPASS'){audit(gR,'5.2 step 3b','no SPD-I BYPASS for inbound IKE (UDP 500)',ikr);return`${gR.label}'s SPD-I does not BYPASS IKE from ${gI.out}, so the request is discarded and the initiator times out`}
 return null}
function proposeTS(e,p){const b=ebox(e),t=tuple(p,'out');if(e.pfp.l)b.l=[t.l,t.l];if(e.pfp.r)b.r=[t.r,t.r];if(e.pfp.p)b.p=[t.p,t.p];if(e.pfp.ports){b.lp=[t.lp,t.lp];b.rp=[t.rp,t.rp]}return b}
const tsF=(b,side)=>`${rS(b[side])} proto ${prS(b.p)} port ${pS(side==='l'?b.lp:b.rp)}`;
function childCheck(gI,gR,e,ts,padI,padR){
 if(!padAllows(padR,ts.l))return{err:'TS_UNACCEPTABLE',why:`${gR.label}'s PAD only lets ${gI.id} assert ${padR.ts} for its own side, but TSi is ${rS(ts.l)} (§4.4.3.3)`};
 const bv=flip(ts);let hit=null,x=null;
 for(const c of gR.spd)if(c.action==='PROTECT'&&c.peer===gI.id){const i=boxX(ebox(c),bv);if(i){hit=c;x=i;break}}
 if(!hit)return{err:'TS_UNACCEPTABLE',why:`no PROTECT entry for ${gI.id} in ${gR.label}'s SPD overlaps ${selS(bv)}`};
 if(hit.sec!==e.sec||hit.mode!==e.mode||childProp(hit)!==childProp(e))return{err:'NO_PROPOSAL_CHOSEN',why:`${gR.label}'s entry “${hit.name}” wants ${hit.sec.toUpperCase()} ${hit.mode} ${childProp(hit)}, the offer was ${e.sec.toUpperCase()} ${e.mode} ${childProp(e)}`};
 const av=flip(x);
 if(!padAllows(padI,av.r))return{err:'TS_UNACCEPTABLE',why:`the initiator's PAD does not authorize ${gR.id} for ${rS(av.r)} (§4.4.3.3)`};
 return{e2:hit,x,av,narrowed:!boxIn(bv,x)}}
function install(gI,gR,e,c,spiI,spiR){const ch={id:++chId,gI:gI.name,gR:gR.name,born:clock,soft:false,eI:e,eR:c.e2};CH.push(ch);
 mkSA(gI,gR,'out',spiR,c.av,e,ch);mkSA(gI,gR,'in',spiI,c.av,e,ch);mkSA(gR,gI,'out',spiI,c.x,c.e2,ch);mkSA(gR,gI,'in',spiR,c.x,c.e2,ch);
 tr(gI.node,'§4.4.2',`Child SA installed: 4 SAD entries, an outbound and an inbound one on each gateway. ${gI.label}→${gR.label} uses SPI 0x${spiR}, ${gR.label}→${gI.label} uses SPI 0x${spiI}. Selectors: ${selS(c.av)}.`,'ok');return ch}
function negotiate(gI,e,p){const N=gI.node;
 if(e.sec==='esp'&&e.enc==='null'&&e.integ==='none'){audit(gI,'4.2','attempt to negotiate an ESP SA with NULL encryption and no integrity',p);return null}
 const padI=gI.pad.find(x=>x.id===e.peer);
 if(!padI){tr(N,'§4.4.3',`The PAD has no entry for peer “${e.peer}”, so IKE cannot be started.`,'bad');return null}
 const gR=Object.values(GW).find(x=>x.out===padI.gw);
 if(!gR||gR===gI){tr(N,'§5.1.1',`Nobody answers IKE at ${padI.gw}: peer unreachable.`,'bad');return null}
 const blocked=ikePath(gI,gR);if(blocked){tr(N,'§4.4.1',blocked+'.','bad');return null}
 tr(N,'§4.4.1',`IKE packets (UDP 500) match BYPASS entries on both gateways.`);
 const ts=proposeTS(e,p),spiI=hex(4);
 if(e.pfp.l||e.pfp.r||e.pfp.p||e.pfp.ports)tr(N,'§4.4.1 PFP',`Populate-from-packet flags set, so the proposed selectors come from this packet: ${selS(ts)}.`);
 let ike=IKES.find(x=>x.up&&((x.i===gI.name&&x.r===gR.name)||(x.i===gR.name&&x.r===gI.name)));
 const H=(t)=>`HDR  SPIi=${ike?ike.si:'—'}  SPIr=${ike?ike.sr:'0000000000000000'}  ${t}`;
 const sa2=`${e.sec.toUpperCase()} ${childProp(e)} ${e.mode}  SPI=${spiI}`;
 if(!ike){const padR=gR.pad.find(x=>x.gw===gI.out);
  ike={si:hex(8),sr:'0000000000000000',i:gI.name,r:gR.name,prop:padI.ike,up:false,born:clock};
  ikeMsg(gI,gR,'IKE_SA_INIT request',[H('IKE_SA_INIT'),`SAi1  ${padI.ike}`,'KEi   DH public value','Ni    nonce'],'Opens IKE in the clear: proposal, Diffie-Hellman value, nonce.','ike');
  if(!padR){ikeMsg(gR,gI,'IKE_SA_INIT response',[H('IKE_SA_INIT'),'N(NO_PROPOSAL_CHOSEN)'],`${gR.label} has no PAD entry for peer address ${gI.out}.`,'fail');return null}
  if(padR.ike!==padI.ike){ikeMsg(gR,gI,'IKE_SA_INIT response',[H('IKE_SA_INIT'),'N(NO_PROPOSAL_CHOSEN)'],`Offered ${padI.ike}, ${gR.label} accepts ${padR.ike}.`,'fail');return null}
  ike.sr=hex(8);
  ikeMsg(gR,gI,'IKE_SA_INIT response',[H('IKE_SA_INIT'),`SAr1  ${padR.ike}`,'KEr   DH public value','Nr    nonce'],'Both sides derive SKEYSEED and SK_d / SK_a / SK_e. Everything after this is encrypted.','ike');
  ikeMsg(gI,gR,'IKE_AUTH request',[H('IKE_AUTH'),'SK {',`  IDi   fqdn ${gI.id}`,'  AUTH  pre-shared key',`  SAi2  ${sa2}`,`  TSi   ${tsF(ts,'l')}`,`  TSr   ${tsF(ts,'r')}`,'}'],'Identity, proof of the key and the first Child SA.','ike');
  tr(gR.node,'§4.4.3.4','The PAD is consulted before the SPD: is IDi a known peer, and does its AUTH verify?');
  const padId=gR.pad.find(x=>x.id===gI.id);
  if(!padId){ikeMsg(gR,gI,'IKE_AUTH response',[H('IKE_AUTH'),'SK { N(AUTHENTICATION_FAILED) }'],`IDi ${gI.id} is not in ${gR.label}'s PAD.`,'fail');return null}
  if(padId.secret!==padI.secret){ikeMsg(gR,gI,'IKE_AUTH response',[H('IKE_AUTH'),'SK { N(AUTHENTICATION_FAILED) }'],'AUTH does not verify: the pre-shared keys differ (§4.4.3.2).','fail');return null}
  ike.up=true;IKES.push(ike);
  const c=childCheck(gI,gR,e,ts,padI,padId);
  if(c.err){ikeMsg(gR,gI,'IKE_AUTH response',[H('IKE_AUTH'),'SK {',`  IDr   fqdn ${gR.id}`,'  AUTH  pre-shared key',`  N(${c.err})`,'}'],`The IKE SA is up, but the Child SA was refused: ${c.why}.`,'warn');return null}
  const spiR=hex(4);
  ikeMsg(gR,gI,'IKE_AUTH response',[H('IKE_AUTH'),'SK {',`  IDr   fqdn ${gR.id}`,'  AUTH  pre-shared key',`  SAr2  ${c.e2.sec.toUpperCase()} ${childProp(c.e2)} ${c.e2.mode}  SPI=${spiR}`,`  TSi   ${tsF(c.av,'l')}`,`  TSr   ${tsF(c.av,'r')}`,'}'],c.narrowed?`${gR.label} narrowed the traffic selectors to fit its own SPD entry “${c.e2.name}”.`:`Accepted against ${gR.label}'s SPD entry “${c.e2.name}”.`,'ike');
  install(gI,gR,e,c,spiI,spiR);return findOut(gI,e,p)}
 tr(N,'§4.5',`An IKE SA with ${gR.label} already exists, so a CREATE_CHILD_SA exchange adds the new Child SA.`);
 ikeMsg(gI,gR,'CREATE_CHILD_SA request',[H('CREATE_CHILD_SA'),'SK {',`  SA   ${sa2}`,'  Ni   nonce',`  TSi  ${tsF(ts,'l')}`,`  TSr  ${tsF(ts,'r')}`,'}'],'New Child SA inside the existing IKE SA.','ike');
 const padId=gR.pad.find(x=>x.id===gI.id);
 const c=padId?childCheck(gI,gR,e,ts,padI,padId):{err:'AUTHENTICATION_FAILED',why:`${gI.id} is no longer in ${gR.label}'s PAD`};
 if(c.err){ikeMsg(gR,gI,'CREATE_CHILD_SA response',[H('CREATE_CHILD_SA'),'SK {',`  N(${c.err})`,'}'],`Refused: ${c.why}.`,'warn');return null}
 const spiR=hex(4);
 ikeMsg(gR,gI,'CREATE_CHILD_SA response',[H('CREATE_CHILD_SA'),'SK {',`  SA   ${c.e2.sec.toUpperCase()} ${childProp(c.e2)}  SPI=${spiR}`,'  Nr   nonce',`  TSi  ${tsF(c.av,'l')}`,`  TSr  ${tsF(c.av,'r')}`,'}'],c.narrowed?'Selectors narrowed by the responder.':'Accepted.','ike');
 install(gI,gR,e,c,spiI,spiR);return findOut(gI,e,p)}
function rekey(ch,why){const gI=GW[ch.gI],gR=GW[ch.gR],old=chSAs(ch);if(!old.length)return;
 const oI=old.find(s=>s.g===gI.name&&s.dir==='in'),oR=old.find(s=>s.g===gR.name&&s.dir==='in');const nI=hex(4),nR=hex(4);
 const ike=IKES.find(x=>x.up)||{si:'—',sr:'—'},H=t=>`HDR  SPIi=${ike.si}  SPIr=${ike.sr}  ${t}`;
 ikeMsg(gI,gR,'CREATE_CHILD_SA request',[H('CREATE_CHILD_SA'),'SK {',`  N(REKEY_SA)  SPI=${oI.spi}`,`  SA   SPI=${nI}`,'  Ni   nonce','  TSi / TSr  unchanged','}'],`Rekey (${why}).`,'ike');
 ikeMsg(gR,gI,'CREATE_CHILD_SA response',[H('CREATE_CHILD_SA'),'SK {',`  SA   SPI=${nR}`,'  Nr   nonce','}'],'Replacement SAs installed; sequence numbers restart at 1.','ike');
 const pm=old.find(s=>s.g===gI.name&&s.dir==='out');
 delSAs(ch);ch.born=clock;ch.soft=false;
 mkSA(gI,gR,'out',nR,oI.sel,ch.eI,ch).pmtu=pm?pm.pmtu:1500;mkSA(gI,gR,'in',nI,oI.sel,ch.eI,ch);mkSA(gR,gI,'out',nI,oR.sel,ch.eR,ch);mkSA(gR,gI,'in',nR,oR.sel,ch.eR,ch);
 ikeMsg(gI,gR,'INFORMATIONAL request',[H('INFORMATIONAL'),'SK {',`  D  ${ch.eI.sec.toUpperCase()}  SPI=${oI.spi}`,'}'],'Deletes the old SA pair.','ike');
 ikeMsg(gR,gI,'INFORMATIONAL response',[H('INFORMATIONAL'),'SK {',`  D  ${ch.eI.sec.toUpperCase()}  SPI=${oR.spi}`,'}'],'Old SAs gone.','ike');
 tr(gI.node,'§4.4.2.1',`Rekeyed because the ${why}. New SPIs 0x${nR} (→${gR.label}) and 0x${nI} (→${gI.label}).`,'warn')}
function expire(ch,why){const gI=GW[ch.gI],gR=GW[ch.gR],old=chSAs(ch);const oI=old.find(s=>s.g===gI.name&&s.dir==='in');
 ikeMsg(gI,gR,'INFORMATIONAL request',['SK {',`  D  SPI=${oI?oI.spi:'—'}`,'}'],`Hard lifetime reached (${why}): the SA must not be used any more.`,'warn');
 delSAs(ch);CH=CH.filter(c=>c!==ch);tr(gI.node,'§4.4.2.1',`Child SA deleted: ${why}. The next matching packet will trigger a fresh negotiation.`,'warn')}
