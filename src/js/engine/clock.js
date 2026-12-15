'use strict';
// Simulated clock: SA lifetimes (§4.4.2.1) and PMTU aging (§8.2.2).
// Classic script: shares the page's global scope with the other files in src/js, loaded in order by index.html.

/* ---------- clock ---------- */
function advance(sec){clock+=sec;tr('clock','§4.4.2.1',`Clock moves forward ${sec>=3600?sec/3600+' h':sec/60+' min'} to ${fmtT(clock)}.`);let n=0;
 for(const ch of [...CH]){const age=clock-ch.born,L=ch.eI.life;
  if(L.soft>0&&age>=L.soft&&!ch.soft){rekey(ch,`soft time lifetime (${L.soft} s) was reached`);n++}
  else if(age>=L.hard){expire(ch,`hard time lifetime ${L.hard} s`);n++}}
 for(const g of Object.values(GW))for(const s of g.sad)if(s.dir==='out'&&s.pmtu<1500&&clock-s.pmtuAt>=g.icmp.aging*60){tr(g.node,'§8.2.2',`PMTU estimate for SA 0x${s.spi} is older than ${g.icmp.aging} min, so it resets to the first-hop MTU of 1500 B.`,'warn');s.pmtu=1500;s.pmtuAt=clock;n++}
 if(!n)tr('clock','—','No SA lifetimes or PMTU timers fire.')}
