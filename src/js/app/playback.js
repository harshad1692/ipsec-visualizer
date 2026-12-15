'use strict';
// Job queue: runs the engine, then replays its events with animation.
// Classic script: shares the page's global scope with the other files in src/js, loaded in order by index.html.

/* ---------- jobs & playback ---------- */
let Q=Promise.resolve(),busy=0,P={};
function job(title,fn){busy++;
 Q=Q.then(()=>{EV=[];stats={ok:0,drop:0};try{fn()}catch(err){EV.push({tr:{n:'sys',s:'',m:'Simulator error: '+err.message,k:'bad'}});console.error(err)}const evs=EV;EV=[];return play(evs,title)}).catch(e=>console.error(e)).then(()=>{busy--;renderAll()})}
async function play(evs,title){const T={title,lines:[],pk:[]};TR.unshift(T);if(TR.length>14)TR.pop();renderTrace();renderInsp();
 const animate=NET.anim&&!RM.matches;
 for(const e of evs){if(e.seg){if(animate)await dot(...e.seg)}else if(e.tr){T.lines.push(e.tr);if(animate)renderTrace()}else if(e.pk){T.pk.push(e.pk);if(animate)renderInsp()}}
 renderTrace();renderInsp()}
const COL={plain:'#8fc0b2',esp:'#ffffff',ike:'#e6f5c8',icmp:'#ffd27a',bad:'#ff6f59'};
function dot(a,b,k){return new Promise(res=>{const A=P[a],B=P[b],ov=$('#ov');if(!A||!B||!ov)return res();
 const c=COL[k]||COL.plain,dur=300,t0=performance.now();
 const tick=now=>{const f=Math.min(1,(now-t0)/dur),e=f<.5?2*f*f:1-((-2*f+2)**2)/2,x=A.x+(B.x-A.x)*e,y=A.y+(B.y-A.y)*e;
  ov.innerHTML=`<circle cx="${x}" cy="${y}" r="12" fill="${c}" opacity=".22"/><circle cx="${x}" cy="${y}" r="6.5" fill="${c}"/>`;
  if(f<1)requestAnimationFrame(tick);else{ov.innerHTML='';res()}};requestAnimationFrame(tick)})}
