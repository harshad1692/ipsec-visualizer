'use strict';
// SPD lookup, overlap detection, decorrelation (Appendix B) and SPD caches (§4.4.1).
// Classic script: shares the page's global scope with the other files in src/js, loaded in order by index.html.

/* ---------- SPD lookup, decorrelation (App. B), caching ---------- */
function overlaps(g){const bs=g.spd.map(ebox),o=[];for(let i=0;i<bs.length;i++)for(let j=i+1;j<bs.length;j++)if(boxX(bs[i],bs[j]))o.push([i+1,j+1]);return o}
function decor(g){const out=[],prev=[];g.spd.forEach((e,i)=>{let ps=[ebox(e)];for(const pb of prev){ps=ps.flatMap(x=>boxSub(x,pb));if(ps.length>300)break}ps.forEach(b=>out.push({b,e,i}));prev.push(ebox(e))});return out}
const canCache=g=>g.decor||!overlaps(g).length;
function lookup(g,dir,p){const t=tuple(p,dir);
 if(dir==='out'&&p.frag==='non'){const k=`${p.src}|${p.dst}|${p.ipid}`;const e=g.fsOut.get(k);if(e&&g.spd.includes(e))return{e,how:'Stateful fragment checking (§7.3): this non-initial fragment belongs to an initial fragment that matched',sfc:true}}
 if(canCache(g)){const key=dir+'|'+DIMS.map(d=>t[d]).join(',');const c=g.cache.get(key);
  if(c&&g.spd.includes(c.e)){c.hits++;return{e:c.e,how:`SPD cache hit (${dir==='out'?(c.e.action==='PROTECT'?'SPD-S':'SPD-O'):'SPD-I'} cache)`}}
  const list=g.decor?decor(g):g.spd.map((e,i)=>({b:ebox(e),e,i}));const m=list.find(x=>boxHas(x.b,t));
  if(m){g.cache.set(key,{e:m.e,t,dir,hits:0});return{e:m.e,how:`Cache miss, so the ${g.decor?'decorrelated SPD (App. B)':'SPD (no overlapping entries, so it is cacheable)'} is searched and a cache entry is added`}}
  return{e:null,how:'Cache miss and no SPD entry matches'}}
 const m=g.spd.find(e=>boxHas(ebox(e),t));
 return{e:m||null,how:`Ordered search (entries ${overlaps(g).map(x=>x.join('↔')).join(', ')} overlap, so no cache is allowed, §4.4.1)`}}
