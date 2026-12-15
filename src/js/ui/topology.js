'use strict';
// SVG topology drawing.
// Classic script: shares the page's global scope with the other files in src/js, loaded in order by index.html.

/* ---------- topology drawing ---------- */
function draw(){const s=$('#topo');if(!s)return;const W=s.clientWidth,H=s.clientHeight;if(!W)return;const cmp=W<640;
 const y1=H*.36,y2=H*.76;
 P={hA:{x:W*.06,y:y1},gA:{x:W*.25,y:y1},R:{x:W*.5,y:y1},gB:{x:W*.75,y:y1},hB:{x:W*.94,y:y1},web:{x:W*.37,y:y2},atk:{x:W*.63,y:y2},rB:{x:W*.94,y:y2}};
 const L='#e6f5c8',fs=cmp?11:12.5,mono='JetBrains Mono,monospace';let o='';
 o+=`<defs><linearGradient id="gw" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="#1f6b5c"/><stop offset="1" stop-color="#0b4a3e"/></linearGradient></defs>`;
 const ln=(a,b,dash)=>`<line x1="${P[a].x}" y1="${P[a].y}" x2="${P[b].x}" y2="${P[b].y}" stroke="${L}" stroke-opacity=".32" stroke-width="2"${dash?' stroke-dasharray="4 7"':''}/>`;
 o+=ln('hA','gA')+ln('gB','hB')+ln('gB','rB')+ln('gA','R',1)+ln('R','gB',1)+ln('R','web',1)+ln('R','atk',1);
 const nCh=CH.length,anyIke=IKES.some(x=>x.up);
 if(nCh)o+=`<rect x="${P.gA.x}" y="${y1-16}" width="${P.gB.x-P.gA.x}" height="32" rx="16" fill="${L}" fill-opacity=".13" stroke="${L}" stroke-width="1.5"/><text x="${(P.gA.x+P.R.x)/2}" y="${y1-26}" text-anchor="middle" fill="${L}" font-size="${fs}" font-weight="600">${nCh} Child SA${nCh>1?'s':''}</text><text x="${(P.R.x+P.gB.x)/2}" y="${y1-26}" text-anchor="middle" fill="${L}" font-size="${fs}" font-weight="600">${cmp?'':'IKE SA up'}</text>`;
 else if(anyIke)o+=`<text x="${(P.gA.x+P.R.x)/2}" y="${y1-24}" text-anchor="middle" fill="${L}" font-size="${fs}" font-weight="600">IKE SA only</text>`;
 const lab=(x,y,a,b)=>`<text x="${x}" y="${y}" text-anchor="middle" fill="${L}" font-size="${fs+.5}" font-weight="600">${a}</text>`+(cmp||!b?'':`<text x="${x}" y="${y+15}" text-anchor="middle" fill="${L}" fill-opacity=".68" font-size="${fs-1}" font-family="${mono}">${b}</text>`);
 const gw=(k,n,ip)=>{const {x,y}=P[k],w=cmp?50:66,h=cmp?36:46;return`<rect x="${x-w/2+3}" y="${y-h/2+6}" width="${w}" height="${h}" rx="8" fill="#001f1a" opacity=".55"/><rect x="${x-w/2}" y="${y-h/2}" width="${w}" height="${h}" rx="8" fill="url(#gw)" stroke="${L}" stroke-opacity=".75"/><line x1="${x-w/2+8}" y1="${y-h/2+10}" x2="${x+w/2-8}" y2="${y-h/2+10}" stroke="${L}" stroke-opacity=".35"/>${[0,1,2,3].map(i=>`<circle cx="${x-13+i*9}" cy="${y+7}" r="2.4" fill="${nCh?'#b8f06a':anyIke?L:'#5f8f83'}"/>`).join('')}`+lab(x,y+h/2+18,n,ip)};
 const host=(k,n,ip,col)=>{const {x,y}=P[k];return`<rect x="${x-17}" y="${y-15}" width="34" height="23" rx="3" fill="#0a3b33" stroke="${col||L}" stroke-opacity=".8"/><rect x="${x-7}" y="${y+10}" width="14" height="4" rx="1" fill="${col||L}" fill-opacity=".6"/>`+lab(x,y+32,n,ip)};
 const {x:rx,y:ry}=P.R;
 o+=gw('gA','GW A',ADDR.gA)+gw('gB','GW B',ADDR.gB)+host('hA','Host A',ADDR.hA)+host('hB','Host B',ADDR.hB)+host('web','Web',ADDR.web)+host('atk','Attacker',ADDR.atk,'#ff6f59');
 o+=`<circle cx="${P.rB.x}" cy="${P.rB.y}" r="13" fill="#0a3b33" stroke="${L}" stroke-opacity=".7"/>`+lab(P.rB.x,P.rB.y+30,cmp?'Router B':'LAN-B router',ADDR.rB);
 o+=`<circle cx="${rx}" cy="${ry}" r="${cmp?20:25}" fill="#0a3b33" stroke="${NET.ce?'#ffd27a':L}" stroke-width="1.6"/><path d="M${rx-9} ${ry-4}h18m-5-5 5 5-5 5M${rx+9} ${ry+5}h-18m5-5-5 5 5 5" stroke="${L}" stroke-width="1.6" fill="none" stroke-linecap="round"/>`+lab(rx,ry+(cmp?36:42),'Router',`MTU ${NET.mtu}${NET.ce?' · congested':''}`);
 s.setAttribute('viewBox',`0 0 ${W} ${H}`);$('#ov').setAttribute('viewBox',`0 0 ${W} ${H}`);s.innerHTML=o}
const ro=new ResizeObserver(draw);ro.observe($('#topo'));
