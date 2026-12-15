'use strict';
// Initial state and the test hook.
// Classic script: shares the page's global scope with the other files in src/js, loaded in order by index.html.

/* ---------- start ---------- */
$('#c-from').value='hA';$('#c-src').value=ADDR.hA;$('#c-dst').value=ADDR.hB;$('#c-proto').value='echo';$('#c-sp').value=50000;$('#c-dp').value=443;$('#c-len').value=84;$('#c-qs').value=ADDR.hA;$('#c-qd').value='10.2.0.99';
compUI();renderCov();renderAll();
window.__lab={GW:()=>GW,CH:()=>CH,AUD:()=>AUD,TR:()=>TR,IKEL:()=>IKEL,SC,runScenario,Q:()=>Q,NET:()=>NET};
