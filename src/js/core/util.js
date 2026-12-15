'use strict';
// Small DOM and data helpers shared by every module.
// Classic script: shares the page's global scope with the other files in src/js, loaded in order by index.html.

const $=s=>document.querySelector(s);
const esc=v=>String(v??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const hex=n=>Array.from({length:n},()=>Math.floor(Math.random()*256).toString(16).padStart(2,'0')).join('');
const clone=o=>JSON.parse(JSON.stringify(o));
const RM=matchMedia('(prefers-reduced-motion: reduce)');
