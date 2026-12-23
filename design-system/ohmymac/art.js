// Small vector symbols for the offline design prototype. The macOS app uses SF Symbols.
const strokes = {
 grid:'<rect x="3" y="3" width="7" height="7" rx="2"/><rect x="14" y="3" width="7" height="7" rx="2"/><rect x="3" y="14" width="7" height="7" rx="2"/><rect x="14" y="14" width="7" height="7" rx="2"/>',
 shield:'<path d="M12 2.1c2.1 1.8 6.1 3.3 8.5 3.5v5.3c0 5.2-4 9.1-8.5 11-4.5-1.9-8.5-5.8-8.5-11V5.6C6 5.4 10 3.9 12 2.1Z"/><path d="m8.6 11.8 2.2 2.3 4.8-4.8"/>',
 chip:'<rect x="5" y="5" width="14" height="14" rx="3"/><rect x="9" y="9" width="6" height="6" rx="1"/><path d="M8 2v3m4-3v3m4-3v3M8 19v3m4-3v3m4-3v3M2 8h3m-3 4h3m-3 4h3M19 8h3m-3 4h3m-3 4h3"/>',
 gear:'<circle cx="12" cy="12" r="3.7"/><path d="M9.6 4.1 10 2h4l.4 2.1 1.6.7 1.9-1.2 2.6 2.7-1.2 1.9.7 1.6 2 .4v3.6l-2 .4-.7 1.6 1.2 1.9-2.6 2.7-1.9-1.2-1.6.7L14 22h-4l-.4-2.1-1.6-.7-1.9 1.2-2.6-2.7 1.2-1.9-.7-1.6-2-.4v-3.6l2-.4.7-1.6-1.2-1.9 2.6-2.7L8 4.8Z"/>',
 check:'<path d="m4.5 12.5 4.8 4.8 10.2-11"/>',
 ok:'<circle cx="12" cy="12" r="9.3"/><path d="m7.7 12.2 2.9 2.9 5.7-6.1"/>',
 close:'<path d="M6 6l12 12M6 18 18 6"/>',
 search:'<circle cx="10.4" cy="10.4" r="7.1"/><path d="m16 16 5 5"/>',
 refresh:'<path d="M19.8 11A8 8 0 1 1 12 4h3.5M12.5 1l3.2 3.1-3.2 3.2"/>',
 sort:'<path d="M7 20V4L3 8m4-4 4 4m6-4v16l-4-4m4 4 4-4"/>',
 up:'<path d="m6 15 6-6 6 6"/>',down:'<path d="m6 9 6 6 6-6"/>',
 right:'<path d="m9 5 7 7-7 7"/>',left:'<path d="m15 5-7 7 7 7"/>',
 folder:'<path d="M2.4 7V5.8A1.8 1.8 0 0 1 4.2 4H9l2.3 2.6h8.5a1.8 1.8 0 0 1 1.8 1.8v9.8a2 2 0 0 1-2 2H4.4a2 2 0 0 1-2-2Z"/><path d="M2.4 9.5h19.2"/>',
 copy:'<rect x="8.3" y="8.3" width="12.5" height="13.2" rx="2.5"/><path d="M15.6 8.1V5A2.5 2.5 0 0 0 13 2.5H5.7A2.5 2.5 0 0 0 3.2 5v8.2a2.5 2.5 0 0 0 2.5 2.5h2.6"/>',
 lock:'<rect x="5" y="10" width="14" height="11" rx="3"/><path d="M8 10V7a4 4 0 0 1 8 0v3m-4 5v2"/>',
 trash:'<path d="M3 6h18M9 6V3h6v3M5 6l1 13q0 2 2 2h8q2 0 2-2l1-13m-9 4v7m4-7v7"/>',
 eye:'<path d="M2 12s3.3-7 10-7 10 7 10 7-3.3 7-10 7S2 12 2 12Z"/><circle cx="12" cy="12" r="3.2"/>',
 book:'<path d="M12 6q-4-3-10-1.5v14c4-1 7-1 10 1.5q4-3 10-1.5v-14C18 3.5 15 3.5 12 6v14"/>',
 box:'<path d="m12 2 9 5v10l-9 5-9-5V7Zm0 10 9-5M3 7l9 5v10m-4.5-17.5 9 5"/>',
 term:'<rect x="2" y="4" width="20" height="16" rx="3"/><path d="m6 9 3 3-3 3m6 0h5"/>',
 app:'<rect x="3" y="3" width="18" height="18" rx="5"/><path d="M7 9h10m-10 4h5"/>',
 warn:'<path d="M10.1 4a2.2 2.2 0 0 1 3.8 0l8 14A2 2 0 0 1 20 21H4a2 2 0 0 1-1.9-3Z"/><path d="M12 9v4.5m0 3h.01"/>',
 sun:'<circle cx="12" cy="12" r="4.5"/><path d="M12 1v3m0 16v3M1 12h3m16 0h3M4 4l2.1 2.1M18 18l2 2M4 20l2-2M18 6l2-2"/>',
 moon:'<path d="M20.7 15A9 9 0 0 1 9 3.3 9.1 9.1 0 1 0 20.7 15Z"/>',
 window:'<rect x="2" y="4" width="20" height="16" rx="3"/><path d="M9 4v16"/>',
 external:'<path d="M10 5H6a2 2 0 0 0-2 2v11a2 2 0 0 0 2 2h11a2 2 0 0 0 2-2v-4m-9 0L20 4m-7 0h7v7"/>',
 info:'<circle cx="12" cy="12" r="9.3"/><path d="M11 11h1v5h1m-1-9h.01"/>',
 grip:'<path stroke-width="3" d="M9 6h.1M15 6h.1M9 12h.1M15 12h.1M9 18h.1M15 18h.1"/>',
 plus:'<path d="M5 12h14M12 5v14"/>',minus:'<path d="M5 12h14"/>',
};
function icon(key,size=17,weight=1.8) {
 return `<svg aria-hidden="true" width="${size}" height="${size}" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="${weight}" stroke-linecap="round" stroke-linejoin="round" class="symbol">${strokes[key]}</svg>`;
}
function mark(size=36) {
 return `<svg width="${size}" height="${size}" class="mark" aria-hidden="true" viewBox="0 0 100 100"><use href="#mark"/></svg>`;
}
document.body.insertAdjacentHTML('afterbegin',`<svg width="0" height="0" aria-hidden="true" style="position:absolute"><defs>
<linearGradient id="blue" x2=".68" y2="1"><stop stop-color="#8feaff"/><stop offset=".45" stop-color="#1783fe"/><stop offset=".96" stop-color="#013aca"/></linearGradient>
<linearGradient id="ice" x2=".72" y2=".87"><stop stop-color="white"/><stop offset=".55" stop-color="#ecffff"/><stop offset="1" stop-color="#83caff"/></linearGradient>
<linearGradient id="lapis" x1=".4" x2=".57" y2="1"><stop stop-color="#e9f7ff"/><stop offset=".58" stop-color="#70c3ff"/><stop offset="1" stop-color="#0066ff"/></linearGradient>
<linearGradient id="facet" x1=".2" y1=".1" x2=".94" y2="1"><stop stop-color="#145af2"/><stop offset=".5" stop-color="#84d7ff"/><stop offset=".9" stop-color="#5a6bea"/></linearGradient>
<linearGradient id="rim" x2=".18" y2="1"><stop stop-color="#ffffff"/><stop offset=".56" stop-color="#a2e7ff"/><stop offset=".65" stop-color="#045cde"/><stop offset="1" stop-color="#002d92"/></linearGradient>
<symbol id="mark" viewBox="0 0 100 100">
 <rect x="2" y="2" width="96" height="96" rx="25" fill="url(#blue)" stroke="url(#rim)" stroke-width="2"/>
 <path d="M4 59Q31 59 60 33Q77 17 93 15Q82 1 68 3H28Q2 4 4 30Z" fill="white" opacity=".21"/>
 <path d="M14 73C52 79 66 30 97 33v31Q98 97 70 97H29Q10 97 5 79Z" fill="#162ad8" opacity=".26"/>
 <g transform="rotate(32 50 50)"><ellipse cx="50" cy="52" rx="24" ry="31" fill="none" stroke="#002781" opacity=".23" stroke-width="12"/>
 <ellipse cx="50" cy="49" rx="24" ry="31" stroke="url(#ice)" stroke-width="11" fill="none"/>
 <path d="M28 59C18 19 63 2 72 41" fill="none" stroke="#fff" stroke-width="3.5" stroke-linecap="round" opacity=".87"/></g>
</symbol>
<symbol id="crystal" viewBox="0 0 112 120">
 <path d="M56 7C67 7 73 19 103 23V53C103 81 85 101 56 114C27 101 9 81 9 53V23C39 19 45 7 56 7Z" fill="url(#facet)" stroke="url(#rim)" stroke-width="3"/>
 <path d="M56 13Q72 25 97 29V55Q97 87 56 108Z" fill="#0741be" opacity=".42"/>
 <path d="M56 14Q73 25 96 29V54Q96 87 56 106Q16 87 16 54V29Q39 25 56 14Z" fill="url(#blue)" opacity=".88" stroke="white" stroke-width="1.4"/>
 <path d="M56 14Q36 27 16 29V54Q16 66 22 76Q69 67 96 30Q68 23 56 14Z" fill="white" opacity=".2"/>
 <path d="M56 14Q40 25 16 29v25q0 33 40 52Z" opacity=".2" fill="url(#ice)"/>
 <path d="M40 57l11 11 23-25" stroke="#0241be" stroke-width="9" opacity=".4" fill="none" stroke-linecap="round" stroke-linejoin="round"/>
 <path d="M40 55l11 11 23-25" stroke="white" stroke-width="8" fill="none" stroke-linecap="round" stroke-linejoin="round"/>
</symbol>
<linearGradient id="metal" x2=".92" y2="1"><stop stop-color="#2a3349"/><stop offset=".22" stop-color="#cbd7e7"/><stop offset=".5" stop-color="#687686"/><stop offset=".77" stop-color="#e2ecff"/><stop offset="1" stop-color="#5c6478"/></linearGradient>
<linearGradient id="graphite" x2=".65" y2="1"><stop stop-color="#59677b"/><stop offset=".54" stop-color="#212636"/><stop offset="1" stop-color="#070a12"/></linearGradient>
<symbol id="processor" viewBox="0 0 112 112">
 ${[0,90,180,270].map(a=>`<g transform="rotate(${a} 56 56)">${Array.from({length:12},(_,i)=>`<rect x="${21+i*6}" y="4" width="3" height="11" rx="1" fill="url(#metal)"/>`).join('')}</g>`).join('')}
 <rect x="11" y="11" width="90" height="90" rx="14" fill="url(#metal)" stroke="#596478"/>
 <rect x="15" y="15" width="82" height="82" rx="11" fill="url(#graphite)" stroke="#333641" stroke-width="2"/>
 <rect x="18" y="18" width="76" height="76" rx="9" fill="none" stroke="#ffffff" opacity=".2"/>
 <ellipse cx="56" cy="56" rx="15" ry="20" transform="rotate(32 56 56)" stroke="url(#ice)" stroke-width="7" fill="none"/>
 <circle cx="26" cy="85" r="2" fill="#929ca6"/>
</symbol>
</defs></svg>`);
function featureArt(name,size=88) {
 return `<svg class="feature-art" width="${size}" height="${size}" aria-hidden="true"><use href="#${name}"/></svg>`;
}
