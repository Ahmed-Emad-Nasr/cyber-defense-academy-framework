/* © 2026 Ahmed Emad Eldeen Nasr. All rights reserved. Ownership layer: credit on copied text, credit on print, notice on unofficial hosts. */
(function(){"use strict";
var OWNER="Ahmed Emad Eldeen Nasr",HOME="https://ahmed-emad-nasr.github.io/cyber-defense-academy-framework/";
var h=location.hostname,ok=location.protocol==="file:"||h===""||h==="localhost"||h==="127.0.0.1"||h==="[::1]"||h==="ahmed-emad-nasr.github.io"||/(^|\.)(web\.archive\.org|translate\.goog)$/.test(h);
var css=document.createElement("style");css.textContent="#cda-own-print{display:none}@media print{#cda-own-print{display:block!important;position:fixed;bottom:0;left:0;right:0;text-align:center;font:10px sans-serif;color:#444;background:#fff;padding:4px;z-index:99999}}";
(document.head||document.documentElement).appendChild(css);
function notice(){var d=document.createElement("div");d.id="cda-own-note";d.setAttribute("role","alert");d.style.cssText="position:fixed;inset:0;z-index:2147483647;background:#0b0d1f;color:#e8ecf4;display:grid;place-content:center;gap:14px;text-align:center;padding:24px;font:16px/1.6 system-ui,sans-serif";
  d.innerHTML="<b style='font-size:22px'>This is not the official site</b><span>This training platform belongs to "+OWNER+". It is copied here without permission.</span><span dir='rtl'>المحتوى ده ملك أحمد عماد الدين نصر ومنشور هنا من غير إذن.</span><a style='color:#2be4f5' href='"+HOME+"'>Open the official site</a>";document.body.appendChild(d)}
function ready(){if(!ok)notice();var p=document.createElement("div");p.id="cda-own-print";p.textContent="© 2026 "+OWNER+". All rights reserved. For personal study only. "+HOME;document.body.appendChild(p)}
if(document.body)ready();else document.addEventListener("DOMContentLoaded",ready);
/* A long copied text carries its source. Short copies (indicators, queries, log lines) and text fields stay clean, because analysts need them. */
document.addEventListener("copy",function(e){try{var a=document.activeElement;if(a&&/^(INPUT|TEXTAREA)$/.test(a.tagName))return;var s=getSelection();if(!s||!s.rangeCount)return;var t=String(s);if(t.length<400)return;var n=s.anchorNode;n=n&&n.nodeType===3?n.parentElement:n;if(n&&n.closest&&n.closest("pre,code,.px-mono,[contenteditable]"))return;
  e.clipboardData.setData("text/plain",t+"\n\n© 2026 "+OWNER+". All rights reserved. Source: "+HOME);e.preventDefault()}catch(x){}});
try{console.log("%c© 2026 "+OWNER+"%c\nAll rights reserved. Copying, re-hosting or using this content for another course or for AI training is not allowed.","font-weight:bold;font-size:14px","")}catch(x){}
})();
