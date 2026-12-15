(function(){
var main=document.querySelector("main");
if(main&&!document.querySelector(".skip")){
 if(!main.id)main.id="main-content";
 main.tabIndex=-1;
 var link=document.createElement("a");link.className="skip";link.href="#"+main.id;link.textContent="Skip to main content";
 link.addEventListener("click",function(event){event.preventDefault();main.focus();main.scrollIntoView()});
 document.body.insertBefore(link,document.body.firstChild);
}
var b=document.createElement('button');b.id='toTop';b.type='button';b.setAttribute('aria-label','Back to top');b.textContent='\u2191';
b.onclick=function(){window.scrollTo({top:0})};document.body.appendChild(b);
window.addEventListener('scroll',function(){b.classList.toggle('on',window.scrollY>600)},{passive:true});
})();
(function(){
var s=document.createElement("script");s.src="assets/offline.js";document.body.appendChild(s);
})();
(function(){
var s=document.createElement("script");s.src="assets/coach.js";document.body.appendChild(s);
})();
/* links to the beginner pages + a banner on the Start here page */
(function(){
var L=[["Foundations","foundations.html"],["Training files","labs.html"]];
function addLinks(){document.querySelectorAll("nav.topnav,nav.mnav,#topnav,#mnav").forEach(function(n){if(n.classList.contains("site-mnav"))return;/* the mobile bar shows 3 pages + More; Foundations and Training files are in More */var a0=n.querySelector("a");if(!a0)return;L.forEach(function(l){if(n.querySelector('a[href="'+l[1]+'"]'))return;var a=document.createElement("a");a.className=(a0.className||"").replace(/\b(on|active|cur|current)\b/g,"").trim();a.href=l[1];a.textContent=l[0];n.appendChild(a)})})}
function banner(){var m=document.querySelector("main");if(!m||m.querySelector(".newhere"))return;var h=m.querySelector("h1,h2");if(!h||!/start here/i.test(h.textContent))return;
 var d=document.createElement("div");d.className="newhere";d.setAttribute("style","margin:14px 0;padding:14px 16px;border:1px solid #A3EA2A;border-radius:12px;background:rgba(163,234,42,.08)");
 d.innerHTML='<b>New to cybersecurity?</b> Begin with <a href="foundations.html">Foundations</a> (8 short lessons and a study schedule with hours per module), then practise with <a href="labs.html">10 training files</a> (5 packet captures and 5 logs) with step-by-step sheets.';h.parentNode.insertBefore(d,h.nextSibling)}
function run(){addLinks();banner()}
var t=null;function soon(){clearTimeout(t);t=setTimeout(run,60)}
new MutationObserver(soon).observe(document.body,{childList:true,subtree:true});window.addEventListener("hashchange",soon);run();
})();
