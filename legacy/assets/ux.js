(function(){
var $=function(i){return document.getElementById(i)},KEY="soc-ims-navh";
var main=document.querySelector("main");
if(main&&!document.querySelector(".skip")){
 if(!main.id)main.id="main-content";
 main.tabIndex=-1;
 var skip=document.createElement("a");skip.className="skip";skip.href="#"+main.id;skip.textContent="Skip to main content";
 skip.addEventListener("click",function(event){event.preventDefault();main.focus();main.scrollIntoView()});
 document.body.insertBefore(skip,document.body.firstChild);
}
function st(k,v){try{if(v===undefined)return localStorage.getItem(k);localStorage.setItem(k,v)}catch(e){}}
/* 1. hide / show the whole sidebar */
var hb=$("bNav");
function setH(on){document.body.classList.toggle("navh",on);st(KEY,on?"1":"");if(hb){hb.setAttribute("aria-label",on?"Show sidebar":"Hide sidebar");hb.title=(on?"Show":"Hide")+" sidebar ( [ )";hb.setAttribute("aria-expanded",on?"false":"true")}}
if(hb){hb.onclick=function(){setH(!document.body.classList.contains("navh"))};}
setH(!!st(KEY));
/* icons-only mode stays available from the sidebar */
var side=document.querySelector(".side");
if(side){var b=document.createElement("button");b.className="sidefold";b.type="button";b.textContent="Icons only";b.onclick=function(){document.body.classList.toggle("navc");st("soc-ims-navc",document.body.classList.contains("navc")?"1":"")};var f=side.querySelector(".foot");side.insertBefore(b,f||null)}
/* 2. back button */
var top=document.querySelector(".topb"),bk=document.createElement("button");bk.id="bBack";bk.type="button";bk.innerHTML='<svg class="i" viewBox="0 0 24 24" aria-hidden="true"><path d="M15 6l-6 6 6 6"/></svg><span>Back</span>';bk.title="Go back to the previous page ( Alt+\u2190 )";
if(top&&hb)top.insertBefore(bk,hb.nextSibling);
function depth(){return (history.state&&history.state.d)||0}
function upd(){bk.disabled=depth()<1&&(location.hash||"#home")==="#home"}
bk.onclick=function(){if(depth()>0)history.back();else if(typeof go==="function")go("#home")};
/* 3. breadcrumb: always start from Home, offer a way back to the last case */
var lastCase=st("soc-ims-lastcase")||"",cr=$("crumb"),obs=null;
function fixCrumb(){if(!cr)return;var h=location.hash||"#home";if(h.indexOf("#c-")===0){lastCase=h;st("soc-ims-lastcase",h)}
 if(!cr.querySelector("[data-home]")&&h!=="#home"){cr.innerHTML='<a href="#home" data-home>Home</a> / '+cr.innerHTML}
 var want=lastCase&&/^#(fw|siem|edr|tip|soar)$/.test(h),ret=cr.querySelector(".ret");
 if(want&&!ret){var a=document.createElement("a");a.className="ret";a.href=lastCase;a.textContent="\u21A9 Back to your case";cr.appendChild(a)}
 else if(!want&&ret)ret.remove();
 if(obs)obs.takeRecords();upd()}
if(cr){obs=new MutationObserver(fixCrumb);obs.observe(cr,{childList:true})}
window.addEventListener("hashchange",function(){setTimeout(fixCrumb,0);scrollNav()});window.addEventListener("popstate",upd);fixCrumb();
/* 4. sidebar sections fold, active item stays visible */
var shut={};try{shut=JSON.parse(st("soc-ims-fold")||"{}")}catch(e){}
function groups(){var out=[],cur=null;document.querySelectorAll(".nav>*").forEach(function(n){if(n.classList.contains("nlab")){cur={lab:n,items:[]};out.push(cur)}else if(cur)cur.items.push(n)});return out}
function applyFold(){groups().forEach(function(g){var k=g.lab.textContent.trim(),on=!!shut[k];g.lab.classList.add("fold");g.lab.classList.toggle("shut",on);g.lab.setAttribute("role","button");g.lab.setAttribute("tabindex","0");g.lab.setAttribute("aria-expanded",on?"false":"true");g.items.forEach(function(i){i.classList.toggle("gh",on&&!i.querySelector("[aria-current=page]")&&i.getAttribute("aria-current")!=="page")})})}
document.querySelectorAll(".nav .nlab").forEach(function(l){function toggle(){var k=l.textContent.trim();shut[k]=!shut[k];st("soc-ims-fold",JSON.stringify(shut));applyFold()}l.onclick=toggle;l.onkeydown=function(e){if(e.key==="Enter"||e.key===" "){e.preventDefault();toggle()}}});
function scrollNav(){setTimeout(function(){applyFold();var a=document.querySelector(".nav [aria-current=page]");if(a&&a.scrollIntoView)a.scrollIntoView({block:"nearest"})},30)}
scrollNav();
/* 5. quick jump: Ctrl+K or / */
var pal=document.createElement("div");pal.id="pal";pal.setAttribute("role","dialog");pal.setAttribute("aria-label","Quick jump");pal.innerHTML='<div class="box"><input id="palq" placeholder="Jump to a page or a case (title or ID)..." autocomplete="off"><ul id="pall"></ul><div class="hint">\u2191 \u2193 to choose \u00B7 Enter to open \u00B7 Esc to close \u00B7 [ hides the sidebar</div></div>';document.body.appendChild(pal);
var q=$("palq"),ul=$("pall"),sel=0,res=[];
function pages(){var o=[];document.querySelectorAll("[data-nav]").forEach(function(b){o.push({t:b.textContent.trim().replace(/\s+\d+$/,""),h:b.dataset.nav,k:"page"})});o.push({t:"Practice portal",h:"index.html#/",k:"page"},{t:"SOC Workbench",h:"workbench.html",k:"page"},{t:"GRC Lab",h:"grc_lab.html",k:"page"},{t:"Study Center",h:"study.html",k:"page"},{t:"Foundations and study schedule",h:"foundations.html",k:"page"},{t:"Training files and labs",h:"labs.html",k:"page"});return o}
function draw(){var s=q.value.trim().toLowerCase();res=pages().filter(function(p){return !s||p.t.toLowerCase().indexOf(s)>-1}).slice(0,8);
 if(s&&window.CD_CASES)CD_CASES.some(function(c){if((c.id+" "+c.title+" "+c.cat).toLowerCase().indexOf(s)>-1){res.push({t:c.title,h:"#c-"+c.id,k:c.id});}return res.length>=14});
 sel=0;ul.innerHTML=res.map(function(r,i){return '<li data-i="'+i+'" class="'+(i?"":"sel")+'"><span></span><small>'+r.k+'</small></li>'}).join("")||'<li><span>No match</span></li>';
 ul.querySelectorAll("li[data-i] span").forEach(function(sp,i){sp.textContent=res[i].t})}
function open(){pal.classList.add("on");q.value="";draw();q.focus()}function close(){pal.classList.remove("on")}
function pick(i){var r=res[i];if(!r)return;close();if(r.h.indexOf("#")!==0){location.href=r.h;return}if(typeof go==="function")go(r.h);else location.hash=r.h}
q.oninput=draw;pal.onclick=function(e){if(e.target===pal)close()};ul.onclick=function(e){var l=e.target.closest("li[data-i]");if(l)pick(+l.dataset.i)};
q.onkeydown=function(e){var n=ul.querySelectorAll("li[data-i]");if(e.key==="Escape")close();else if(e.key==="Enter")pick(sel);else if(e.key==="ArrowDown"||e.key==="ArrowUp"){e.preventDefault();sel=(sel+(e.key==="ArrowDown"?1:-1)+n.length)%n.length;n.forEach(function(x,i){x.classList.toggle("sel",i===sel)});n[sel]&&n[sel].scrollIntoView({block:"nearest"})}};
document.addEventListener("keydown",function(e){var t=e.target,typing=t&&(/^(INPUT|TEXTAREA|SELECT)$/.test(t.tagName)||t.isContentEditable);
 if((e.ctrlKey||e.metaKey)&&e.key.toLowerCase()==="k"){e.preventDefault();open()}
 else if(!typing&&!e.ctrlKey&&!e.metaKey&&!e.altKey){if(e.key==="/"){e.preventDefault();open()}else if(e.key==="["){setH(!document.body.classList.contains("navh"))}}});
})();
