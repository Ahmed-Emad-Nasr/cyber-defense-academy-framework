/* Report quality score out of 100, shown live under the case summary box. */
(function(){
var ACT=/\b(isolat|block|reset|disabl|escalat|clos|monitor|purg|quarantin|notif|revok|contain|tun(e|ing)|investigat|ticket|preserv|remov|patch|report|rebuild|hand ?over|search|scope)/gi;
var VERD=/(true positive|false positive|benign|policy violation|attempt|contained|malicious|legitimate|approved|expected|compromis)/i;
var WHY=/(because|since|which (shows|means|matches)|as (the|it)|due to|this (shows|means|indicates)|matches|confirm|evidence)/i;
var HEDGE=/(i think|maybe|not sure|probably|i guess|i don't know|dunno)/gi;
function words(s){return s.toLowerCase().replace(/[^a-z0-9\u0600-\u06FF._\-\\ ]/g," ").split(/\s+/).filter(Boolean)}
function ids(c){var out={},add=function(v){String(v||"").split(/[\s,;=()\/"']+/).forEach(function(t){t=t.replace(/^[.:\-]+|[.:\-]+$/g,"");if(t.length>=5&&/[0-9._\\\-]/.test(t)&&!/^\d{1,2}:\d{2}/.test(t))out[t.toLowerCase()]=1})};
 (c.alert||[]).forEach(function(p){if(p[0]!=="SEVERITY"&&p[0]!=="TIME")add(p[1])});(c.obs||[]).forEach(function(o){add(o[1])});add(c.title);return Object.keys(out)}
function own(c){var t=[c.why,c.notice,c.lesson,(c.verdict||[])[1]].concat((c.path||[]).map(function(p){return p[1]})).join(" ");return t}
function shingles(a,n){var s={};for(var i=0;i+n<=a.length;i++)s[a.slice(i,i+n).join(" ")]=1;return s}
window.__scoreReport=function(text,c){text=(text||"").trim();var len=text.length,P=[],low=text.toLowerCase(),w=words(text),sent=text.split(/[.!?\n]+/).filter(function(x){return x.trim().length>3});
 var l=len<50?0:len<120?6:len<300?11:len<=1200?15:10;P.push(["Length and structure",15,l,len<50?"Write at least 50 characters. Say what you saw, what you checked and what you decided.":len<300?"Add the evidence you checked and the reason for your decision.":len>1200?"Too long. Keep it to the facts a colleague needs.":""]);
 var idl=ids(c),hit=idl.filter(function(t){return low.indexOf(t)>-1}).length,e=hit>=3?25:hit===2?17:hit===1?10:0;P.push(["Evidence (names, IPs, files)",25,e,e<25?"Name the specific things you found: hosts, users, IPs, domains or file names from the alert.":""]);
 var vs=VERD.test(text)?10:0,rs=WHY.test(text)||hit>=2?10:0;P.push(["Verdict and reasoning",20,vs+rs,vs+rs<20?(vs?"Explain why: use 'because' and point to the evidence.":"State your verdict clearly (for example true positive, false positive, benign)."):""]);
 var am=(text.match(ACT)||[]).length,a=am>=3?20:am===2?16:am===1?10:0;P.push(["Actions and next steps",20,a,a<20?"List what you did or what should happen next (for example isolate, block, reset, escalate, close).":""]);
 var caps=(text.match(/\b[A-Z]{4,}\b/g)||[]).length,hed=(text.match(HEDGE)||[]).length,bang=/!{2,}|\?{2,}/.test(text),avg=sent.length?w.length/sent.length:0,cl=10;if(caps>3)cl-=3;cl-=Math.min(4,hed*2);if(bang)cl-=2;if(avg&&(avg<4||avg>35))cl-=2;if(len===0)cl=0;else if(len<50)cl=Math.min(cl,3);cl=Math.max(0,cl);P.push(["Clarity and tone",10,cl,cl<10?"Be direct: avoid 'I think' and 'maybe', shouting and long run-on sentences.":""]);
 var tm=/\b\d{1,2}:\d{2}\b/.test(text)?5:0,sq=/\b(then|after|before|followed|first|next|later)\b/i.test(text)?5:0;P.push(["Timeline and context",10,tm+sq,tm+sq<10?"Add when it happened and the order of events (for example 'at 10:42, then ...').":""]);
 var total=P.reduce(function(s,x){return s+x[2]},0),sh=shingles(words(own(c)),4),mine=words(text),m4=Math.max(0,mine.length-3),copied=0;for(var i=0;i+4<=mine.length;i++)if(sh[mine.slice(i,i+4).join(" ")])copied++;
 var orig=m4?Math.round(100*(1-copied/m4)):100;if(orig<50&&len>=50)total=Math.min(total,60);
 var band=total>=85?"Excellent":total>=70?"Good":total>=50?"Needs work":"Weak";return{total:total,parts:P,orig:orig,len:len,band:band}};
function caseOf(){var m=/^#c-(.+)$/.exec(location.hash||"");return m&&window.CD_CASES?window.CD_CASES.filter(function(c){return c.id===m[1]})[0]:null}
function esc(s){return String(s).replace(/[&<>"]/g,function(c){return{"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;"}[c]})}
function panel(ta){var c=caseOf();if(!c||ta.dataset.rs)return;ta.dataset.rs="1";var startedAt=Date.now(),d=document.createElement("div");d.className="rs";ta.insertAdjacentElement("afterend",d);
 function duration(){var seconds=Math.floor((Date.now()-startedAt)/1000);return seconds<60?seconds+" sec":Math.floor(seconds/60)+" min "+seconds%60+" sec"}
 function draw(){var r=window.__scoreReport(ta.value,c),col=r.total>=85?"#7bd88f":r.total>=70?"#a3e635":r.total>=50?"#fbbf24":"#fb7185";
  d.innerHTML='<div class="rsh"><b style="color:'+col+'">Report score '+r.total+'/100 &middot; '+r.band+'</b><span class="'+(r.len>=50?"ok":"no")+'">Characters '+r.len+'/50</span><span>Originality '+r.orig+'%</span><span>Time '+duration()+'</span></div><div class="rsb"><i style="width:'+r.total+'%;background:'+col+'"></i></div><details><summary>How it is scored</summary><ul>'+r.parts.map(function(p){return'<li><b>'+p[0]+'</b> '+p[2]+'/'+p[1]+(p[3]?' &middot; <span class="tip">'+esc(p[3])+'</span>':'')}).join("")+'</ul>'+(r.orig<50&&r.len>=50?'<p class="tip">Too close to the case text. Write it in your own words (score capped at 60).</p>':'')+'<p class="note">Scores report quality only. Time is shown separately and does not reduce your score. The verdict itself is checked when you close the case.</p></details>';
  try{localStorage.setItem("soc-rs:"+c.id,JSON.stringify({s:r.total,t:Date.now()}))}catch(e){}}
 ta.addEventListener("input",draw);draw()}
function scan(){document.querySelectorAll("textarea#cSum,textarea#sumT,textarea#eWhy").forEach(panel)}
new MutationObserver(function(){scan()}).observe(document.body,{childList:true,subtree:true});scan();
})();
