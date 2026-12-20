/* Small remembrance card. Texts copied from the portfolio (data/adhkar.ts), where their sources are noted.
   First after 20s, stays 15s, at most one every 3 minutes, never on exam pages. */
(function(){
  if(/exam/i.test(location.pathname+location.hash))return;
  var L=[{"label": "استغفار", "text": "أَسْتَغْفِرُ اللَّهَ وَأَتُوبُ إِلَيْهِ", "source": "رواه البخاري"}, {"label": "خير الدنيا والآخرة", "text": "رَبَّنَا آتِنَا فِي الدُّنْيَا حَسَنَةً وَفِي الْآخِرَةِ حَسَنَةً وَقِنَا عَذَابَ النَّارِ", "source": "البقرة: 201"}, {"label": "خفيفتان على اللسان", "text": "سُبْحَانَ اللَّهِ وَبِحَمْدِهِ، سُبْحَانَ اللَّهِ الْعَظِيمِ", "source": "متفق عليه"}, {"label": "شرح الصدر", "text": "رَبِّ اشْرَحْ لِي صَدْرِي وَيَسِّرْ لِي أَمْرِي", "source": "طه: 25-26"}, {"label": "طمأنينة", "text": "أَلَا بِذِكْرِ اللَّهِ تَطْمَئِنُّ الْقُلُوبُ", "source": "الرعد: 28"}, {"label": "ثبات على الدين", "text": "يَا مُقَلِّبَ الْقُلُوبِ ثَبِّتْ قَلْبِي عَلَى دِينِكَ", "source": "رواه الترمذي"}, {"label": "كنز من كنوز الجنة", "text": "لَا حَوْلَ وَلَا قُوَّةَ إِلَّا بِاللَّهِ", "source": "حديث أبي موسى رضي الله عنه"}, {"label": "زدني علمًا", "text": "رَّبِّ زِدْنِي عِلْمًا", "source": "طه: 114"}, {"label": "استغفار", "text": "وَاسْتَغْفِرُوا اللَّهَ ۖ إِنَّ اللَّهَ غَفُورٌ رَّحِيمٌ", "source": "المزمل: 20"}, {"label": "عفو", "text": "اللَّهُمَّ إِنَّكَ عَفُوٌّ تُحِبُّ الْعَفْوَ فَاعْفُ عَنِّي", "source": "رواه الترمذي"}, {"label": "توبة", "text": "رَبَّنَا ظَلَمْنَا أَنفُسَنَا وَإِن لَّمْ تَغْفِرْ لَنَا وَتَرْحَمْنَا لَنَكُونَنَّ مِنَ الْخَاسِرِينَ", "source": "الأعراف: 23"}, {"label": "أحب الكلام إلى الله", "text": "سُبْحَانَ اللَّهِ، وَالْحَمْدُ لِلَّهِ، وَلَا إِلَهَ إِلَّا اللَّهُ، وَاللَّهُ أَكْبَرُ", "source": "رواه مسلم"}, {"label": "ما شاء الله", "text": "مَا شَاءَ اللَّهُ لَا قُوَّةَ إِلَّا بِاللَّهِ", "source": "الكهف: 39"}, {"label": "تسبيح وتوبة", "text": "لَّا إِلَٰهَ إِلَّا أَنتَ سُبْحَانَكَ إِنِّي كُنتُ مِنَ الظَّالِمِينَ", "source": "الأنبياء: 87"}, {"label": "عون على العبادة", "text": "اللَّهُمَّ أَعِنِّي عَلَى ذِكْرِكَ وَشُكْرِكَ وَحُسْنِ عِبَادَتِكَ", "source": "رواه أبو داود والنسائي"}, {"label": "دوام الهداية", "text": "رَبَّنَا لَا تُزِغْ قُلُوبَنَا بَعْدَ إِذْ هَدَيْتَنَا وَهَبْ لَنَا مِن لَّدُنكَ رَحْمَةً ۚ إِنَّكَ أَنتَ الْوَهَّابُ", "source": "آل عمران: 8"}, {"label": "رحمة ومغفرة", "text": "رَّبِّ اغْفِرْ وَارْحَمْ وَأَنتَ خَيْرُ الرَّاحِمِينَ", "source": "المؤمنون: 118"}, {"label": "افتقار إلى الله", "text": "رَبِّ إِنِّي لِمَا أَنزَلْتَ إِلَيَّ مِنْ خَيْرٍ فَقِيرٌ", "source": "القصص: 24"}, {"label": "التوفيق من الله", "text": "وَمَا تَوْفِيقِي إِلَّا بِاللَّهِ ۚ عَلَيْهِ تَوَكَّلْتُ وَإِلَيْهِ أُنِيبُ", "source": "هود: 88"}, {"label": "برّ الوالدين", "text": "رَّبِّ ارْحَمْهُمَا كَمَا رَبَّيَانِي صَغِيرًا", "source": "الإسراء: 24"}];
  function get(k){try{return localStorage.getItem(k)}catch(e){return null}}
  function set(k,v){try{localStorage.setItem(k,v)}catch(e){}}
  if(get("dhikr:off"))return;
  var i=Math.floor(Math.random()*L.length),GAP=180000;
  function el(t,css,txt){var n=document.createElement(t);n.style.cssText=css;if(txt)n.textContent=txt;return n}
  function show(){
    var last=+get("dhikr:last")||0;
    if(get("dhikr:off"))return;
    if(document.hidden||Date.now()-last<GAP||typeof window.onbeforeunload==="function"||/exam/i.test(location.hash)){setTimeout(show,30000);return}
    var d=L[i++%L.length];set("dhikr:last",String(Date.now()));
    var box=el("aside","position:fixed;left:16px;bottom:"+(innerWidth<800?"76px":"16px")+";z-index:9000;width:min(320px,calc(100vw - 32px));padding:14px 16px;background:#101010;color:#fff;border:1px solid #363636;border-top:2px solid #bc002d;box-shadow:0 8px 30px rgba(0,0,0,.45);text-align:center");
    box.dir="rtl";box.lang="ar";box.setAttribute("aria-label","ذِكر");
    box.appendChild(el("div","font:700 12px system-ui,sans-serif;color:#00f0ff",d.label));
    box.appendChild(el("p","font:400 20px/2 Amiri,'Traditional Arabic',Tahoma,serif;margin:8px 0 2px",d.text));
    box.appendChild(el("div","font:12px system-ui,sans-serif;color:#bdbdbd",d.source));
    var row=el("div","display:flex;gap:8px;justify-content:center;margin-top:10px"),timer;
    function close(){clearTimeout(timer);box.remove();setTimeout(show,GAP)}
    [["إغلاق",close],["لا تظهر مرة أخرى",function(){set("dhikr:off","1");clearTimeout(timer);box.remove()}]].forEach(function(a){
      var b=el("button","font:13px system-ui,sans-serif;min-height:36px;padding:6px 14px;background:none;color:#fff;border:1px solid #363636;cursor:pointer",a[0]);
      b.type="button";b.onclick=a[1];row.appendChild(b)});
    box.appendChild(row);document.body.appendChild(box);
    function arm(){timer=setTimeout(close,15000)}
    box.onmouseenter=box.onfocusin=function(){clearTimeout(timer)};box.onmouseleave=function(){clearTimeout(timer);arm()};
    arm();
  }
  setTimeout(show,20000);
})();
