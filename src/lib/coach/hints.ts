/** Offline coach: topic detection, staged generic hints (English + Arabic) and the structural draft score. Pure. */

export type Topic = "query" | "asset" | "report" | "network" | "grc" | "case" | "question" | "general";
export interface Hint { en: string; ar: string }

export function topicOf(context: string): Topic {
  const t = String(context || "").toLowerCase();
  if (/query|spl|kql|sigma|yara|search|siem|hunt/.test(t)) return "query";
  if (/asset|vuln|cvss|risk|heat.?map|triage/.test(t)) return "asset";
  if (/report|handoff|handover|written|response|summary|note|تقرير|تسليم|ملخص/.test(t)) return "report";
  if (/pcap|packet|dns|proxy|ids|ips|network|شبك|حزم/.test(t)) return "network";
  if (/grc|audit|control|policy|compliance|soa|bia|تدقيق|ضابط|امتثال/.test(t)) return "grc";
  if (/dfir|forensic|chain of custody|evidence|case|alert|incident|soc|investigat|تحقيق|حادث|تنبيه|أدلة/.test(t)) return "case";
  if (/question|knowledge check|quiz|exam|اختيار|سؤال|امتحان/.test(t)) return "question";
  return "general";
}

const H: Record<Topic, [string, string][]> = {
  query: [
    ["Identify the data source and time range before adding multiple conditions.", "حدد مصدر البيانات والفترة الزمنية قبل ما تضيف شروط كتير."],
    ["Start with one filter, then add fields or aggregation gradually and compare with a baseline.", "ابدأ بفلتر واحد، وبعدين زوّد الحقول أو الـ aggregation واحدة واحدة وقارن بالطبيعي."],
    ["Validate a sample of the matching events and state what the available data cannot prove.", "راجع عينة من النتايج، وقول إيه اللي البيانات المتاحة متقدرش تثبته."],
  ],
  asset: [
    ["Verify the asset, affected version, and evidence quality before setting priority.", "اتأكد من الأصل والإصدار المتأثر وجودة الدليل قبل ما تحدد الأولوية."],
    ["Balance exposure, known exploitation, and business impact; do not rely on CVSS alone.", "وازن بين التعرّض للإنترنت والاستغلال المعروف وأثره على الشغل؛ متعتمدش على CVSS لوحده."],
    ["Name an owner, a safe interim action, a deadline, and how the fix will be verified.", "حدد مسؤول، وإجراء مؤقت آمن، وموعد، وإزاي هنتأكد إن الإصلاح اشتغل."],
  ],
  report: [
    ["Separate confirmed observations from conclusions. Summarize what happened, to whom, and when.", "افصل اللي اتأكدت منه عن استنتاجاتك. لخّص إيه اللي حصل، لمين، وإمتى."],
    ["Tie each conclusion to an evidence or event ID; explain its significance and confidence.", "اربط كل استنتاج بدليل أو Event ID، ووضّح أهميته ودرجة ثقتك."],
    ["Record the next action, owner, and deadline, then note coverage gaps and required validation.", "اكتب الخطوة الجاية والمسؤول والموعد، وبعدين الثغرات في التغطية واللي محتاج تأكيد."],
  ],
  network: [
    ["Build a timeline and identify source, destination, and protocol; keep hosts distinct.", "اعمل timeline وحدد المصدر والوجهة والبروتوكول؛ وافصل الأجهزة عن بعض."],
    ["Compare activity with a baseline and correlate DNS, proxy, and alert records by IDs or time.", "قارن النشاط بالطبيعي واربط سجلات DNS والبروكسي والـ alerts بالـ IDs أو الوقت."],
    ["Distinguish an IDS alert from an IPS block; metadata cannot reveal encrypted TLS content.", "فرّق بين تنبيه IDS ومنع IPS؛ والـ metadata متقدرش تكشف محتوى TLS المشفّر."],
  ],
  grc: [
    ["Define the scope, framework, and control being assessed before reaching a conclusion.", "حدد النطاق والإطار والضابط اللي بتقيّمه قبل ما توصل لنتيجة."],
    ["Request verifiable evidence with an owner, date, sample, and coverage; a policy alone does not prove effectiveness.", "اطلب دليل يتراجع: مسؤول وتاريخ وعينة وتغطية؛ وجود سياسة لوحده مش دليل إنها شغالة."],
    ["Record the gap, risk, owner, action, due date, and closure evidence.", "سجّل الفجوة والمخاطرة والمسؤول والإجراء والموعد ودليل القفل."],
  ],
  case: [
    ["Set the scope, asset, and time window; check evidence that supports and contradicts the hypothesis.", "حدد النطاق والأصل والفترة الزمنية؛ ودوّر على الأدلة اللي بتأيد الفرضية واللي بتنفيها."],
    ["Correlate alerts with logs, host, and identity; preserve evidence source and collection context.", "اربط الـ alert بالـ logs والجهاز والهوية؛ واحفظ مصدر الدليل وظروف جمعه."],
    ["Choose proportionate, reviewable containment and escalate with clear gaps and an assigned next step.", "اختار احتواء مناسب ويتراجع، وصعّد مع توضيح الثغرات والخطوة الجاية ومسؤولها."],
  ],
  question: [
    ["Identify what the question asks for: a fact, interpretation, priority, or first action.", "حدد السؤال عايز إيه: معلومة، تفسير، أولوية، ولا أول إجراء."],
    ["Compare every option with the evidence and context; reject choices that assume missing facts.", "قارن كل اختيار بالأدلة والسياق؛ واستبعد اللي بيفترض معلومات مش موجودة."],
    ["Choose a proportionate, verifiable action, then review the explanation for each option.", "اختار إجراء مناسب ويتأكد منه، وبعدين اقرا شرح كل اختيار."],
  ],
  general: [
    ["Identify the requested decision or deliverable before examining the details.", "حدد المطلوب منك إيه (قرار ولا تسليم) قبل ما تغوص في التفاصيل."],
    ["Extract observations from evidence and compare them with context and baseline; correlation is not proof of cause.", "طلّع الملاحظات من الأدلة وقارنها بالسياق والطبيعي؛ والارتباط مش دليل سببية."],
    ["Choose a proportionate, verifiable next step and state what remains unknown.", "اختار خطوة جاية مناسبة ويتأكد منها، وقول إيه اللي لسه مش معروف."],
  ],
};
export const hintsFor = (context: string): Hint[] => H[topicOf(context)].map(([en, ar]) => ({ en, ar }));
/** legacy API: three English hints for the context */
export const getHints = (context: string): string[] => H[topicOf(context)].map(h => h[0]);

/* ---------------------------------------------------------------- structural draft score (unchanged contract) */
export type ScorePart = [string, number, number, string];
export function scoreDraft(text: string): { total: number; parts: ScorePart[] } {
  text = String(text || "").trim();
  const parts: ScorePart[] = [
    ["Structure and completeness", 20, text.length >= 140 ? 20 : text.length >= 70 ? 12 : text.length >= 30 ? 6 : 0, "Write a structured summary that states what happened and what you decided."],
    ["Specific evidence", 20, /(?:\b(?:\d{1,3}\.){3}\d{1,3}\b|[A-Z]{2,}[A-Z0-9_-]*\d|\.example\b|\b(?:event|alert|case|flow|ticket)\s*(?:id|#)?\s*[-:#]?\s*\d+|دليل|سجل|حدث|عنوان)/i.test(text) ? 20 : 0, "Include a specific indicator, event, or asset from the evidence."],
    ["Reasoning linked to evidence", 20, /because|since|therefore|indicates|shows|matches|due to|لأن|بسبب|لذلك|يشير|يدل|يتوافق|نتيجة/i.test(text) ? 20 : 0, "Explain why the observations support your conclusion."],
    ["Clear assessment", 15, /true positive|false positive|benign|suspicious|confirmed|unconfirmed|likely|unlikely|مؤكد|غير مؤكد|اشتباه|سليم|إيجابي|سلبي/i.test(text) ? 15 : 0, "State a clear assessment with an appropriate confidence level."],
    ["Actionable next steps", 15, /isolate|block|reset|disable|revoke|preserve|escalate|investigate|validate|monitor|owner|deadline|contain|تحقق|اعزل|احظر|أوقف|أعد|صعّد|احفظ|تابع|مالك|موعد|إجراء/i.test(text) ? 15 : 0, "Add a next action, owner, or verification deadline."],
    ["Scope and limitations", 10, /unknown|not enough|cannot confirm|limitation|coverage|gap|confidence|scope|uncertain|لا يمكن|غير كاف|فجوة|تغطية|نطاق|ثقة|غير معلوم/i.test(text) ? 10 : 0, "State evidence gaps and what the available data cannot establish."],
  ];
  return { total: parts.reduce((n, p) => n + p[2], 0), parts };
}
export const SCORE_AR: Record<string, [string, string]> = {
  "Structure and completeness": ["البناء والاكتمال", "اكتب ملخص منظم: إيه اللي حصل وإيه قرارك."],
  "Specific evidence": ["دليل محدد", "اذكر مؤشر أو حدث أو أصل بعينه من الأدلة."],
  "Reasoning linked to evidence": ["ربط الاستنتاج بالدليل", "اشرح ليه الملاحظات بتدعم استنتاجك (لأن…)."],
  "Clear assessment": ["تقييم واضح", "قول التقييم بوضوح (TP / FP / مشبوه) ودرجة ثقتك."],
  "Actionable next steps": ["خطوات جاية قابلة للتنفيذ", "اكتب الإجراء الجاي والمسؤول أو موعد التأكد."],
  "Scope and limitations": ["النطاق والحدود", "قول إيه اللي الأدلة متقدرش تثبته والثغرات في التغطية."],
};
