/* L1 shift scenario (fictional). Uses the same fields as the built-in scenarios. */
(function(){
const al=[
[0,"MEDIUM","User reported phishing: 'Parcel on hold'","Report button","m.salah got an SMS-style email with a link; he did NOT click. Same email reached 5 users."],
[5,"LOW","Failed logon x4 for o.nasr","AD","Typo then success, own laptop, office hours.",1],
[10,"INFO","Vulnerability scan started","Scanner","Scheduled weekly Nessus scan from 10.10.9.5 (change CHG-2201).",1],
[15,"MEDIUM","Port scan from 10.10.9.5 to servers","IDS","Matches the approved scan CHG-2201.",1],
[20,"LOW","AV: EICAR test file on WS-QA-02","EDR","QA team runs EICAR weekly to test AV.",1],
[25,"MEDIUM","User clicked 'Parcel on hold' link","Proxy","h.fouad (Sales) visited parcel-track-eg.example 08:24 and typed credentials (POST 2 KB).","",],
[30,"LOW","Software install: 7-Zip on WS-HR-04","EDR","Approved package from the software portal.",1],
[35,"LOW","Impossible travel: s.kamel","Entra","Office then phone on mobile data, same city, 3 min apart.",1],
[40,"MEDIUM","Login to M365 for h.fouad from new country","Entra","08:31 sign-in from 203.0.113.61, MFA not requested (legacy protocol)."],
[45,"LOW","USB storage connected on WS-FIN-07","EDR","Finance user plugged a USB stick; DLP did not trigger.",1],
[50,"MEDIUM","New inbox rule: forward all to external","M365","h.fouad mailbox rule 'x' forwards to gm.relay@external.example, created 08:35."],
[55,"LOW","Windows Update restart on SRV-FILE-02","SIEM","Scheduled patch window.",1],
[60,"LOW","Failed VPN logins x6 for t.ali","VPN","User changed password yesterday; phone still has old one.",1],
[65,"MEDIUM","Outbound traffic spike from WS-SALES-03","NDR","Large upload to cloud storage; user is the CEO's assistant sending video files.",1],
[70,"LOW","Admin added to local group on SRV-APP-01","AD","Change ticket CHG-2203 by IT Ops.",1],
[75,"INFO","Backup job completed with warnings","Backup","2 files locked; known issue KB-12.",1],
[80,"LOW","Suspicious PowerShell on WS-IT-02","EDR","IT admin ran a documented inventory script (signed).",1],
[85,"MEDIUM","Same phishing URL seen on DNS from 3 more hosts","DNS","parcel-track-eg.example resolved by WS-SALES-01, -04, -09."],
[90,"LOW","Certificate expiring in 14 days","Monitoring","intranet.nileretail.example, owner notified.",1],
[95,"LOW","Login outside hours: r.hamed","AD","Approved on-call support, ticket INC-7710.",1],
[100,"MEDIUM","Spam wave blocked by gateway","Mail GW","400 messages blocked; none delivered.",1],
[105,"LOW","New admin tool detected: Wireshark","EDR","Network team laptop, approved.",1],
[110,"HIGH","Mail sent from h.fouad to 12 customers","Mail GW","09:40 emails with a link to the same fake page, from h.fouad's real account."],
[115,"LOW","Guest Wi-Fi: torrent traffic","Firewall","Guest network, policy violation only; no corporate assets.",1],
[120,"INFO","DLP: file with 'confidential' label emailed internally","DLP","Internal recipient, allowed.",1],
[125,"MEDIUM","Second sign-in for h.fouad from 203.0.113.61","Entra","Mailbox accessed via IMAP; 3,400 messages read."]
].map((a,i)=>({id:"L"+(i+1),at:a[0],sev:a[1],title:a[2],src:a[3],text:a[4]}));
al.forEach((a,i)=>{if(al.length&&[1,2,3,4,6,7,9,11,12,13,14,15,16,18,19,20,21,23,24].includes(i))a.noise=1;});
const D=(id,label,good,by,why)=>({id,label,cost:3,good,by,why});
window.WB.scenarios.push({id:"S3",title:"L1 shift: 26 alerts, one real incident",level:"L1",mins:120,
 brief:"Tuesday 08:55. You are the L1 analyst at Nile Retail. Alerts arrive through the shift. Most are noise; some are linked. Triage in order, escalate what matters, and write clear notes.",
 sla:[["Triage first alert",15],["Escalate the credential-phishing incident",60]],key:[],
 alerts:al,
 decisions:[
  D("esc","Escalate to L2: h.fouad credential phish → mailbox rule → mail to customers",1,90,"Credentials were typed, a forward rule exists and the account is sending phishing. This is an incident, not noise."),
  D("reset","Reset h.fouad password and revoke all sessions",1,75,"Stops the attacker's access."),
  D("rule","Delete the external forwarding rule",1,75,"Stops data leaving the mailbox."),
  D("block","Block parcel-track-eg.example at proxy/DNS and purge the email",1,80,"Stops more users from visiting and receiving it."),
  D("cust","Ask Comms/Management to warn the 12 customers",1,120,"Customers received phishing from a real account."),
  D("hosts","Check the 3 extra hosts that resolved the phishing domain",1,110,"Find who else clicked."),
  D("iso","Isolate the Nessus scanner 10.10.9.5",0,null,"Approved scan CHG-2201. Isolating it is a false-positive action."),
  D("close","Close all LOW alerts together without reading them",0,null,"Some LOW items are part of the story. Read each one."),
  D("regn","Notify the regulator now",0,null,"Premature. Escalate first; scope and data impact decide this."),
  D("fine","Warn the CEO's assistant about the video upload",0,null,"Known business activity, not an alert for the user.")
 ],
 questions:[["Which sign-in method let the attacker skip MFA?","legacy protocol",""],["Which user is the first confirmed victim?","h.fouad",""],["What did the attacker create to keep reading mail?","inbox rule forwarding to external",""]],
 notify:{ask:"Is a regulator notification required right now?",opts:["Yes, notify now","Not yet: escalate, scope the mailbox access, then reassess","Never, it is only IT"],ok:1},
 chat:[],
 model:["+0 min L1: reported phish, check who else received it and whether anyone clicked.","+25 min L6: click + credential POST → treat h.fouad as compromised.","+45 min L9/L11: new-country sign-in without MFA + external forward rule → escalate to L2 now.","+85 min L18 + L23: more hosts resolve the domain and the account mails customers → block, purge, warn.","Close approved scan, EICAR, typo logons, backup warnings with a one-line reason each."]});
})();
