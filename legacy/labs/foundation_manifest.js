window.LABS_MANIFEST = (window.LABS_MANIFEST || []).concat([
  {
    file: "basic_network_flows.csv",
    level: "Fresher",
    kind: "log",
    title: "Network flows: build a small baseline",
    goal: "Recognize common protocols, compare traffic volume, and state what flow records cannot prove.",
    steps: [
      "Group the rows by source and protocol; mark DNS, HTTPS, and NTP separately.",
      "Compare HTTPS byte counts by source and destination; look for repetition rather than labeling it malicious.",
      "Write one observation, one benign explanation, and one additional data source that would help validate it."
    ],
    qa: [
      ["Which client has the most repeated HTTPS rows?", "10.20.1.15 has three HTTPS flows to 192.0.2.40; its bytes are similar across the rows.", "The source and destination repeat with similar byte counts. Repetition is a pattern to describe, not proof of beaconing.", "Do not call this command-and-control from flow metadata alone; the file contains no process, URL, or payload evidence."],
      ["Which row uses NTP?", "10.20.1.33 connects to 192.0.2.53 on destination port 123.", "NTP commonly uses UDP port 123; identify it from both the protocol label and port in this synthetic dataset.", "A port number alone does not guarantee which application generated traffic; validate the sensor's protocol labeling."],
      ["Can you identify the web page or data content?", "No. The flow record has endpoints, protocol, port, bytes, and result, but no URL or payload.", "Network-flow summaries omit application details by design.", "Do not infer a URL, user, or exfiltrated content without proxy, DNS, endpoint, or packet evidence."]
    ],
    check: [
      { criterion: "Grouped traffic by source and protocol", why: "A useful baseline preserves which host generated each protocol instead of counting all traffic together." },
      { criterion: "Compared repeated HTTPS rows without assuming intent", why: "Regularity is an observation; intent requires corroborating process and destination context." },
      { criterion: "Named an evidence gap and a next data source", why: "Flow summaries alone cannot show process lineage, URL, or payload." }
    ]
  },
  {
    file: "basic_dns_baseline.log",
    level: "Fresher",
    kind: "log",
    title: "DNS baseline: repeated TXT requests",
    goal: "Group DNS events by client and query type, then separate a lead from a conclusion.",
    steps: [
      "Count events per client and query type; note that A, AAAA, and TXT are different record types.",
      "Compare the repeated sync-gw.example TXT requests with the ordinary lookups from other clients.",
      "State what the resolver result tells you and what endpoint or network evidence is still missing."
    ],
    qa: [
      ["Which client is the outlier in this short sample?", "10.20.2.44 repeats TXT queries for sync-gw.example; the other clients make occasional A or AAAA requests.", "The repeated client/domain/type combination differs from the small baseline shown.", "The sample is short and synthetic; do not claim the client is compromised or that data was transferred."],
      ["What does SERVFAIL at 09:03:33Z mean here?", "The resolver did not successfully complete that lookup; it is not the same as a successful answer.", "The result field distinguishes lookup outcome from query intent.", "Do not interpret SERVFAIL as proof of blocking, maliciousness, or exfiltration; check resolver health and surrounding events."],
      ["What evidence would you collect next?", "Endpoint process and user context, resolver logs over a longer baseline, and correlated egress/proxy records.", "These sources can connect a query pattern to an application and any subsequent connection.", "Avoid escalating solely on TXT record type or repeated queries without validating approved software and asset role."]
    ],
    check: [
      { criterion: "Grouped by client, domain, and query type", why: "This avoids mixing ordinary lookups from other hosts into the outlier's baseline." },
      { criterion: "Distinguished NOERROR from SERVFAIL without over-interpreting", why: "Resolver status describes query handling, not user intent or data movement." },
      { criterion: "Listed a corroborating evidence source", why: "Endpoint and egress context are needed to test the hypothesis." }
    ]
  },
  {
    file: "junior_windows_events.csv",
    level: "Junior",
    kind: "log",
    title: "Windows event triage: typo, service, or escalation?",
    goal: "Read common Windows event IDs in context and avoid treating a single privileged event as a verdict.",
    steps: [
      "Sort by UTC time and group records by computer and account.",
      "Compare the 4625 failure with the later 4624 success, then inspect the 4688 process context.",
      "Review the service-host 4624/4672 pair and list the owner or service-baseline evidence needed before escalation."
    ],
    qa: [
      ["Which sign-in is consistent with a user typo?", "The single 4625 for m.salah on WS-HR-04 is followed by a 4624 from the same workstation and account.", "The same host/account context and short sequence support an ordinary correction; validate with the user or baseline if needed.", "A single failure is not proof of brute force, but repeated failures across accounts or sources would change the assessment."],
      ["What does Event ID 4672 establish in this sample?", "Special privileges were assigned to the svc-app logon token on SRV-APP-02.", "The record describes token privileges, and the same row identifies the service account and logon type.", "It does not by itself prove unauthorized privilege use; validate service ownership, expected rights, and change context."],
      ["What would you say about the two hosts?", "WS-HR-04 shows a user logon and ordinary process events; SRV-APP-02 shows an expected service logon with a privileged token that merits baseline validation.", "This separates a plausible user typo from a service-account event while preserving the verification step.", "Do not merge events across hosts or label the service account malicious based only on 4672."]
    ],
    check: [
      { criterion: "Grouped events by host and account before building the timeline", why: "Windows events from different systems must not be stitched into a single user's story." },
      { criterion: "Explained the 4625/4624 sequence using context", why: "One failure followed by a same-host success can be an ordinary typo, unlike a broad repeated pattern." },
      { criterion: "Treated 4672 as a lead requiring service validation", why: "Privileged-token assignment is meaningful but not independently proof of abuse." }
    ]
  },
  {
    file: "junior_sysmon_process_tree.csv",
    level: "Junior",
    kind: "log",
    title: "Sysmon process tree: signed baseline and an unusual child",
    goal: "Correlate process ancestry with signature and network fields while keeping claims evidence-based.",
    steps: [
      "Group rows by ProcessGuid and order the events by timestamp.",
      "Compare the signed inventory process with the unsigned temporary child and its network event.",
      "Record the process chain, identify the evidence gap, and recommend a safe next investigative step."
    ],
    qa: [
      ["Which chain is the strongest investigation lead?", "EXCEL.EXE starts unsigned sheet_viewer.exe from the user's Temp folder; that process has a network event and creates review.tmp.", "The parent-child relationship, user-writable path, unsigned status, and follow-on events combine into a higher-value lead.", "No single field proves malware; do not execute the file or declare compromise without hash, source-document, and endpoint validation."],
      ["Which row is a useful benign comparison?", "The signed inventory.exe launched from explorer.exe without a network event.", "It provides a contrasting process with a trusted signature and different observed behavior.", "A valid signature is not a universal safety guarantee; confirm publisher and expected software inventory."],
      ["What does Event ID 3 add?", "It records a network connection associated with ProcessGuid {B103} to a documentation-range address.", "The ProcessGuid links the network row to the suspicious child in this dataset.", "Do not attribute network activity by timestamp alone when a process identifier is available; verify sensor coverage and destination context."]
    ],
    check: [
      { criterion: "Used ProcessGuid and parent-child relationships", why: "Process identity and ancestry make the timeline stronger than matching timestamps alone." },
      { criterion: "Compared signature, path, and follow-on events", why: "Multiple contextual signals are more useful than treating any single field as decisive." },
      { criterion: "Recommended validation instead of executing or deleting the file", why: "Preserve evidence and confirm hash, source, and endpoint context before response actions." }
    ]
  },
  {
    file: "junior_linux_auth.log",
    level: "Junior",
    kind: "log",
    title: "Linux authentication: repeated failures and a later success",
    goal: "Build an SSH and sudo timeline while separating confirmed records from assumptions.",
    steps: [
      "Group failed and successful SSH events by source address and account.",
      "Read the sudo commands after the successful sign-in; note the working directory and target user.",
      "Write a scoped assessment and list the account, host, and authorization checks needed next."
    ],
    qa: [
      ["Which event changes the priority of this sequence?", "The accepted password login for support from the same documentation-range source that had just generated failed attempts.", "The transition from repeated failures to a success is a stronger signal than failures alone.", "The log does not reveal who controlled the source or whether the login was authorized; validate the account owner and access policy."],
      ["What does the sudo record show?", "The support account ran /usr/bin/id as root from /tmp.", "The command and target user are explicitly recorded in the sample.", "Do not claim persistence or data theft: neither is shown in this log excerpt."],
      ["What should the analyst verify before containment?", "Whether support is expected to authenticate remotely, whether the source is an approved management path, and whether the account owner confirms the session.", "These checks help scope response while preserving the suspicious sequence for investigation.", "Do not disable unrelated accounts or make irreversible changes based solely on a short log excerpt."]
    ],
    check: [
      { criterion: "Correlated failed and successful SSH events by source and account", why: "The sequence provides context that isolated event counts would miss." },
      { criterion: "Reported the exact sudo command and user context", why: "A precise evidence statement avoids inflating the impact beyond the record." },
      { criterion: "Included authorization and owner validation in the next steps", why: "A suspicious sequence still needs identity and access context before a final conclusion." }
    ]
  },
  {
    file: "junior_email_triage.csv",
    level: "Junior",
    kind: "log",
    title: "Email triage: delivery, authentication, and user interaction",
    goal: "Distinguish suspicious message indicators from confirmed user impact.",
    steps: [
      "Compare display name, envelope domain, SPF, DKIM, and gateway action for each message.",
      "Separate quarantined messages from delivered messages and identify any recorded user action.",
      "Write a scoped recipient-impact summary and a safe follow-up for the delivered-and-visited message."
    ],
    qa: [
      ["Which message has a recorded user interaction and failed authentication checks?", "MAIL-104 was delivered to s.kamel, SPF and DKIM failed, and the recipient visited the link.", "Delivery, authentication results, and user action are separate columns; the combination makes this the clearest priority.", "A failed SPF/DKIM result alone does not prove phishing; preserve headers and inspect the destination with approved tools."],
      ["Was MAIL-102 delivered to the user?", "No. The gateway quarantined it, and no user action is recorded.", "The gateway field provides disposition; it should not be counted as a click or credential exposure.", "Do not include quarantined messages in confirmed user-impact counts."],
      ["What is a proportionate next step for MAIL-104?", "Escalate for approved account/session review, preserve message headers and URL evidence, and search for related recipients and copies.", "The click is confirmed, but the file does not show credential entry or account compromise.", "Do not state credentials were stolen unless a submission or identity event confirms it."]
    ],
    check: [
      { criterion: "Used gateway disposition and recipient action separately", why: "Delivered, quarantined, clicked, and submitted are different impact states." },
      { criterion: "Correlated authentication results with the specific message", why: "Message-level attribution avoids applying one sender result to every recipient." },
      { criterion: "Avoided claiming credential theft without evidence", why: "A visited link does not establish that credentials were entered or misused." }
    ]
  },
  {
    file: "junior_asset_inventory.csv",
    level: "Junior",
    kind: "log",
    title: "Asset inventory: prioritize using more than severity",
    goal: "Practice a defensible remediation order using exposure, exploitation, criticality, and evidence freshness.",
    steps: [
      "Mark known-exploited assets and internet-facing services before ranking the rest.",
      "Compare criticality, version verification, and the proposed next step for each asset.",
      "Write a short order with the evidence to validate, owner to contact, and the risk you would not ignore."
    ],
    qa: [
      ["Which asset is the strongest first-priority candidate?", "PAY-API-01: it is critical, internet-facing, marked known-exploited, and its version is verified.", "Several independent risk signals align, so it merits urgent owner-led validation and a time-bounded mitigation decision.", "The exercise's rank is not a universal patch SLA; confirm live applicability, controls, service impact, and current advisory evidence."],
      ["Why should DC-TRAIN-01 not be treated as low risk?", "It is a critical directory service, and its exact version is not verified; uncertainty is a validation priority.", "Missing evidence is not evidence that the finding is absent, particularly for a high-impact identity asset.", "Do not claim it is actively exploited; the inventory says no known exploitation and an unverified version."],
      ["What evidence would strengthen a remediation decision?", "Verified product/version and finding scope, exposure and control evidence, an accountable owner, and a tested mitigation or patch plan.", "These details make urgency actionable and allow residual risk to be reviewed.", "A severity number alone omits exploitability, business impact, compensating controls, and evidence quality."]
    ],
    check: [
      { criterion: "Prioritized the verified, internet-facing, known-exploited critical asset", why: "Multiple aligned signals justify urgent validation, without implying a universal SLA." },
      { criterion: "Flagged the unverified directory-service version as an evidence gap", why: "Uncertainty on a critical identity asset should trigger verification rather than a low-risk assumption." },
      { criterion: "Included an owner, evidence check, and time-bounded next step", why: "A useful triage order is actionable and reviewable." }
    ]
  },
  {
    file: "junior_handover_timeline.csv",
    level: "Junior",
    kind: "log",
    title: "Incident handover: facts, gaps, and next action",
    goal: "Write a concise L1-to-L2 handover that labels confirmed evidence, uncertainty, and telemetry limits.",
    steps: [
      "Split every timeline item into confirmed, unverified, limited, or open evidence.",
      "Write a one-sentence current assessment without claiming incident scope is known.",
      "List the next owner, the evidence to collect, and the impact of the delayed identity feed."
    ],
    qa: [
      ["What is confirmed so far?", "An unsigned file was created in a user Temp directory, and a proxy connection to 203.0.113.66:443 occurred; attribution of that connection to a process is pending.", "The EDR and proxy lines are confirmed observations, while process attribution is explicitly pending.", "Do not merge the two records into a single process chain until the attribution is validated."],
      ["What is not yet confirmed?", "The user reports opening a spreadsheet, but that report is unverified; no privileged sign-in is visible in a delayed identity feed.", "The dataset labels both limitations, so a careful handover preserves them.", "Missing or delayed telemetry must not be presented as proof that no identity activity occurred."],
      ["What is a strong next action for L2?", "Preserve the file/hash and endpoint timeline, validate process-to-network attribution, obtain the user context through approved channels, and re-check identity events when the feed catches up.", "This sequence closes evidence gaps while maintaining a clear handoff and avoids premature closure.", "Do not declare impact, scope, or containment complete from this limited excerpt."]
    ],
    check: [
      { criterion: "Separated confirmed observations from unverified or delayed evidence", why: "A handover is reliable only when uncertainty and telemetry freshness are explicit." },
      { criterion: "Avoided connecting the file and proxy event without attribution evidence", why: "Correlation by proximity is a lead, not a proven process relationship." },
      { criterion: "Named concrete evidence and ownership for the next step", why: "A good handover lets the next analyst act without guessing what remains open." }
    ]
  },
  {
    file: "network_proxy_access.csv",
    size: 2095,
    sha256: "153cdfb1bb5133bd9cff0bce98af2d5320d598d36eb6105803f68e164c1ceb43",
    level: "Junior",
    kind: "log",
    title: "Forward proxy review: allowed, blocked, and encrypted",
    goal: "Use proxy fields and change scope to distinguish an approved updater from an unexplained workstation flow.",
    steps: [
      "Group requests by client, user, host, action and time; keep CONNECT records distinct from URL requests.",
      "Compare the approved updater's cadence and change ID with the workstation's unknown-destination traffic.",
      "State what byte counts and HTTPS metadata show, and what encrypted payloads cannot establish."
    ],
    qa: [
      ["Which activity matches the approved change?", "10.20.4.22 using svc-updater to updates.example with CHG-4812.", "Host, service identity, destination and change record align in the sample.", "Do not extend this exception to another client or destination."],
      ["Which workstation needs follow-up?", "10.20.4.18 / m.salah has repeated allowed requests to sync-gw.example and matching TXT lookups.", "Repeated activity to an unclassified destination is a scoped lead when correlated with DNS.", "Allowed traffic and repeated timing do not prove malicious intent or data transfer."],
      ["Can the proxy log prove what was inside the HTTPS POST?", "No. It records destination, action and byte counts, but not the encrypted body.", "The file explicitly notes that content and URL details are not visible to this sensor.", "Do not report a specific document or data type without endpoint or authorized content evidence."]
    ],
    check: [
      { criterion: "Scoped the change exception to the exact host and service", why: "A valid exception for one asset does not authorize similar traffic elsewhere." },
      { criterion: "Correlated proxy and DNS observations by client and time", why: "Cross-source agreement strengthens a lead but does not prove intent." },
      { criterion: "Documented encrypted-content and attribution limitations", why: "Proxy metadata cannot identify payload contents or a person by itself." }
    ]
  },
  {
    file: "network_ids_alerts.jsonl",
    size: 2219,
    sha256: "a643de5fe22146fa987711388c250298d9cc07665f344c6745ddf96097a7d93b",
    level: "Junior",
    kind: "log",
    title: "IDS versus IPS: read the action, not just the signature",
    goal: "Interpret synthetic IDS/IPS events, distinguish observation from prevention, and validate scoped exceptions.",
    steps: [
      "Group alert rows by source, destination, flow ID, sensor mode and action.",
      "Separate passive IDS alerts from the inline IPS flow record.",
      "Compare the approved update record with the management event on a different host."
    ],
    qa: [
      ["Did edge-ids-01 block the repeated TXT traffic?", "No. It is in IDS mode and its action is allowed.", "The mode and action fields explicitly describe observation without prevention.", "A signature match does not mean the payload was blocked."],
      ["Which event has approved maintenance context?", "The 10.20.4.22 flow to 192.0.2.40; the note ties it to CHG-4812.", "Host and destination match the stated change context.", "Do not apply the approval to 10.20.4.25 or 10.20.4.18."],
      ["What should happen to the alert on 10.20.4.25?", "Validate its owner, destination and change scope; CHG-4812 currently references another host.", "The event is a separate host and its exception is not proven.", "Do not suppress the alert merely because another device has a similar scheduled change."]
    ],
    check: [
      { criterion: "Distinguished IDS observation from IPS prevention", why: "Sensor placement and action determine whether traffic could have been blocked." },
      { criterion: "Used flow and host context to correlate related records", why: "Matching on signature text alone can merge unrelated events." },
      { criterion: "Kept exceptions scoped to the documented host and change", why: "Broad allowlisting can hide out-of-scope activity." }
    ]
  },
  {
    file: "identity_ad_events.csv",
    size: 1436,
    sha256: "f085eb76435d39fc21ff7641ac6333f2b8e0b99a85d429fbe58e7c18f3154002",
    level: "Junior",
    kind: "log",
    title: "Active Directory timeline: account, host, and group change",
    goal: "Build a domain-authentication timeline and distinguish a minor sign-in pattern from a privileged-change investigation.",
    steps: [
      "Sort by UTC time and group by computer, actor, target and source address.",
      "Compare m.salah's failures and success with svc-report's group change and later sign-in.",
      "Check the change-ticket scope and record that endpoint audit data is delayed."
    ],
    qa: [
      ["Which sequence may be an ordinary user correction?", "m.salah has two failures followed by a same-host success from 10.20.4.18.", "The account, source and short interval are consistent in this sample; validation is still appropriate.", "Do not call two events a password spray or infer compromise from a success alone."],
      ["Which event requires owner and authorization validation?", "admin.ops added svc-report to a privileged group, followed by a sign-in and 4672 record.", "The membership change and later privileged token are confirmed records; the extract has no matching ticket.", "4672 or group membership alone does not prove malicious use."],
      ["Does the final svc-backup change validate the svc-report event?", "No. CHG-4881 covers svc-backup; it does not cover svc-report.", "The target identity differs even though the actor and general operation are similar.", "Never treat a nearby ticket as approval for a different account."]
    ],
    check: [
      { criterion: "Kept each timeline grouped by account and computer", why: "Events from different identities or domain controllers should not be combined without evidence." },
      { criterion: "Identified the privileged change and follow-on evidence", why: "A change plus later authentication merits validation, while still not proving abuse." },
      { criterion: "Checked ticket target and noted delayed telemetry", why: "Approval scope and data freshness affect a defensible conclusion." }
    ]
  },
  {
    file: "network_defense_capstone.csv",
    size: 2524,
    sha256: "98315c4d3afac032b07cf152afdd52508b85015461ee94ab987d24f7be5694a5",
    level: "Senior",
    kind: "log",
    title: "Network-defense capstone: DNS, proxy, IDS, identity and endpoint",
    goal: "Write an evidence-based escalation from correlated telemetry without claiming encrypted content or impact that the logs do not prove.",
    steps: [
      "Build a UTC timeline for WS-HR-18 and keep the approved updater on WS-UPD-02 separate.",
      "Join DNS, proxy and IDS records by host, destination and time; note which sensors are passive and which data is delayed.",
      "Assess the partial EDR record, record the user's unverified denial, and state what would be required to confirm impact.",
      "Write an L1-to-L2 handoff with severity rationale, evidence IDs, safe next checks, owners and an update time."
    ],
    qa: [
      ["What is confirmed for WS-HR-18?", "Repeated TXT queries to sync-gw.example, allowed TLS/proxy activity to 203.0.113.44, and a partial EDR network event labelled browser.exe.", "DNS, proxy, IDS and EDR records agree on a host and time window, but not on payload contents or process ancestry.", "Do not report confirmed exfiltration, malware execution or a verified user identity from these records alone."],
      ["Does CHG-4812 explain the WS-HR-18 traffic?", "No. It covers the updater on WS-UPD-02; the similar management activity on WS-MGMT-25 is explicitly out of scope.", "The asset identity and change scope do not match the workstation under review.", "A familiar destination or nearby ticket is not sufficient approval evidence."],
      ["What does the delayed resolver feed mean?", "There is a three-minute audit gap; absence of resolver events in that interval is inconclusive.", "The source explicitly reports delayed coverage.", "Do not treat missing or delayed records as proof that no activity occurred or that logs were tampered with."],
      ["What is the defensible disposition?", "Escalate as suspicious network activity for scoped validation; preserve records and investigate process, destination ownership and user context.", "Multiple independent signals and an unexplained destination justify escalation, while the evidence remains incomplete.", "Use targeted, authorized controls; do not make a broad block or claim confirmed data loss from this extract."]
    ],
    check: [
      { criterion: "Correlated evidence by host, destination, flow and UTC time", why: "A defensible timeline uses stable identifiers and keeps unrelated approved traffic separate." },
      { criterion: "Separated observed network activity from unproven payload and impact", why: "Encrypted traffic and partial endpoint telemetry limit the conclusion." },
      { criterion: "Recorded change scope, delayed coverage and identity uncertainty", why: "Exceptions and gaps must be explicit, not silently assumed away." },
      { criterion: "Proposed scoped follow-up with evidence IDs, owner and checkpoint", why: "A senior handoff is actionable, proportionate and reviewable." }
    ]
  }
]);
