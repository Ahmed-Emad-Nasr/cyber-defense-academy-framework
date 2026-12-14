window.LABS_MANIFEST = (window.LABS_MANIFEST || []).concat([
  {
    file: "advanced_dns_txt_anomaly.pcap",
    level: "Senior",
    kind: "pcap",
    title: "Periodic TXT lookups: anomaly or proof?",
    goal: "Use DNS query type, label shape, host baseline, and timing to state a defensible assessment.",
    steps: ["Filter DNS TXT questions and group by client and parent domain.", "Compare the repeated query interval and label shape against other clients.", "State what is observed, what is only a hypothesis, and which endpoint or resolver evidence would confirm scope."],
    qa: [["Which client is the outlier?", "10.20.4.18."], ["What pattern should be escalated?", "Repeated TXT queries with long high-entropy labels under sync-gw.example, at roughly 30-second intervals."], ["Does this capture prove data exfiltration?", "No. It establishes query behavior, not payload contents, intent, or successful data transfer. Correlate with endpoint process and egress evidence."]],
    detect: "A defensible analytic can combine per-client TXT volume, label-length or entropy outliers, and time-window baselines. Tune against approved DNS tooling and validate with labeled benign traffic."
  },
  {
    file: "advanced_periodic_https.pcap",
    level: "Mid",
    kind: "pcap",
    title: "Periodic HTTPS sessions with a scheduled inventory decoy",
    goal: "Compare recurring traffic from two hosts and avoid treating cadence alone as malicious.",
    steps: ["Scenario note: 10.20.7.22 is an approved training updater with 192.0.2.77 in its scheduled window.", "Use Conversations and packet timestamps to group sessions by internal host and destination.", "Compare interval consistency with the supplied maintenance context; state what still needs endpoint validation."],
    qa: [["Which host has the recurring session?", "10.20.7.18 connects to 203.0.113.44 about every 60 seconds."], ["Why is the 10.20.7.22 traffic a useful decoy?", "The scenario note establishes its destination and scheduled window as approved. Its irregular traffic should not be grouped with the steady pattern."], ["Does a periodic connection prove command and control?", "No. It is a hunting lead; validate process lineage, destination ownership, and change context."]],
    detect: "Baseline periodicity by host and destination, then enrich with process identity, asset role, change records, and destination context. Do not alert on cadence alone."
  },
  {
    file: "advanced_network_scan.pcap",
    level: "Junior",
    kind: "pcap",
    title: "Internal connection attempts: scanner or service fault?",
    goal: "Count distinct destinations and distinguish failed attempts from established sessions.",
    steps: ["Filter TCP SYN packets without ACK and group by source and destination.", "Compare the scan window with the fictional maintenance note in the question set.", "Report attempted connections separately from completed handshakes."],
    qa: [["Which source generated the connection attempts?", "10.20.2.9."], ["How many destinations were attempted?", "24 documentation-range destinations."], ["Does the trace establish lateral movement?", "No. It shows connection attempts; it does not prove successful access or an unauthorized actor."]],
    detect: "Use distinct destination counts, ports, connection outcomes, approved scanner ownership, and maintenance windows as separate analytic features."
  },
  {
    file: "advanced_identity_timeline.log",
    level: "Senior",
    kind: "log",
    title: "Identity audit delay and an unrecognized mailbox rule",
    goal: "Build a time-ordered assessment while explicitly accounting for stale telemetry.",
    steps: ["Sort by UTC timestamp and group actions by account and session ID.", "Separate the confirmed rule creation from the delayed download audit.", "Recommend targeted containment, evidence preservation, and an update that does not overstate impact."],
    qa: [["What is confirmed?", "A new-device passkey sign-in was followed by an inbox forwarding rule; the user denies both."], ["Can the analyst conclude that no data was accessed?", "No. The audit feed is delayed, so the absence of a download event is not conclusive."], ["What should the first response include?", "Revoke the affected session through the approved process, remove the rule, preserve identity/mailbox logs, and investigate when telemetry catches up."]],
    detect: "Correlate unusual sign-in context with mailbox-rule creation within a bounded time window; monitor the event source's freshness and avoid treating delayed data as a clean result."
  },
  {
    file: "advanced_dns_timeline.log",
    level: "Junior",
    kind: "log",
    title: "DNS resolver records: establish the baseline",
    goal: "Summarize TXT-query volume and distinguish a client anomaly from normal lookup traffic.",
    steps: ["Group records by client and query type; compare the first and last timestamps.", "Inspect the parent domain and repeated label shape without assuming the queried content.", "Document which endpoint, resolver, and egress records would be needed to confirm impact."],
    qa: [["How many repeated TXT lookups appear for 10.20.4.18?", "28 queries between 10:00Z and 10:13:30Z."], ["What is a useful normal comparison?", "Three ordinary A/AAAA lookups from other clients to portal.example, updates.example, and calendar.example."], ["What can you conclude from NOERROR?", "Only that the resolver returned a successful response; it does not prove the activity was benign or that data was transferred."]],
    detect: "Use short-window query type counts, per-client baselines, repeated label structure, and resolver data freshness; validate against approved telemetry."
  },
  {
    file: "advanced_asset_inventory.csv",
    level: "Mid",
    kind: "log",
    title: "Vulnerability triage across six unlike assets",
    goal: "Prioritize by evidence, exposure, known exploitation, business criticality, and compensating controls—not CVSS alone.",
    steps: ["Sort the inventory by exposure, then identify known-exploited findings.", "Validate the exact version and ask each owner about service dependencies and mitigation evidence.", "Write a time-bounded remediation order and identify which risk decisions require an accountable owner."],
    qa: [["Which finding deserves immediate owner validation?", "APP-PAY-01: internet-facing, critical service, CVSS 9.8, known-exploited flag, and verified version."], ["Should WS-QA-04 automatically be first because its CVSS is 9.8?", "No. Verify its isolation and scope; exposure and criticality affect urgency, though the finding still needs an owner and disposition."], ["What must a temporary exception include?", "Residual risk, compensating controls, accountable approver, expiry/review date, remediation milestone, and verification evidence."]],
    detect: "This is a manual prioritization exercise only; it performs no network scan or external advisory lookup."
  },
  {
    file: "advanced_change_audit.log",
    level: "Junior",
    kind: "log",
    title: "A signed service change with one evidence gap",
    goal: "Use approved change scope without assuming every matching event is benign.",
    steps: ["Correlate the host, service, user, and time with the change record.", "Check whether the process signer, service parameters, and follow-up activity match the approved scope.", "Explain why the missing hash should be documented without declaring compromise."],
    qa: [["What supports an approved-maintenance hypothesis?", "The service, host, user, and timing align with CHG-4812, and no child process or external connection is observed."], ["What remains to verify?", "The binary hash and service parameters are not attached to the change record."], ["Is the activity conclusively benign?", "Not yet. The evidence supports likely approved work but requires owner/hash verification before closure."]],
    detect: "Correlate service-installation events with a change ID, exact host scope, signed binary identity, and approved window. Leave out-of-scope events visible."
  },
  {
    file: "advanced_sysmon_process_chain.csv",
    level: "Senior",
    kind: "log",
    title: "Office child process with a second-stage decoy",
    goal: "Correlate process ancestry, network activity, and a benign scheduled inventory process.",
    steps: ["Group events by ProcessGuid and order them by UtcTime.", "Compare the unsigned temporary child with the signed updater activity.", "Write a scoped conclusion and name the endpoint evidence still required."],
    qa: [["Which process chain needs investigation?", "WINWORD.EXE started the unsigned doc_preview.exe, which made DNS and network events."], ["Which event is a useful benign comparison?", "The signed inventory.exe process launched by services.exe with its documented daily argument."], ["Does the network connection prove compromise?", "No. It is an indicator to investigate; collect the original attachment, endpoint timeline, and destination context before concluding."]],
    detect: "Correlate office-productivity parents spawning unsigned executables from user-writable paths with subsequent DNS or network events. Exclude approved signed inventory processes using a reviewed allowlist."
  },
  {
    file: "advanced_identity_auth.csv",
    level: "Mid",
    kind: "log",
    title: "Denied MFA prompts followed by a legacy sign-in",
    goal: "Separate confirmed identity events from conclusions blocked by delayed audit data.",
    steps: ["Build one timeline for the user and a separate baseline for the expected device.", "Correlate the denied prompts, legacy sign-in, consent grant, mailbox rule, and item reads.", "Recommend scoped containment and state what the delayed feed prevents you from concluding."],
    qa: [["What is confirmed after the denied prompts?", "A legacy-client sign-in, delegated mail permission grant, forwarding-rule creation, and 42 item reads."], ["Which event should prevent an immediate clean closure?", "The mailbox audit feed is delayed by 11 minutes, so the complete access scope is not yet visible."], ["What is a proportionate first response?", "Escalate, revoke the affected sessions and consent through approved procedures, preserve the audit trail, and verify with the user through a trusted channel."]],
    detect: "Alert on denied MFA prompts followed by a successful legacy-client sign-in and new mailbox consent or forwarding activity. Track source freshness and do not infer no access from missing delayed events."
  },
  {
    file: "advanced_cloud_audit.jsonl",
    level: "Senior",
    kind: "log",
    title: "Restricted object storage with one anonymous read",
    goal: "Distinguish exposure, confirmed access, and uncertain audit coverage.",
    steps: ["Sort events by UTC time and identify the policy exposure window.", "Separate the confirmed object read from the delayed audit interval.", "Recommend containment, preservation, scope validation, and owner-led impact decisions."],
    qa: [["What is confirmed?", "Public access was enabled on a restricted bucket and one anonymous object read was recorded."], ["What changed after the emergency ticket?", "Public access was blocked and the later anonymous read was denied."], ["Can the team state the complete exposure scope?", "No. The audit feed has a gap from 13:15 to 13:19 UTC that must be reconciled."]],
    detect: "Correlate public-access policy changes on restricted storage with anonymous object reads. Preserve policy history and audit freshness metadata; do not equate encryption at rest with access control."
  },
  {
    file: "advanced_mail_trace.csv",
    level: "Junior",
    kind: "log",
    title: "Phishing message delivery and mailbox follow-up",
    goal: "Construct a user-impact timeline from mail gateway, URL, and identity records.",
    steps: ["Group rows by MessageId and recipient, retaining the gateway action for each copy.", "Correlate the click and credential-form event with the later mailbox rule.", "Identify users to notify and distinguish blocked mail from confirmed interaction."],
    qa: [["Which user has confirmed interaction?", "m.salah visited the rewritten URL and submitted a credential form."], ["Which recipient was protected by the gateway?", "l.hassan's copy was quarantined; there is no user interaction recorded."], ["What follow-up is important?", "Correlate the mailbox rule with identity logs, revoke affected sessions through approved procedures, and search for the same message and URL across recipients."]],
    detect: "Join message delivery, URL-rewrite, click, and post-click identity events by recipient and time. Keep quarantined messages separate from delivered-and-clicked copies."
  },
  {
    file: "advanced_proxy_dns.log",
    level: "Mid",
    kind: "log",
    title: "Correlate repeated DNS TXT queries with egress",
    goal: "Use timing and a host baseline without claiming that a DNS pattern proves transfer.",
    steps: ["Group DNS records by client and parent domain, then compare the interval.", "Correlate the proxy connection by host and time; compare other clients.", "State the evidence gap between a query, a connection, and confirmed data movement."],
    qa: [["Which client is the outlier?", "WS-ENG-14 (10.20.4.74) repeatedly queries sync-gw.example for TXT records."], ["What egress event is nearby?", "A connection to 203.0.113.74:443 at 10:04Z with 1,900 bytes outbound."], ["Does this prove data exfiltration?", "No. It is a correlated lead; endpoint process evidence, destination ownership, and fuller flow records are still needed."]],
    detect: "Combine per-client TXT volume and interval deviation with temporally close outbound connections. Validate against resolver health and approved synchronization tools."
  },
  {
    file: "advanced_dfir_chain.csv",
    level: "Senior",
    kind: "log",
    title: "Evidence handoff with one missing custodian signature",
    goal: "Assess chain-of-custody confidence without treating a documentation gap as proof of tampering.",
    steps: ["Trace each item from collection through transfer and review.", "Compare source and destination hashes wherever recorded.", "Write a defensible limitation and propose corrective documentation."],
    qa: [["Which item has a recorded hash match?", "The APP-07 system log has matching source and destination hashes."], ["What is the documentation gap?", "The receiving custodian signature is missing on the APP-07 handoff."], ["Does the gap establish evidence alteration?", "No. It reduces assurance and must be documented; preserve the current records and reconcile custody with both operators."]],
    detect: "A case-quality check can flag transfers lacking receiving custodian, timestamp, or hash fields. Treat the result as a process exception, not an automatic compromise verdict."
  },
  {
    file: "advanced_linux_auth.log",
    level: "Mid",
    kind: "log",
    title: "SSH success after failures and a new service account",
    goal: "Correlate authentication, privilege use, and persistence indicators while retaining the approved-admin decoy.",
    steps: ["Group failed and successful SSH events by source and account.", "Review sudo commands and account creation after the unfamiliar source succeeds.", "Compare the separate admin restart from the internal management host."],
    qa: [["Which sequence needs escalation?", "A public documentation-range source logs in as deploy, creates svc-monitor, and enables its service."], ["Which activity is a useful benign comparison?", "admin restarts app.service from the internal management host."], ["What should the analyst avoid?", "Do not disable every account or service blindly; preserve logs, validate ownership, and scope the new account and its activity."]],
    detect: "Correlate SSH authentication from an unfamiliar source with account creation and service enablement. Separate the internal admin's expected maintenance from the external-source sequence."
  },
  {
    file: "advanced_vulnerability_queue.csv",
    level: "Senior",
    kind: "log",
    title: "Prioritize a vulnerability queue with competing context",
    goal: "Rank work using exposure, exploitation evidence, asset criticality, and verified mitigations rather than severity alone.",
    steps: ["Identify internet-facing assets with known exploitation indicators.", "Check the freshness and evidence behind compensating controls.", "Provide a time-bounded order, owner, and exception criteria."],
    qa: [["Which assets deserve immediate owner validation?", "API-GW-01 and VPN-EDGE-01 are internet-facing and marked known-exploited; validate current versions and mitigations first."], ["Should WS-QA-04 automatically rank first due to severity?", "Not automatically: it is marked isolated, but the isolation evidence and finding scope still need verification."], ["What makes an exception actionable?", "An accountable approver, residual risk, compensating controls, expiry, remediation milestone, and verification evidence."]],
    detect: "This is a manual prioritization dataset only; it performs no vulnerability scan or external advisory lookup."
  },
  {
    file: "advanced_backup_recovery.log",
    level: "Senior",
    kind: "log",
    title: "Recovery paused when endpoint telemetry goes missing",
    goal: "Make a safe recovery decision using backup integrity, evidence preservation, and business validation.",
    steps: ["Order backup, restore, integrity, and EDR events.", "Identify why the first restore was paused and what was later verified.", "State the criteria still required before declaring service recovery."],
    qa: [["Why was the first restore paused?", "An integrity mismatch was followed by a missing EDR heartbeat on APP-07."], ["What was later established?", "A clean snapshot was verified and an isolated restore test began."], ["Can the incident lead declare recovery complete?", "No. Business checks are still pending and monitoring is required."]],
    detect: "Alert on a restore-integrity mismatch or missing endpoint telemetry during recovery. Require a verified snapshot, isolated validation, business-owner checks, and monitored return to service."
  }
]);
