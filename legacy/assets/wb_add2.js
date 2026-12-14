(function () {
  const D = (id, label, good, by, why, impact) => ({ id, label, cost: 3, good, by, why, impact: impact || 0 });
  window.WB.scenarios.push(
    {
      id: "S4", title: "L2 cloud identity: consent followed by mailbox access", level: "L2", mins: 90,
      brief: "A familiar account has an unfamiliar application grant and a short burst of mailbox reads. Establish what is confirmed, contain proportionately, and communicate the audit gap.",
      sla: [["Escalate the identity incident", 20], ["Confirm session and consent containment", 35]],
      alerts: [
        { id: "C1", at: 0, sev: "HIGH", title: "Repeated MFA denials for l.hassan", src: "Identity", text: "Three denied prompts from an unfamiliar device; user has not confirmed the activity." },
        { id: "C2", at: 5, sev: "HIGH", title: "Legacy-client sign-in succeeded", src: "Identity", text: "Conditional access was not applied to the session." },
        { id: "C3", at: 10, sev: "HIGH", title: "New delegated mail permission", src: "Cloud audit", text: "Application APP-TRAIN-44 received Mail.Read consent." },
        { id: "C4", at: 15, sev: "MEDIUM", title: "Mailbox forwarding rule created", src: "Mail audit", text: "Rule forwards selected messages to archive-review@outside.example." },
        { id: "C5", at: 20, sev: "MEDIUM", title: "Mailbox audit ingestion delayed", src: "Telemetry health", text: "The audit feed is 11 minutes behind; current item-read scope may be incomplete." },
        { id: "C6", at: 25, sev: "INFO", title: "Expected mobile sign-in", src: "Identity", text: "A separate managed phone session from the office region matches the user's baseline.", unless: "broad" },
        { id: "C7", at: 35, sev: "HIGH", title: "Forty-two mailbox items read", src: "Mail audit", text: "Reads are associated with APP-TRAIN-44; no export event is confirmed." }
      ],
      decisions: [
        D("escalate", "Escalate to the incident lead and identity owner", 1, 20, "The denied prompts, legacy session, new consent, and mailbox rule form a correlated sequence."),
        D("revoke", "Revoke the affected session and application consent through the approved process", 1, 35, "This scopes containment to the suspicious identity and grant."),
        D("preserve", "Preserve identity, consent, mailbox, and audit-health records", 1, 30, "The timeline and feed delay are material evidence."),
        D("scope", "Identify affected items and users after the audit feed catches up", 1, 60, "The current record does not establish full access scope."),
        D("broad", "Disable every third-party application in the tenant immediately", 0, null, "A tenant-wide action is disproportionate without scope and can disrupt unrelated services."),
        D("close", "Close the alert because no export event is visible", 0, null, "A delayed audit feed cannot support a clean closure.")
      ],
      questions: [
        ["What is confirmed?", "A legacy-client sign-in, a delegated mail permission, a forwarding rule, and 42 item reads."],
        ["What remains unknown?", "The full mailbox access window and whether any other items or recipients were affected; audit ingestion is delayed."],
        ["Why should the response be scoped?", "The available evidence implicates one session and application grant; broad tenant changes could create unnecessary business impact."]
      ],
      notify: { ask: "Should the team declare data exfiltration now?", opts: ["Yes, the item reads prove export", "No; preserve evidence and determine scope before making that claim", "No incident exists because MFA was used"], ok: 1 },
      chat: [],
      model: ["+0 min: correlate the denied prompts with the user's report and device baseline.", "+10 min: the legacy sign-in and new consent make this an identity incident; escalate.", "+15 min: preserve the rule and application details before revoking the affected grant.", "+25 min: report the audit delay as a visibility limitation, not as evidence of no access.", "+35 min: confirm scoped containment, then reassess access when telemetry catches up."]
    },
    {
      id: "S5", title: "L3 recovery gate: integrity mismatch before service restore", level: "L3", mins: 120,
      brief: "A recovered application has an integrity warning and an endpoint telemetry gap. Balance service restoration against evidence preservation and business recovery requirements.",
      sla: [["Pause unverified restoration", 15], ["Agree recovery validation criteria", 45]],
      alerts: [
        { id: "R1", at: 0, sev: "HIGH", title: "Restore validation reports integrity mismatch", src: "Backup", text: "The first isolated test differs from the documented baseline." },
        { id: "R2", at: 5, sev: "HIGH", title: "EDR heartbeat missing on APP-07", src: "EDR", text: "Last central heartbeat predates the restore window." },
        { id: "R3", at: 10, sev: "MEDIUM", title: "Business owner requests immediate cutover", src: "Service desk", text: "Payroll processing begins in 45 minutes; fallback procedure is available." },
        { id: "R4", at: 15, sev: "INFO", title: "Immutable snapshot available", src: "Backup", text: "Snapshot from the previous day is retained and has a recorded verification hash." },
        { id: "R5", at: 25, sev: "MEDIUM", title: "Evidence handoff missing a receiving signature", src: "Case management", text: "The system log hash is recorded; custodian acknowledgment is absent." },
        { id: "R6", at: 35, sev: "INFO", title: "Isolated restore test passes service startup", src: "IT operations", text: "Business data reconciliation and endpoint monitoring checks are still pending." }
      ],
      decisions: [
        D("pause", "Pause cutover until integrity and monitoring checks pass", 1, 15, "A restore is not complete merely because the service starts."),
        D("fallback", "Activate the documented payroll fallback with the business owner", 1, 30, "This buys time for safe recovery without an unverified production cutover."),
        D("preserve", "Preserve the central logs, snapshot metadata, and handoff record", 1, 30, "Records may be needed to explain the gap and validate the recovery."),
        D("verify", "Require data reconciliation, EDR health, and owner sign-off before cutover", 1, 45, "These checks cover technical integrity and business acceptance."),
        D("force", "Cut over immediately because the application starts", 0, null, "Startup alone does not establish data integrity or endpoint visibility."),
        D("wipe", "Delete the original evidence to free storage", 0, null, "Do not destroy potentially relevant evidence; use approved retention and preservation procedures.")
      ],
      questions: [
        ["What prevents a recovery declaration?", "The integrity mismatch, missing endpoint telemetry, and incomplete business data checks."],
        ["What can proceed while validation continues?", "The documented business fallback and an isolated restore test using a verified snapshot."],
        ["Does the handoff gap prove evidence tampering?", "No. It is a chain-of-custody limitation to document and reconcile."]
      ],
      notify: { ask: "The service starts in isolation. Is it ready for production?", opts: ["Yes, startup is enough", "No; complete integrity, monitoring, and business-owner checks", "Only after deleting the old logs"], ok: 1 },
      chat: [],
      model: ["+0 min: pause production cutover and preserve the integrity warning.", "+5 min: confirm EDR visibility and identify the last known-good snapshot.", "+10 min: invoke the approved fallback with the business owner.", "+25 min: reconcile the evidence handoff and validate the isolated restore.", "+35 min: cut over only after data, security telemetry, and business acceptance pass."]
    }
  );
  window.WB.tabletops = [
    {
      id: "vendor-outage", title: "Tabletop: Critical vendor outage and data integrity", roles: "Incident lead · Service owner · Vendor manager · IT operations · Legal · Communications",
      injects: [
        ["T+0 · 08:10", "The payroll provider reports a regional outage. Internal exports are present, but the latest file timestamp is older than expected.", "Who declares the incident and what facts must be verified before using the export?", "The incident lead opens a coordinated response, validates source time and integrity with the service owner, and records the recovery-point uncertainty."],
        ["T+15 · 08:25", "The vendor says service may return in two hours but cannot yet provide an incident scope.", "What should the vendor manager request, and what should not be assumed?", "Request status, affected services, data integrity, logging preservation, and next update time. Do not equate an outage with a confirmed breach."],
        ["T+30 · 08:40", "Finance finds 17 records that differ between the internal export and the last reconciled report.", "Who owns the reconciliation and what evidence is retained?", "Finance and the service owner compare authoritative records, preserve both versions and hashes, and avoid overwriting the only known-good copy."],
        ["T+50 · 09:00", "A customer asks whether account details were exposed; the vendor has not confirmed unauthorized access.", "Who approves external language and what can be said now?", "Communications and Legal coordinate an approved factual holding statement: outage and investigation are confirmed; exposure is not established."],
        ["T+90 · 09:40", "The vendor restores access, but its latest status notes a delayed audit feed.", "What are the exit criteria before normal processing resumes?", "Verify integrity and reconciliation, assess the audit gap, obtain service-owner acceptance, monitor the first transactions, and document residual risk."]
      ]
    },
    {
      id: "cloud-exposure", title: "Tabletop: Restricted cloud data exposure", roles: "Incident lead · Cloud engineer · Data owner · Privacy · Legal · Communications",
      injects: [
        ["T+0 · 14:02", "Monitoring reports a public-read policy on a restricted training export bucket.", "Who owns containment and which evidence should be preserved first?", "The incident lead assigns the cloud owner to restore the approved access policy while preserving policy history, object access events, and identity records."],
        ["T+10 · 14:12", "One anonymous object read is confirmed; the access log has a four-minute ingestion gap.", "What is confirmed, and how should the gap be described?", "One object read is confirmed. The gap prevents a complete access count; it is not evidence that no other access occurred."],
        ["T+25 · 14:27", "The data owner says the export includes customer contact fields but no payment data.", "Who determines data classification and notification obligations?", "The data owner and Privacy/Legal assess the actual fields, affected population, contractual duties, and jurisdiction; the SOC does not make a legal determination."],
        ["T+45 · 14:47", "A product manager asks for a public statement before scope is known.", "How should communications handle the request?", "Use an approved holding statement, distinguish exposure from confirmed reads, and name the next update time and decision owner."],
        ["T+75 · 15:17", "Public access is disabled and the audit gap is partially reconciled; two additional reads are under review.", "What must be completed before closure?", "Verify policy enforcement, reconcile reads, preserve evidence, record scope and uncertainty, assign remediation and review guardrails, and obtain owner approval."]
      ]
    }
  ];
})();
