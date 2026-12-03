# Securing Enterprise AI Gateways: Architecture, Egress Controls, SOC Detection, and Incident Response

**AI Security | Security Architecture | Microsoft Sentinel | Defender XDR | Identity & Network Security | December 2026**

> **Scope:** Defensive engineering and authorized testing. This is a standalone field guide to the enterprise AI-gateway pattern and the security operations that surround it. Product names are examples, not endorsements. The sample logs and rules are illustrative and require adaptation to your actual schemas.
>
> *Lineage: the core "AI gateway vs. AI security gateway" model was popularized in a Chinese-language explainer on 大模型网关 by 计算机大白 ("Computer Dabai"). This guide re-frames it for defenders and adds a threat model, SOC detection content, and incident-response procedures.*

```mermaid
flowchart LR
    S1["1 · Threat<br/>model"] --> S2["2 · Architecture<br/>& enforcement points"]
    S2 --> S3["3 · AI gateway<br/>(access/cost/audit)"]
    S3 --> S4["4 · AI security<br/>policies"]
    S4 --> S5["5 · Tool &<br/>RAG authz"]
    S5 --> S6["6 · SOC<br/>visibility"]
    S6 --> S7["7 · Incident<br/>response"]
    S7 --> S8["8 · 90-day<br/>plan"]
```

## Executive Summary

An **AI gateway** provides a governed path between applications and approved model providers. Typical functions include authentication, routing, API-key management, quotas, token/cost metering, and audit metadata. An **AI security gateway**, sometimes called an LLM firewall or guardrail layer, adds policies for sensitive information, prompt injection, and unsafe outputs. These are **functional categories**, not necessarily two separate appliances. Their capabilities often run in the same proxy or application middleware.

Unlike a traditional perimeter firewall, no single gateway captures all AI risk. Employees can use direct browser-based AI services; applications can bypass the proxy through SDKs; and AI agents can invoke external tools or retrieve sensitive material through paths invisible in ordinary model-request logs. The goal is **defense in depth with measurable coverage**: identity-aware access, least-privilege data retrieval, controlled model routes, tool authorization, egress restrictions, privacy-conscious telemetry, and incident response.

## 1. Threat Model: What Are We Protecting?

```mermaid
flowchart TB
    subgraph Untrusted["Untrusted / semi-trusted"]
        U1["Users (incl. shadow AI)"]
        U2["Retrieved content & tool output"]
        U3["External model providers"]
    end
    subgraph Enforce["Enforcement points (defense in depth)"]
        E1["Identity-aware access"]
        E2["Egress DLP / redaction"]
        E3["Injection screening"]
        E4["Tool authorization (RBAC)"]
        E5["Network egress policy"]
    end
    subgraph Protect["Protecting"]
        P1["Regulated data & secrets"]
        P2["Enterprise systems & tools"]
        P3["Spend & availability"]
    end
    Untrusted --> Enforce --> Protect
    Enforce --> SIEM["Telemetry → SIEM"]
```

| Risk | Typical failure | Defensive control | SOC evidence |
|---|---|---|---|
| Shadow AI | Staff enter classified information into unapproved SaaS | Approved AI policy, endpoint/browser/SWG discovery, data classification | Approved vs. observed destination, user and device, DLP events |
| Credential sprawl | Provider API keys embedded in code or endpoints | Secret vault, workload identity, short-lived scoped credentials | Key issuance, rotation, failed authentication |
| Data disclosure | Prompt, retrieved context, or tool output exposes secrets or PII | DLP, retrieval ACLs, least privilege, contract/data-handling review | DLP policy results, data-label metadata, access decisions |
| Prompt injection | Untrusted document or tool result attempts to redirect the agent | Untrusted-content isolation, tool-policy enforcement, approvals | Retrieval source, policy decisions, tool call and outcome |
| Unapproved tools/egress | Agent connects to unauthorized destinations | Domain allowlists, egress proxy, NGFW/DNS controls, tool RBAC | Destination, DNS/proxy flow, tool and identity logs |
| Runaway spend/abuse | Compromised key or recursive agent calls | Quotas, token budgets, rate limits and anomaly detection | Calls, tokens, costs, actor and app baseline |
| Provider outage | Failover routes sensitive data to non-approved region | Model allowlist, fail-closed routing, provider governance | Fallback decision, provider and region, policy result |

**Important distinction:** A gateway is not synonymous with a model's safety training. It cannot guarantee that sensitive content is never emitted, that an agent cannot misuse a permitted tool, or that an unmanaged app uses the approved route.

## 2. Architecture: Two Functions, Multiple Enforcement Points

```mermaid
flowchart LR
  U["Users / applications / agents"] --> ID["Enterprise identity / workload RBAC"]
  ID --> APP["Approved AI application"]
  APP --> GW["AI gateway: authentication, routing, quotas, audit"]
  GW --> SEC["AI security policies: DLP, injection screening, output checks"]
  SEC --> LLM["Approved model provider"]
  APP --> TOOL["Tool broker: allowlists, scoped actions, approvals"]
  TOOL --> DATA["RAG / enterprise APIs / repositories"]
  TOOL --> EG["Egress proxy / DNS / NGFW"]
  GW --> SIEM["Microsoft Sentinel / SIEM"]
  SEC --> SIEM
  TOOL --> SIEM
  EG --> SIEM
  EP["Defender XDR endpoint evidence"] --> SIEM
```

**Terminology correction:** The AI gateway is on the **request/response data path**, even if its administrator uses a control plane to configure policies. The security layer also operates in the data path. Describing one entire product as the control plane and the other as the data plane is useful shorthand but technically imprecise.

The diagram is a logical reference, not a claim that all products expose every capability. **Tool broker and retrieval authorization are independent enforcement points**; the model provider path must not be assumed to intercept tool-side network calls. Data access, tool invocation, and outbound network activity need separate policy checks. Direct browser AI traffic and direct model-provider SDK access may bypass the gateway completely.

### Enterprise networking analogy

| Traditional capability | AI-specific equivalent | Caveat |
|---|---|---|
| API gateway / reverse proxy | AI gateway for provider APIs | Only sees requests routed through it |
| SWG / CASB / DLP | Policy for approved and unapproved AI usage | SaaS browser traffic may not traverse the AI gateway |
| NGFW / IDS / DNS policy | Egress restrictions and suspicious-destination monitoring | Encrypted flow metadata rarely reveals prompt meaning |
| IAM / workload identity | Per-app, per-user, and per-agent permissions | Provider keys must still be stored and rotated safely |
| SIEM / SOAR | Joined model, identity, retrieval, tool and network events | Logging contents indiscriminately creates another exposure |

## 3. AI Gateway: Access, Routing, Cost, and Audit

### Identity and key management

Applications authenticate to the gateway with scoped credentials or enterprise-managed identities; provider secrets remain in a secured vault. Avoid sharing a single gateway credential among unrelated services, and do not embed upstream provider keys in source repositories.

In an Entra-based environment, use application registrations or managed identities where the chosen architecture supports them, review service-principal permissions, and constrain which identities may invoke each model, endpoint, or tool. Document credential rotation and emergency revocation.

### Routing and failover

Route models by approved provider, deployment, data classification, residency, capabilities, and cost. **Failover must remain within the same approved policy boundary**; an availability incident should not silently send restricted prompts to a different provider or jurisdiction.

### Cost and abuse signals

Monitor requests, input/output tokens, cache usage (where available), estimated cost, latency, error rate, and quota decisions. Token spikes are *investigation leads*, not proof of compromise: legitimate batch processing can exhibit the same pattern. Establish per-application and per-workload baselines.

### Privacy-preserving logging

Send minimal operational metadata to the SIEM: request ID, timestamp, user or service identity, application, model, provider, tokens, cost, status, policy outcome, and a sanitized trace identifier. **Do not store raw prompts, responses, credentials, attachments, or retrieved documents in general-purpose SIEM logs by default.** Require a separately authorized evidence process for sensitive content during an incident.

```json
{
  "TimeGenerated": "2026-12-03T10:15:00Z",
  "RequestId": "example-req-001",
  "ApplicationId": "support-assistant",
  "ActorId": "pseudonymous-user-17",
  "Model": "approved-model-A",
  "Provider": "approved-provider",
  "InputTokens": 2800,
  "OutputTokens": 340,
  "Decision": "Allow",
  "PolicyTags": ["internal-data"],
  "PromptStored": false
}
```

*The JSON above illustrates the source event, not a guaranteed Log Analytics schema. **Legacy HTTP Data Collector API** custom logs commonly use type suffixes such as `_s` and `_d`. With modern **Data Collection Rule (DCR) / Logs Ingestion API** pipelines, the destination table schema can instead use explicitly configured column names and types. The example queries below assume a custom DCR-backed table named `AIGatewayAudit_CL` with columns `ApplicationId` and `ActorId` (string), `InputTokens` and `OutputTokens` (long), and `Decision` (string), plus `TimeGenerated` (datetime). Create or map that schema first. For an existing legacy table, translate these references to the actual `_s` / `_d` names shown in the workspace schema.*

## 4. AI Security Policies: What They Can and Cannot Prevent

### Outbound sensitive-data inspection

Inspect outgoing prompts and tool-supplied context for policy-defined secrets and regulated information. Depending on the sensitivity label, respond by allow, redact, tokenize, require approval, or block. Pattern-based detection alone misses contextual leakage and can create false positives. Determine whether a service is approved to process the data rather than assuming all external AI processing is forbidden.

### Indirect prompt injection

Untrusted web pages, files, tickets, logs, email, and retrieval results may contain instructions that attempt to cross the **data-to-instruction trust boundary**. The model cannot reliably tell the difference between content it should *read* and content it should *obey*:

```mermaid
flowchart LR
    subgraph Trusted["Trusted (instructions)"]
        SYS["System prompt / developer policy"]
        USR["Authenticated user request"]
    end
    subgraph Data["Untrusted (data — must NOT become instructions)"]
        WEB["Web page"]
        DOC["Document / ticket / log"]
        TOOL["Tool / API output"]
    end
    SYS --> MODEL["Model context window"]
    USR --> MODEL
    WEB --> MODEL
    DOC --> MODEL
    TOOL --> MODEL
    MODEL --> B{"Boundary enforced?<br/>(provenance, isolation,<br/>tool-policy, approvals)"}
    B -->|"Mitigated"| OK["Lower likelihood of<br/>instruction takeover"]
    B -->|"Weak boundary"| BAD["⚠️ Higher risk of<br/>instruction takeover"]
```

Detection models and filters can help, but **no classifier guarantees prevention**. Restrict tool permissions, prevent arbitrary network egress, preserve source/provenance metadata, limit retrieval to the requesting user's authorization scope, and require approval for high-impact actions.

> **This is not theoretical.** Vendors have begun assigning CVEs to prompt-injection flaws in agentic products. **CVE-2026-21520** (Copilot Studio, CVSS 7.5, discovered by Capsule Security and patched 15 January 2026) was an *indirect* prompt injection delivered through a SharePoint form field that overrode system instructions and exfiltrated data through a connected output channel — demonstrating a product-specific trust-boundary and authorization failure. The public disclosure does not prove that any particular standalone AI gateway was deployed or bypassed. Earlier, high-severity cases include **ForcedLeak** (Salesforce Agentforce, September 2025, CVSS 9.4) and **EchoLeak** (M365 Copilot, CVE-2025-32711, CVSS 9.3). The common pattern: an agent with access to private data, exposure to untrusted content, and a path to communicate externally. Reducing data access, untrusted-content exposure, or unauthorized outbound actions can materially reduce the impact, but no single safeguard eliminates all prompt-injection risk.

### Output inspection and streaming

Review generated output for sensitive data or unsafe downstream formats before release or execution. With streaming, inspecting only after the response finishes may be too late:

```mermaid
flowchart TB
    subgraph Late["❌ Inspect only when complete"]
        a1["Model streams tokens"] --> a2["Tokens render live on screen"]
        a2 --> a3["Inspection runs"] --> a4["🙈 Sensitive text already shown"]
    end
    subgraph Buffered["✅ Buffer + incremental inspection"]
        b1["Model streams tokens"] --> b2["Gateway buffers a window"]
        b2 --> b3{"Inspect buffer"}
        b3 -->|"clean"| b4["Release"]
        b3 -->|"sensitive"| b5["⛔ Hold / redact before display"]
    end
    note["Larger buffer = safer output,<br/>higher latency. A real tradeoff."]
    Buffered -.-> note
```

Output inspection is also **not** the same as secure downstream handling: a system must still validate tool arguments, commands, SQL, HTML, and API requests before execution.

### Silent egress and agent tools

The 2026 *Silent Egress* research demonstrated — in a controlled agent testbed — that injected content in automatically retrieved URL previews can induce outbound requests carrying sensitive context while the agent's final answer appears ordinary. Sharding reduces its reported **Leak@1** metric by about 73%; that is a result from a particular experiment, not a universal DLP bypass statistic. Its practical implication is to monitor **tool calls, redirect destinations, per-session egress, and cross-request activity**, not just model responses. [Research](https://arxiv.org/abs/2602.22450)

## 5. Secure Tool Execution and RAG Access

A model may suggest an action, but **the tool broker must decide whether it is authorized**. This remains true when a tool is exposed through MCP, a function-calling interface, or a custom API connector. Enforce a server-side policy based on actor identity, requested action, target resource, context and risk. Never treat an LLM's own claim of user approval as an approval record.

```mermaid
flowchart TB
    REQ["Model proposes a tool action"] --> POL{"Tool broker policy<br/>(server-side)"}
    POL --> C1{"Actor identity &<br/>entitlement?"}
    C1 -->|"fail"| DENY["⛔ Deny + log"]
    C1 -->|"pass"| C2{"Action risk?"}
    C2 -->|"low (read, scoped)"| EXEC["Execute with<br/>least privilege"]
    C2 -->|"high (change, send,<br/>quarantine)"| APP["👤 Human approval or<br/>preapproved playbook"]
    APP --> EXEC
    EXEC --> AUD["Audit: identity, action,<br/>target, outcome"]
    DENY --> AUD
```

| Action | Suggested policy | Evidence |
|---|---|---|
| Read approved knowledge-base page | User-scoped access check | Identity, document ID, ACL outcome |
| Read restricted document | Explicit entitlement; deny by default | Sensitivity label, decision and owner |
| Query SIEM for investigation | Read-only role, workspace scope, query limits | Request ID, executed query metadata, analyst identity |
| Quarantine endpoint | Human approval or preapproved incident playbook | Ticket, approver, target, action result |
| Change NGFW policy / disable identity | High-risk change workflow and rollback | Change ID, peer review, before/after status |
| Send email or transmit data externally | Recipient/domain validation and data-label policy | Destination, classification, approval and audit record |

RAG pipelines must enforce document-level authorization **before retrieval**, not rely on the model to omit records after they have entered its context. Treat externally retrieved text as untrusted input. Apply the same principles to MCP or other agent-tool integrations.

## 6. SOC Visibility: Microsoft Sentinel, Defender XDR, and Network Telemetry

| Telemetry source | Useful information | Limitation |
|---|---|---|
| Gateway audit events | Actor, model, tokens, policy decision, errors | Misses direct-to-provider and separate tool calls |
| Entra ID sign-ins / app logs | Workload identities, abnormal access, privilege changes | Does not show prompt content or agent intent |
| Defender XDR | Process, file, network behavior on managed devices | Cloud-only agent execution may be outside endpoint coverage |
| DNS / NGFW / proxy / NetFlow | External destinations, denied routes, anomalous egress | TLS content may be unavailable; network metadata is not proof of exfiltration |
| Application / RAG / tool audit | Retrieved resources, tool invocation and action outcome | Needs explicit instrumentation and correlation IDs |
| Purview / existing DLP | Information sensitivity labels and enforcement results | Scope depends on product integration and policy coverage |

### Hunting example A — AI token-volume anomalies (Sentinel)

Assume the **DCR-backed example schema defined in Section 3**: `AIGatewayAudit_CL` with `TimeGenerated`, `ApplicationId`, `ActorId`, `InputTokens`, `OutputTokens`, and `Decision`. These are illustrative physical column names, **not** a claim that a table with this name already exists. Adapt them to your actual connector or legacy custom-log schema.

```kql
let historical = AIGatewayAudit_CL
| where TimeGenerated >= ago(14d) and TimeGenerated < ago(1d)
| summarize HistoricalTokens = sum(InputTokens + OutputTokens),
            DaysObserved = dcount(startofday(TimeGenerated))
  by ApplicationId, ActorId
| where DaysObserved >= 3          // avoid noisy baselines from brand-new actors
| extend BaselinePerActiveDay = todouble(HistoricalTokens) / DaysObserved;
let recent = AIGatewayAudit_CL
| where TimeGenerated >= ago(1d)
| summarize CurrentTokens = sum(InputTokens + OutputTokens),
            Requests = count() by ApplicationId, ActorId;
recent
| join kind=leftouter historical on ApplicationId, ActorId
| extend Baseline = coalesce(BaselinePerActiveDay, 0.0)
| where (Baseline > 0 and CurrentTokens > 5 * Baseline)
    or (Baseline == 0 and CurrentTokens > 100000)
| project ApplicationId, ActorId, Requests, CurrentTokens, Baseline
| order by CurrentTokens desc
```

**Operational caution:** This compares the last day with an average *active* day, not a complete time-of-day-adjusted baseline. New workloads and batch jobs require tuning. Thresholds above are examples, not validated detection rules.

### Hunting example B — Repeated gateway policy blocks

```kql
AIGatewayAudit_CL
| where TimeGenerated >= ago(24h)
| where Decision =~ "Block"
| summarize Blocks=count(), FirstSeen=min(TimeGenerated),
            LastSeen=max(TimeGenerated) by ApplicationId, ActorId
| where Blocks >= 10
| order by Blocks desc
```

Investigate the reason for each block (quota, unapproved provider, DLP, suspected injection) before elevating it to a security incident.

### Operational detection requirements

Before converting these hunts into scheduled Sentinel analytics rules, confirm that the gateway **actually emits** each required field and that its DCR maps the fields into the expected types. Record the event source, tenant/workspace, retention, ingestion delay, request correlation ID, responsible owner, and exceptions. Run the queries in read-only hunting mode first; tune against business-hour patterns, approved batch jobs, and test traffic.

- **Gateway anomaly:** Join unusual token/cost activity with identity, provider-route changes, policy reasons and tool-call outcomes. Quota blocks alone are not attacks.
- **Possible data exfiltration:** Correlate sensitive document retrieval with tool execution and outbound proxy/DNS/network evidence under the same actor and request/session ID.
- **Response control:** A high-impact response action (endpoint isolation, account disablement or firewall change) must follow an approved workflow with audit evidence and rollback criteria.

### Hunting example C — Defender XDR outbound network activity

```kql
DeviceNetworkEvents
| where Timestamp > ago(24h)
| where RemoteUrl has_any ("example-unapproved-model.test", "example-egress.test")
| project Timestamp, DeviceName, InitiatingProcessFileName,
          InitiatingProcessCommandLine, RemoteUrl, RemoteIP,
          RemotePort, ActionType
| order by Timestamp desc
```

Both domains are **fictional placeholders**. Replace them with a maintained list of unauthorized destinations and correlate the process identity with legitimate agent workload activity. Missing EDR visibility does not imply no exfiltration.

**Higher-confidence escalation:** Combine abnormal identity or gateway behavior with a suspicious tool invocation, unauthorized destination, and application/network confirmation that data was retrieved or transferred. A spike in token consumption alone is not evidence of compromise.

## 7. Incident Response: Suspected AI-Agent Data Exfiltration

```mermaid
flowchart LR
    I1["1 · Scope<br/>app, identity, session,<br/>route, data, tools, egress"] --> I2["2 · Preserve evidence<br/>request IDs, sanitized logs,<br/>access & tool records, flow"]
    I2 --> I3["3 · Contain<br/>suspend tool/route, restrict<br/>egress, revoke credentials"]
    I3 --> I4["4 · Confirm impact<br/>RAG/DB & egress logs:<br/>attempted vs successful"]
    I4 --> I5["5 · Recover<br/>least-privilege IDs, rotate<br/>secrets, fix policy, rollback"]
    I5 --> I6["6 · Validate<br/>regression tests, monitor<br/>abused path, update runbooks"]
    I6 -.-> I1
```

1. **Scope** the app, service identity, agent session, provider route, accessed data, tools and outbound destinations.
2. **Preserve evidence** using request IDs, sanitized gateway logs, document access records, tool activity, DNS/proxy/flow and endpoint telemetry. Follow data-handling and retention controls.
3. **Contain** by suspending the compromised tool or route, restricting egress, disabling affected automation and revoking exposed credentials. Revoking the model key does **not** terminate any independently running tools, scripts, or implants.
4. **Confirm impact** using database/RAG access logs and egress records. Distinguish attempted from successful information disclosure.
5. **Recover** with least-privilege identities, secret rotation, corrected provider/tool policies, restored approved configuration and documented rollback.
6. **Validate** with safe regression tests and monitoring of the previously abused path. Update detection content and incident response runbooks.

## 8. Ninety-Day Evaluation Plan

```mermaid
gantt
    title Example 90-day rollout (illustrative start: 7 Dec 2026)
    dateFormat YYYY-MM-DD
    axisFormat Day %j
    section Discover
    Inventory AI apps, providers, identities, data classes :a1, 2026-12-07, 15d
    section Pilot
    Route one low-risk app; privacy-min logging           :a2, after a1, 15d
    section Control plane
    Identity, vault, approved models, quotas              :a3, after a2, 15d
    section Data plane
    Classification, DLP, retrieval ACLs, tool approvals    :a4, after a3, 15d
    section Detect
    Correlate gateway/Entra/XDR/network; tune baselines    :a5, after a4, 15d
    section Assure
    Bypass, failover, logging-failure, response, rollback  :a6, after a5, 15d
```

| Period | Priority | Deliverable |
|---|---|---|
| Days 1–15 | Inventory approved/unapproved AI apps, model providers, service identities, and data classes | AI traffic and ownership register |
| Days 16–30 | Route one low-risk application through the gateway; use privacy-minimized logging | End-to-end request ID visible in SIEM |
| Days 31–45 | Implement enterprise identity, secret vault, approved model list and quotas | Unauthorized route rejected; successful key revocation test |
| Days 46–60 | Test data classification, DLP controls, retrieval ACLs, tool approvals and egress allowlists | Authorized pass/fail security test cases |
| Days 61–75 | Correlate gateway, Entra, XDR and network events; tune baselines | Investigable alert with documented false-positive review |
| Days 76–90 | Test gateway bypass, provider failover, logging failure, response and rollback | Go/no-go report and remediation backlog |

*The start date in the Gantt chart is illustrative; adjust it to the approved project kickoff.*

Track: coverage of known AI workloads, percentage of approved calls routed through enforcement, logging completeness, time to revoke an identity, false-positive rate, tool-approval compliance, and ability to reconstruct one full incident without storing raw prompts in general-purpose logs.

## 9. Framework Mapping

Use the **versioned** risk taxonomy appropriate to your report. In the OWASP 2026 LLM taxonomy, examples include LLM01 Prompt Injection, LLM02 Sensitive Information Disclosure, LLM03 Excessive Agency, and LLM10 Improper Output Handling. For autonomous tool use, also consult the **OWASP Top 10 for Agentic Applications (2026)**. MITRE ATLAS supports adversary modeling; NIST AI RMF supports governance and lifecycle risk management. Do not confuse an OWASP risk category with a directly measurable technical control.

| Risk | Practical control |
|---|---|
| Prompt injection | Untrusted-source isolation, tool-policy enforcement, egress limits, regression testing |
| Sensitive information disclosure | Scoped retrieval, labels/DLP, limited provider routes, privacy-aware logging |
| Excessive agency | RBAC, limited tools, approvals, safe defaults, transaction scope |
| Improper output handling | Validate generated output before downstream rendering or execution |
| Resource overuse | Rate limits, token budgets, recursion and tool-call limits |

## 10. Limitations and Design Decisions

- **No universal gateway coverage.** Browser-based SaaS AI, local models, unmanaged clients and tools may bypass the proxy.
- **No perfect prompt-injection classifier.** Combine detection with least privilege and enforced tool boundaries.
- **No free logging.** Retaining complete prompts and outputs can create a new confidential-data repository.
- **No unconditional failover.** Route only to approved providers and acceptable jurisdictions.
- **No universal inspectability.** Encrypted traffic, provider limitations, tool abstraction and streaming all constrain visibility.
- **No automatic autonomy.** High-impact response or configuration changes require explicit authorization or narrowly defined, preapproved workflows.

**Conclusion:** Govern model access, but secure the *whole agent workflow*. The strongest architecture combines identity, data governance, a supported gateway path, tool authorization, network egress policy, Sentinel/XDR correlation and incident response. A gateway helps make AI usage observable and controllable; it does not turn prompts into a trusted security boundary.

## References

- [OWASP GenAI Security Project — LLM Top 10](https://genai.owasp.org/llm-top-10/)
- [OWASP — Top 10 for Agentic Applications](https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications/)
- [MITRE ATLAS](https://atlas.mitre.org/)
- [NIST AI Risk Management Framework](https://www.nist.gov/itl/ai-risk-management-framework)
- [Google Secure AI Framework](https://safety.google/cybersecurity-advancements/saif/)
- [Microsoft — Prompt Shields](https://learn.microsoft.com/azure/ai-services/content-safety/concepts/jailbreak-detection)
- [NVIDIA NeMo Guardrails](https://github.com/NVIDIA/NeMo-Guardrails)
- [Microsoft Learn — Create or update a custom Log Analytics table](https://learn.microsoft.com/en-us/azure/azure-monitor/logs/create-custom-table) · [Microsoft Sentinel — Custom ingestion and transformations](https://learn.microsoft.com/en-us/azure/sentinel/data-transformation)
- [Silent Egress: When Implicit Prompt Injection Makes LLM Agents Leak Without a Trace](https://arxiv.org/abs/2602.22450)
- [NVD — CVE-2026-21520 (Microsoft Copilot Studio)](https://nvd.nist.gov/vuln/detail/CVE-2026-21520) · [NVD — CVE-2025-32711 (EchoLeak, M365 Copilot)](https://nvd.nist.gov/vuln/detail/CVE-2025-32711)
- AI gateway options for evaluation (not endorsements): [LiteLLM](https://www.litellm.ai/), [Kong](https://developer.konghq.com/ai-gateway/), [Cloudflare](https://developers.cloudflare.com/ai-gateway/), [Portkey](https://portkey.ai/)

*All architecture patterns, detection queries and test scenarios are illustrative. Evaluate only systems you are authorized to administer or test. No employer-specific systems, real secrets or production evidence are disclosed. Diagrams are written in [Mermaid](https://mermaid.js.org/) and render natively on GitHub.*
