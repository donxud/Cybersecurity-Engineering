# Cybersecurity Engineering

I'm a Vancouver-based cybersecurity professional with hands-on experience in incident response, threat detection, security operations, cloud security, enterprise networking, and security automation.

This portfolio contains technical articles, architecture designs, research, and practical examples drawn from my professional experience and ongoing learning.

## Featured Research & Projects
| Area | Featured Project | Technical Focus |
|---|---|---|
| **AI-Assisted SOC** | [Building an AI-Assisted SOC](ai-security/building-an-ai-assisted-soc.md) | Microsoft Sentinel, Defender XDR, KQL, AI investigation and governed response |
| **AI Threat Intelligence** | [BabidiGhost AI-Assisted Intrusion Analysis](security-operations/babidighost-ai-agent-threat-analysis.md) | AI-agent abuse, threat hunting, persistence, incident response |
| **Zero Trust Architecture** | [Zero Trust and Identity Security](network-security/Zero_Trust_Identity_Security.md) | IEEE 802.1X, NAC, RADIUS, microsegmentation |
| **Vulnerability Investigation** | [PHP2Shell Security Investigation](https://github.com/donxud/PHP2Shell-Security-Investigation) | Enterprise exposure assessment, threat analysis and remediation |
---
### Security Operations & Incident Response

- [BabidiGhost: AI-Assisted Intrusion Campaign — Threat Intelligence & SOC Playbook](security-operations/babidighost-ai-agent-threat-analysis.md) — Investigation of AI-enabled intrusions, Metabase exploitation, credential abuse, persistence, and practical Defender XDR, Sentinel, PostgreSQL, and YARA threat hunting.
- [Java4Shell (CVE-2026-114938): JVM Memory Corruption and Enterprise Defense](security-operations/java4shell-cve-2026-114938-analysis.md) — Analysis of OpenJDK Base64 decoder memory corruption, JIT and AVX-512 risks, enterprise exposure assessment, mitigation, and SOC threat hunting.
- [PHP2Shell: Enterprise-Wide Exposure, Investigation, and Defensive Validation](https://github.com/donxud/PHP2Shell-Security-Investigation) — PHP runtime vulnerability exposure assessment, asset inventory, investigation, remediation, and defensive validation.
- [Microsoft 365 Outage (November 2026): Incident Analysis and Response Playbook](https://github.com/donxud/M365-Outage-Nov2026-IR) — Analysis of a Microsoft 365 service outage, customer-side incident response, and operational resilience when cloud communication and security services are disrupted.
- [NoisyTCP (CVE-2026-99288): Linux Blue Team Playbook](https://github.com/donxud/NoisyTCP-Blue-Team-Playbook) — Linux kernel denial-of-service risk assessment, host checks, SIEM detections, SOAR workflows, mitigation, and recovery.
- [CSRF Explained: Attack Mechanisms, Prevention & SOC Detection](security-operations/csrf-explained.md) — A practical guide to Cross-Site Request Forgery, SameSite cookies, CSRF tokens, Fetch Metadata, secure web application design, defensive testing, and SOC monitoring.
- [CORS Misconfigurations: Practical Validation, Detection Engineering, and Incident Response](security-operations/cors-vulnerabilities.md) — Enterprise-focused analysis of CORS security risks, API configuration, browser protections, Microsoft Sentinel KQL hunting, NGFW/proxy telemetry, and incident-response workflows.
- [NemesIIS-CVE-2026-142748-Defensive-Playbook](https://github.com/donxud/NemesIIS-CVE-2026-142748-Defensive-Playbook) — Defensive research on NemesIIS (CVE-2026-142748), covering IIS/ASP.NET exposure, Microsoft Sentinel and Defender XDR threat hunting, machine-key security, and incident response.
- [Defensive research on USB2Shell (CVE-2026-98232)](https://github.com/donxud/USB2Shell-CVE-2026-98232-Defensive-Playbook), covering Linux kernel security, USB attack surface management, Sentinel/Defender XDR threat hunting, vulnerability remediation, and incident response.

### AI Security

- [AI-Agent Intrusion Campaigns — Defensive Engineering & SOC Playbook](https://github.com/donxud/AI-Agent-Swarm-Defense-Engineering) — Analysis of ARTEX, LOLA, and AI-assisted intrusion campaigns, featuring Microsoft Sentinel and Defender XDR threat hunting, identity protection, behavioral detection, and incident response.
- [Desktop-AI-Device-Privacy-Security-Self-Study](https://github.com/donxud/Desktop-AI-Device-Privacy-Security-Self-Study) Independent cybersecurity self-study of desktop AI application telemetry, device fingerprinting, privacy risks, endpoint security controls, vendor risk assessment, and defensive incident response.
- [AI Honeypots and Defensive Deception](https://github.com/donxud/AI-Honeypots-Defensive-Deception-Self-Study) Independent self-study of AI honeypots, defensive deception, Mantis, agent tarpits, and canary-based detection, with Microsoft Sentinel threat hunting and SOC incident response.
- [NotC2 — AWS AI-Powered C2 Defensive Self-Study](https://github.com/donxud/NotC2-AWS-AI-C2-Self-Study) — AWS-native C2 research, Bedrock and IAM security, Microsoft Sentinel KQL hunting, cloud detection engineering, and incident response.
- [Building an AI-Assisted SOC: From Microsoft Sentinel Detection to Governed Response](ai-security/building-an-ai-assisted-soc.md) — An AI-assisted workflow for detection, investigation, and response, with analyst approvals for high-risk actions.
- [Securing Enterprise AI Gateways: Architecture, Egress Controls, SOC Detection, and Incident Response](ai-security/ai-gateway-security.md) — A practical guide to AI gateway architecture, LLM security controls, Zero Trust, agent-tool authorization, Microsoft Sentinel/Defender XDR threat hunting, network egress monitoring, and AI incident response.
- [CoSnitch (CVE-2026-24301): Microsoft Copilot Prompt Injection, Data Exfiltration & SOC Defense](ai-security/cosnitch-copilot-prompt-injection-soc-case.md) — Technical case study covering unauthorized prompt execution, OAuth connector abuse, memory poisoning, Sentinel/Defender XDR investigations, Zero Trust controls, and AI incident response.
- [AI-Agent-Security-Projects](https://github.com/donxud/AI-Agent-Security-Projects) 15 hands-on AI agent security engineering projects covering prompt injection, MCP security, tool authorization, RAG access control, sandboxing, red teaming, detection engineering, and governance.
- [Enterprise-AI-Adoption-Blueprint](https://github.com/donxud/Enterprise-AI-Adoption-Blueprint) Independent self-study of enterprise AI adoption, covering technology-neutral solution architecture, business use cases, AI security, data governance, evaluation frameworks, and implementation planning.
- [Deception-Defense-AI-Agents](https://github.com/donxud/Deception-Defense-AI-Agents) Independent cybersecurity self-study exploring AI-agent defensive deception, deterministic decoys, synthetic honeytokens, offline simulation, and SOC detection concepts. Not for production use.
  
### Network Security

- [Cisco ASA/FTD CVE-2026-131524 — Defensive Engineering & SOC Playbook](https://github.com/donxud/Cisco-ASA-FTD-CVE-2026-131524-Defensive-Playbook) — Critical SSL VPN vulnerability analysis, NGFW exposure assessment, patch validation, Microsoft Sentinel and Defender XDR detection engineering, threat hunting, and incident response.
- [BGP Hijacking Explained: How It Happens and How to Defend Against It](network-security/bgp-hijacking-explained.md) — Recent routing incidents, the limits of route origin validation, and how network and SOC teams can detect, mitigate, and investigate traffic diversion.
- [DNS Hijacking Explained: How It Happens and How to Defend Against It](network-security/dns-hijacking-explained.md) — Recent DNS hijacking incidents, defenses for domains and resolvers, and a SOC playbook for containment and exposure assessment.
- [Zero Trust Architecture and Identity Security: IEEE 802.1X, NAC, and Dynamic VLANs](network-security/Zero_Trust_Identity_Security.md) — A practical guide to EAP-TLS, RADIUS, dynamic VLAN assignment, identity-aware access control, microsegmentation, and automated security response.
- [PAN-OS CVE-2026-0342: SAML Signature Validation — Defensive Engineering & SOC Playbook](https://github.com/donxud/PAN-OS-CVE-2026-0342) — Practical vulnerability assessment, NGFW/VPN hardening, SAML exposure analysis, Microsoft Sentinel detection engineering, patch validation, and incident response.

## Technical Focus

- **Security Operations & Incident Response** — Microsoft Sentinel, Defender XDR, SIEM, threat hunting, and KQL
- **Cloud & Identity Security** — Microsoft Azure, Entra ID, Intune, and Zero Trust
- **Network Security** — NGFW, IDS/IPS, network segmentation, DNS security, VPN/ZTNA, and network security monitoring
- **AI Security** — AI-assisted SOC workflows, LLM security, and secure AI automation
- **Security Engineering** — Python, PowerShell, detection engineering, and workflow automation

## Upcoming Topics

- Incident response and threat hunting
- Microsoft Sentinel and KQL detection engineering
- Cloud identity and Zero Trust security
- Enterprise network security architecture
- AI security and automation

## Connect

[LinkedIn](https://www.linkedin.com/in/donxux/)

*The articles reflect my personal technical perspective. Examples are illustrative and do not disclose confidential organizational information.*
