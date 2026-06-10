# APT Research: Methodology and Threat Intelligence Framework

Personal research notes on how I approach APT analysis and threat intelligence. This is not a
Wikipedia-style overview — it is a working methodology document that explains *how* to actually
do this kind of research, what sources to trust, and how to think about the work.

---

## Why This Matters

Most organizations defend against threats they have never actually studied. They buy threat intel
feeds, import IOC lists into their SIEM, and call it a day. This approach fails because:

1. IOCs are ephemeral. A C2 IP is burned within days of disclosure. An adversary group persists
   for years — sometimes decades.
2. IOC-sharing has a fundamental asymmetry: defenders share publicly, adversaries rotate privately.
3. Blocking a hash or IP without understanding *why* that artifact appeared leaves you blind to
   the next variant.

Behavioral detection — understanding *what the adversary is trying to accomplish* and *how they
habitually do it* — compounds over time. A TTP documented today is likely still valid two years
from now. That is the entire premise of MITRE ATT&CK, and it is correct.

---

## Intelligence Source Hierarchy

Not all threat intel sources are equal. Here is how I weight them:

### Tier 1 — Primary Technical Sources

**MITRE ATT&CK (attack.mitre.org)**
- The canonical framework for mapping adversary behavior.
- Use it as a vocabulary, not a checklist. Not every technique matters equally for every group.
- Key sections: Techniques, Groups, Software, Campaigns. Cross-reference all four.
- Limitation: ATT&CK entries lag real activity by 12–24 months minimum. Treat absence
  from ATT&CK as absence from *documented* activity, not absence from the threat landscape.

**Mandiant / Google Threat Intelligence**
- Mandiant's threat group naming (APT1, APT29, UNC clusters) is the most operationally
  consistent in the industry. Their UNC to APT graduation process is genuinely rigorous.
- Primary reports worth reading: M-Trends annual (industry-wide trends), and specific group
  profiles. Mandiant researchers name specific operators when they can — that operational
  specificity is rare and valuable.
- Post-Google acquisition: more integration with VirusTotal telemetry, which shows up in
  detection coverage depth.

**CrowdStrike Intelligence**
- Adversary naming is animal-themed (COZY BEAR, FANCY BEAR, etc.). Internally consistent.
- Their Adversary Intelligence reports are among the best for near-real-time tracking.
- CrowdStrike tends to publish more on nation-state than on criminal, where Mandiant is broader.
- Falcon Adversary Intelligence portal (paid) has significantly more depth than public reports.

**CISA Advisories and Joint Cybersecurity Advisories (JCAs)**
- These are joint products between NSA, CISA, FBI, sometimes NCSC (UK) or ASD (Australia).
- When a JCA comes out, take it seriously — the signal-to-noise is high because these represent
  consensus across multiple intelligence agencies with actual visibility.
- CISA Known Exploited Vulnerabilities (KEV) catalog: treat this as a prioritized patch list.
  These are not theoretical; they are confirmed exploited in the wild.

### Tier 2 — Vendor Research Blogs

These are valuable but require more critical reading. Vendor researchers have real telemetry,
but they also have incentive to publish, market products, and occasionally over-attribute.

- **Recorded Future**: Good on geopolitical context, strong on infrastructure analysis.
- **Secureworks CTU**: Strong historical track record on Iran and China nexus.
- **Microsoft MSTIC / DART**: Particularly valuable for M365/Azure/Entra ID attack coverage.
  If you are defending cloud, MSTIC reports are essential reading.
- **Volexity**: Consistently strong on memory forensics and edge device compromise.
- **SentinelOne**: Good on Linux/macOS threats and ransomware affiliate analysis.
- **Elastic Security Research**: Strong technical depth, often with accompanying code.

### Tier 3 — Community and Aggregation

- **MISP Project + community feeds**: Useful for bulk IOC import, but treat as noisy.
- **Twitter/X security community**: Real-time, but signal requires following the right people.
  Key accounts: @TalosSecurity, @MsftSecIntel, @VK_Intel, @cyb3rops, @SecurityJoes.
- **VirusTotal / Malware Bazaar / Any.run**: For sample analysis, not for attribution.
- **OSINT Framework**: Useful for enumeration, not for deep analysis.

---

## How to Read a Threat Actor Profile

When picking up a new APT to research, I go through a structured process:

### Step 1: Establish Attribution Confidence

Attribution exists on a spectrum:
- **Technical indicators only**: Shared malware code, infrastructure overlap, TTPs. Weakest
  form — code is reused, false flags are planted, tools are shared between groups.
- **Operational patterns**: Working hours, language artifacts, targeting patterns. Stronger.
- **HUMINT/signals corroboration**: Nation-state attribution typically requires government
  intelligence agencies confirming technical findings. Public researchers cannot fully verify this.

For practical purposes: I am interested in *behavioral attribution* — does this actor behave
in a way that is consistent across campaigns? That is actionable. "This is definitely Russian
GRU Unit 26165" is an interesting data point but does not directly improve detection posture.

### Step 2: Map the Kill Chain + ATT&CK Coverage

I use both the Lockheed Martin Cyber Kill Chain (for high-level narrative) and MITRE ATT&CK
(for granular technique tracking). They serve different purposes:

Kill Chain tells you *where* in the operation you are. ATT&CK tells you *what* they did.

For each group researched:
- What is their preferred initial access vector? (spearphish, supply chain, edge exploit?)
- How do they establish persistence? (scheduled tasks, registry, firmware implants?)
- What does lateral movement look like for them specifically?
- What is their collection and exfil methodology?
- What cleanup or anti-forensics do they employ?

Each of these maps to ATT&CK tactic categories:
```
Initial Access → Execution → Persistence → Privilege Escalation → Defense Evasion
→ Credential Access → Discovery → Lateral Movement → Collection
→ Command & Control → Exfiltration → Impact
```

### Step 3: Identify Behavioral Invariants

This is the key analytical question: **What does this actor do that they cannot easily change?**

IOCs change constantly. But some behaviors are deeply embedded in an actor's tradecraft:
- Development practices (coding style, compilation artifacts, error handling patterns)
- Infrastructure management patterns (ASN preferences, hosting provider patterns, cert reuse)
- Operational tempo (when do they work? what is their work week? what are their holidays?)
- Targeting logic (what kind of access do they actually seek? what do they consistently ignore?)
- Tool preferences (even sophisticated actors have favorites they return to)

These invariants are your detection targets. They are expensive for the adversary to change
and require organizational restructuring, not just rotating an IP address.

### Step 4: Identify Detection Opportunities by Phase

For each phase of the attack chain, ask:
- What telemetry would I need to see this? (endpoint, network, cloud, identity plane)
- What is the attacker minimum footprint? (some techniques have inescapable artifacts)
- What does normal look like here? (can I baseline to make anomalies visible?)
- What defensive control could raise the cost of this technique?

---

## IOC-Based vs. Behavior-Based Detection: Why Behavior Wins

IOC-based detection is necessary but not sufficient. Here is the honest breakdown:

**What IOCs are good for:**
- Retrospective investigation — "have we seen this hash before?"
- Blocking known-bad infrastructure in near-real-time after public disclosure
- Correlating incidents across an enterprise during an active response

**What IOCs fail at:**
- Any adversary who rotates infrastructure (all sophisticated actors do this routinely)
- Novel malware variants that have not been seen before
- Living-off-the-land (LotL) attacks that use no custom tooling at all
- Supply chain compromises where the initial artifact is legitimately signed

**Why behavioral detection compounds over time:**
A behavioral detection — "process spawning unusual child processes with encoded PowerShell
and outbound connections to uncommon ports" — catches new variants, new actors, and novel
techniques that share the same underlying goal. It was written once and continues working.

The most effective detection engineering works at the technique level: what does *this class
of activity* look like in telemetry, regardless of which actor is performing it?

The MITRE ATT&CK framework is essentially a structured argument that behaviors are more
durable than indicators. Every technique entry implicitly asks: "what would this look like
in your logs?"

---

## Understanding the Difference: Attribution vs. Behavior-Based Defense

| Dimension         | Attribution-Focused           | Behavior-Based                         |
|-------------------|-------------------------------|----------------------------------------|
| Core question     | Who did this?                 | What did they do and how?              |
| Primary use       | Policy, law enforcement, PR   | Detection engineering, hardening       |
| Durability        | Changes with actor evolution  | Stable across years and actor changes  |
| Access required   | Often needs classified intel  | Works from public telemetry            |
| Actionability     | Low for most defenders        | High — directly informs detection rules|

Attribution matters to governments, lawyers, and journalists. For a defender, the more
important question is: what is the behavioral signature of this class of attack, and how
do I detect it regardless of who is behind it?

That said, studying specific actors is still valuable because it teaches you *how sophisticated
operators think* — their patience, their awareness of defender tooling, their willingness to
burn access vs. maintain persistence. That thinking shapes your detection philosophy.

---

## Analytical Pitfalls to Avoid

**Over-attribution**: Shared tooling does not mean shared actors. The Winnti framework has been
used by multiple distinct Chinese nexus groups. Cobalt Strike is used by ransomware affiliates,
nation-state operators, and red teams alike. Tool overlap is weak attribution evidence.

**Recency bias**: The most recent campaign is not necessarily the most representative. Study the
full historical arc of a group to understand their actual capabilities vs. what they chose to
deploy in a given operation. Capabilities demonstrated once are capabilities retained.

**Vendor narrative capture**: Threat intel vendors have business incentives. A report that names
a specific adversary and ties it to their product detection capability is marketing as much as
research. Cross-reference across multiple vendors before accepting attribution claims.

**Treating ATT&CK as exhaustive**: ATT&CK is a community-maintained taxonomy of *observed and
documented* techniques. The absence of a technique from ATT&CK means it has not been documented
publicly at scale, not that it does not exist in active use.

**IOC volume as a proxy for coverage**: Having 50,000 IOCs in your SIEM is not the same as
having detection coverage. Many organizations have the former and almost none of the latter.
Coverage should be measured at the technique level, not the indicator level.

**Assuming linear kill chains**: Real intrusions are messy. Actors pivot, get blocked, try
alternate paths, go dormant, and return. The clean kill chain narrative in vendor reports is a
retrospective reconstruction. In live incidents, you will see fragments.

---

## The Diamond Model as Analytical Framework

The Diamond Model (Caltagirone, Pendergast, Betz, 2013) is the most useful formal framework
for structuring threat actor analysis. Four vertices:

```
          Adversary
         /          \
  Capability ---- Infrastructure
         \          /
            Victim
```

- **Adversary**: Who is behind the activity? What are their motivations?
- **Capability**: What tools, techniques, and malware do they use?
- **Infrastructure**: What servers, domains, certs, ASNs do they operate?
- **Victim**: Who are they targeting? What is the targeting logic?

Each edge between vertices is a relationship you can analyze and detect. Infrastructure
clustering (finding new C2 by pivoting on shared cert patterns) is an adversary-infrastructure
analysis. TTP analysis is capability-focused. Targeting analysis is adversary-victim.

---

## Research File Organization

This directory contains individual threat actor profiles. Each file follows this structure:
1. Actor overview and attribution confidence
2. Campaign history (chronological)
3. TTP breakdown with ATT&CK technique IDs
4. Tooling and malware families
5. Defensive detection opportunities by phase
6. References

---

## Files in This Directory

- `apt29-cozy-bear.md` — APT29 / NOBELIUM / Cozy Bear (Russia SVR)
- `apt41.md` — APT41 / Double Dragon (China, dual espionage and criminal)

---

## Key References

- MITRE ATT&CK: https://attack.mitre.org
- CISA Advisories: https://www.cisa.gov/news-events/cybersecurity-advisories
- Mandiant APT Profiles: https://www.mandiant.com/resources/insights/apt-groups
- MISP Taxonomy: https://github.com/MISP/misp-taxonomies
- The Diamond Model of Intrusion Analysis (Caltagirone et al., 2013)
- Intelligence-Driven Computer Network Defense (Hutchins, Cloppert, Amin, 2011) — the
  original Lockheed Martin kill chain paper. Still worth reading for its framing.
- FIRST CVSSv3 Scoring Guide: https://www.first.org/cvss/
