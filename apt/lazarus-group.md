# Lazarus Group (APT38 / Hidden Cobra)

**Attribution: North Korea (DPRK) / RGB (Reconnaissance General Bureau)**

---

## Overview

Lazarus is one of the most prolific and financially motivated state-sponsored threat actors. Unlike most nation-state APTs focused primarily on espionage, Lazarus conducts large-scale financial theft to fund the DPRK government — estimated at over $3 billion stolen from cryptocurrency exchanges and financial institutions between 2017 and 2023 (UN Panel of Experts report, 2024).

The group operates multiple sub-clusters with different focuses:
- **APT38** / BlueNoroff — financial crimes, SWIFT network attacks, crypto theft
- **Lazarus proper** — espionage, destructive attacks (Sony Pictures 2014), supply chain
- **Andariel** — initial access specialist, targets South Korean organizations

---

## Notable Campaigns

### WannaCry (2017)
Ransomware worm that used the EternalBlue (MS17-010) exploit. Infected over 200,000 systems across 150 countries. Notable because the ransom operation itself was poorly designed (small BTC wallets, no scalable decryption key delivery) — suggesting the primary goal may have been disruption rather than revenue.

Attribution to Lazarus was based on shared code with earlier Lazarus tools (Backdoor.Contopee) and infrastructure overlaps.

### Bangladesh Bank Heist (2016)
$81 million stolen via fraudulent SWIFT messages. Attackers compromised the bank's network, learned SWIFT message formats, and submitted transfer requests during a Bangladeshi holiday weekend when US banks were also closed (timing was deliberate). An additional $870M in transfer requests was blocked when a typo — "fandation" instead of "foundation" — triggered a routine review.

Technical method: custom malware that intercepted and deleted SWIFT transaction records from the bank's printer queue and database, making fraud harder to detect locally.

### Ronin Network (Axie Infinity) — $625M (2022)
Largest crypto theft to date. Attacked the Ronin Network, a sidechain for the Axie Infinity game. Compromised 5 of 9 validator private keys (4 via spear phishing, 1 via a compromised RPC node). With 5/9 keys, could authorize transactions unilaterally.

The theft was not noticed for 6 days — discovered only when a user tried to withdraw funds and the bridge lacked liquidity.

### 3CX Supply Chain (2023)
Trojanized 3CX VoIP desktop client installers distributed through official channels. Malware staged in two parts: the trojanized 3CX binary contained encrypted shellcode activated by a second stage downloaded from GitHub (icon files with hidden data in ICO files). This was the first publicly documented case of a supply chain attack being used to enable a *second* supply chain attack — the 3CX compromise originated from a compromised Trading Technologies X_Trader software installer.

---

## TTPs

### Initial Access
- **T1566.001** Spear phishing — highly tailored, often job-offer themed (crypto/DeFi targets)
- **T1195.002** Supply chain compromise (3CX, X_Trader)
- **T1190** Exploit public-facing applications (Exchange, ManageEngine, Log4j)

### Execution and Persistence
- Custom implants: BLINDINGCAN, COPPERHEDGE, ELECTRUM, AppleJeus (macOS)
- DLL side-loading into legitimate applications
- Modified legitimate applications (trojanized installers)
- Scheduled tasks and service creation for persistence

### Lateral Movement and Collection
- Credential dumping (Mimikatz variants, custom LSASS dumpers)
- Living off the land: PowerShell, wmic, certutil for data exfil staging
- Internal network scanning for high-value targets (financial systems, CI/CD)

### Financial Operations
- Custom tools for interacting with SWIFT interfaces
- Blockchain mixer usage (Tornado Cash before OFAC sanctions)
- Atomic swaps and cross-chain bridges to launder stolen crypto
- Front companies to cash out

---

## What Makes Lazarus Distinctive

**Financial scale**: No other nation-state APT has demonstrated this level of sustained financial theft. The operational goal (revenue generation for a sanctioned state) drives TTPs that differ from espionage-focused actors.

**macOS capability**: Most APTs focus on Windows. Lazarus has mature macOS tooling (AppleJeus) because the crypto industry uses macOS heavily. The tooling is not ported Windows code — it's purpose-built.

**Patience on crypto targets**: Lazarus spends months inside exchanges learning internal wallet structures, transaction signing procedures, and hot/cold wallet ratios before executing theft. They wait for the highest-value window.

**Counter-OSINT**: Lazarus uses multiple proxy layers, VPNs registered to front companies, and rented infrastructure that rotates frequently. Attribution takes years and relies on code reuse slip-ups and infrastructure mistakes over many campaigns.

---

## Detection Opportunities

| Phase | Detection |
|-------|-----------|
| Initial access | Spear phish with job-offer lures — monitor for Office docs calling out to unusual domains; GitHub ICO download pattern |
| Execution | DLL side-loading — look for unsigned DLLs loaded by signed processes in unusual directories |
| C2 | Lazarus often uses legitimate cloud services (GitHub, OneDrive, Dropbox) as C2 channels — DLP/CASB rules on unusual upload patterns |
| Crypto theft | Unusual outbound connections from financial trading systems; new authorized signers added to multi-sig wallets |

---

## References

- US DOJ indictments: https://www.justice.gov/opa/pr/three-north-korean-military-hackers-indicted
- UN Panel of Experts 2024: https://www.un.org/securitycouncil/sanctions/1718/panel-experts/reports
- Mandiant APT38 report
- CrowdStrike LABYRINTH CHOLLIMA
- CISA Alert AA22-108A (TraderTraitor)
