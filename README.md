# threat-actor-tracker

Profiles of major threat groups mapped to **MITRE ATT&CK**, plus a command-line tool to explore them. It also compares each group's techniques against the detections I've built, so you can see where the coverage gaps are.

## Tracked groups

| MITRE ID | Group | Type | Attribution |
|----------|-------|------|-------------|
| [G0016](https://attack.mitre.org/groups/G0016/) | APT29 / Cozy Bear / Midnight Blizzard | Nation-state | Russia (SVR) |
| [G0007](https://attack.mitre.org/groups/G0007/) | APT28 / Fancy Bear / Forest Blizzard | Nation-state | Russia (GRU Unit 26165) |
| [G1015](https://attack.mitre.org/groups/G1015/) | Scattered Spider / Octo Tempest | Cybercriminal | English-speaking, loosely affiliated |
| [G1017](https://attack.mitre.org/groups/G1017/) | Volt Typhoon | Nation-state | China (PRC) |
| [G1045](https://attack.mitre.org/groups/G1045/) | Salt Typhoon | Nation-state | China (PRC) |
| [G0032](https://attack.mitre.org/groups/G0032/) | Lazarus Group | Nation-state | North Korea (RGB) |

Each profile includes aliases, attribution, motivation, targets, notable operations, a representative set of ATT&CK techniques, and sources. The data lives in plain JSON files in [`data/`](data/), so adding a group is easy.

## Commands

```bash
python3 tracker.py list                          # all groups
python3 tracker.py show "cozy bear"              # full profile (name, alias or ID)
python3 tracker.py technique T1110.003           # who uses password spraying?
python3 tracker.py common APT29 APT28 Lazarus    # shared techniques
python3 tracker.py search retail                 # search targets/operations/aliases
python3 tracker.py tactics "Volt Typhoon"        # techniques in kill-chain order
python3 tracker.py gaps "Salt Typhoon"           # what can I detect?
python3 tracker.py navigator "Scattered Spider" "Salt Typhoon" -o layer.json
```

Standard library only, Python 3.8+.

### Detection gap analysis

[`data/my_detections.json`](data/my_detections.json) lists the techniques my other projects can detect. The `gaps` command checks a group against that list:

```
Detection coverage vs Salt Typhoon: 5/15 (33%)
[######..............]

COVERED:
  + T1110.001  Brute Force: Password Guessing             authlog-hunter, sigma-ssh-rules
  + T1078      Valid Accounts                             authlog-hunter, sigma-ssh-rules
  + T1021.004  Remote Services: SSH                       authlog-hunter, sigma-ssh-rules
  + T1098.004  Account Manipulation: SSH Authorized Keys  sigma-ssh-rules
  + T1136.001  Create Account: Local Account              sigma-ssh-rules

GAPS (ideas for your next detection):
  - T1190      Exploit Public-Facing Application
  - T1040      Network Sniffing
  ...
```

### ATT&CK Navigator export

`navigator` writes a layer file for the official [ATT&CK Navigator](https://mitre-attack.github.io/attack-navigator/). Each technique's score is the number of selected groups that use it, and the comments note which of your tools detect it. To view it, open the Navigator, choose **Open Existing Layer**, then **Upload from local**.

## My detection projects

- [authlog-hunter](https://github.com/DAV0H/authlog-hunter): SSH brute force and compromised logins
- [sigma-ssh-rules](https://github.com/DAV0H/sigma-ssh-rules): Sigma rules for Linux SSH attacks
- [phishing-analyzer](https://github.com/DAV0H/phishing-analyzer): phishing email triage

## Notes on the data

- The technique lists are a **representative subset** taken from each group's MITRE ATT&CK page, not the complete list. The `sources` field links to the full pages.
- Attribution is as reported by MITRE and government advisories. Group names overlap, and vendors don't always agree on where one group ends and another begins.
- Last reviewed: **December 2026** (ATT&CK v20). Threat intel goes stale, so check the sources for recent activity.

## Roadmap

- [ ] Pull technique data automatically from MITRE's STIX feed
- [ ] Add more groups (APT41, FIN7, Sandworm, LockBit affiliates)
- [ ] Static HTML dashboard on GitHub Pages
- [ ] Track IOCs from public advisories per group
