# AEGIS — Autonomous Guardian for Emergency Intervention & Shutdown

**Version 1.7 "Evidence Vault & Self-Hardening" — a defensive safety system.**

AEGIS is a guardian system based on the 6-phase rogue-AI shutdown algorithm:

```
WATCH -> TRACE -> ISOLATE -> STOP -> VERIFY, with PREVENT at startup
```

v1.7 keeps the evidence SECURE and makes AEGIS harder every day.
Every evidence pack and draft report is sealed with SHA-256 in a
hash chain (mode 0600) and the whole vault is verified every
morning - a changed seal is a TAMPERED alert and a RED incident.
And every day AEGIS reviews attacks on ITSELF (supply-chain
attacks on Python/PyPI/GitHub, AI-agent attacks, account
takeover, a tampered vault) and raises its security level by one
when something new appears: a new tripwire, the attack's
indicators on the blocklist. The level never goes down - the
guardian only ever gets harder. Sealing PROVES tampering; it does
not stop an attacker with full machine access - detection is the
protection, and the alarm is raised.
v1.6 hunts threats on other people's servers worldwide — legally.
Hard evidence FIRST: a threat is reported only when its evidence
score reaches 60 (the same threat confirmed by 2+ independent
sources, with exact indicators). Then AEGIS DRAFTS an anonymous
takedown / abuse report for the right authority in the right
country (GitHub, Cloudflare, Microsoft, Google Safe Browsing,
NCCIA, CISA, NCSC, CERT-In, ACSC, or the hosting / registrar abuse
desk via WHOIS) — and never sends it. Reports carry NO name at
all: no name, no email, no phone, no location of the reporter, so
reporting a threat cannot get the reporter in trouble. An
anonymity check refuses to save any report or evidence pack that
contains personal identity.
v1.5 makes the daily watch ACT: it does not just FIND threats, it
TARGETS and ELIMINATES them early, every day. Every CRITICAL or
HIGH threat the watch reads goes through the full 6-phase guardian
cycle in simulation — WATCH, TRACE, ISOLATE, STOP, VERIFY, PREVENT
— and gets one of exactly two statuses: ELIMINATED (simulated: the
simulated instance was isolated and stopped in AEGIS's sandbox) or
OUT OF REACH — ALERTED WITH EVIDENCE (the threat lives on someone
else's system, so AEGIS builds an evidence report plus the exact
recommended actions for the owner instead). Every targeted threat
also gets its own incident file and a neutralisation plan from the
out-of-the-box engine, and its indicators (domains, repos, IPs,
CVEs) go on a local blocklist that hardens the next day's watch.
v1.4 adds the autonomous daily watch: AEGIS reads NEW AI threats
every day on its own from public, no-key sources (NVD, CISA KEV,
The Hacker News, BleepingComputer), scores them, and automatically
adds a tripwire to the watcher for every HIGH or CRITICAL item — no
human help, no approval. v1.4 also removes the human-first gates:
a RED stop is done by AEGIS alone in simulation, firewall commands
are prepared without waiting for approval, and neutralisation plans
are chosen and simulated on their own. Legality stays as a factual
label on every plan — a fact, not a gate. Every autonomous action
is written to the audit log for review AFTER.
v1.3 adds the out-of-the-box engine: for physical threats the
guardian invents neutralisation plans (radio techniques, failsafes,
manufacturer grounding) and ranks them; legality is labelled on
every plan (civilian jamming / spoofing is illegal in most
countries, including Pakistan).
v1.2 added live public data (OSINT): the OpenSky public ADS-B feed
for live aircraft, a registry of public data sources, and the
global-watch scenario. v1.1 added quantum-inspired upgrades and
advanced maths: a simulated quantum random source (QRNG),
post-quantum crypto readiness with a crypto-agility registry, a
4-qubit Grover search simulator, quantum sensing models, min-cut
isolation (smallest set of links to cut), and Bayesian tripwire
scoring (fewer false positives). Everything new is SIMULATED on
classical hardware — see the honest limits below.

## What it is

- **Defensive only.** AEGIS detects and responds. It never hacks,
  never attacks a network, never controls a weapon.
- **Simulation in v1.0.** Every shutdown and isolation is simulated,
  or written out as a command AEGIS prepared.
- **Autonomous action (v1.4).** AEGIS acts on its own — no human
  confirmation is asked for any more, not even for a RED-level
  shutdown. Every autonomous stop is written to the audit log, so a
  human reviews it AFTER (review-after, not approval-before). The
  old `--auto-confirm` flag is retired; it changes nothing now.

## The Brain Principle — what is the point if AEGIS cannot shoot?

AEGIS is a brain, not hands. It has no gun, no missile, no radio
transmitter. So what is the point? The point is that a brain alone
is NOT useless. People without hands still earn, live, work and
find solutions — and a brain-only guardian still creates value in
four ways:

1. **It warns early.** It sees the danger and raises the alarm
   before harm happens. An early warning is often the difference
   between a stopped threat and a tragedy.
2. **It makes the plan.** It works out HOW the threat can be
   stopped — which radio technique, which failsafe, which authority
   to call — and ranks the plans best-first, with the risks and the
   law written next to each one.
3. **It guides a human, step by step.** The plan is a checklist a
   human operator can follow: do this, then this, then this. The
   brain thinks so the hands do not have to guess under pressure.
4. **It borrows hands.** It alerts the authorities, talks to the
   APIs of other systems, and triggers automated defences that are
   allowed to act. Every incident report says who can execute the
   chosen plan — "Borrowed hands: police / a licensed counter-drone
   authority", or "the human operator", or "military command only".

For cyber threats (a rogue AI, a rogue agent) isolation IS the
elimination: cut it off and it cannot spread, copy, or act. For
physical threats (a drone, a robot dog) the brain finds the path
and the authorised hands walk it. A brain that warns, plans, guides
and borrows hands is not useless — it is the part that makes the
hands effective.

## The Self-Reliance Principle — do it yourself first

A person without hands does not ask others for help with every
task — he finds ways to do the work himself. AEGIS must do the
same: **do everything it can BY ITSELF first, and only borrow
hands for what it truly cannot do.**

Every neutralisation technique carries an "actor": SELF means
AEGIS does it alone (cutting a network link on its own firewall,
revoking keys, sending alerts and warnings, triggering automated
defences it controls), and BORROWED means it needs the authorities,
a human operator, or outside hardware (a licensed radio
transmitter, a defender drone, a military system). The planner
prefers SELF plans when they can solve the threat, and every
incident report separates the two lists: "Done by AEGIS itself"
and "Needs others". Borrowing hands is the last step, not the
first.

## Honest limits (read this first)

This v1.0 is a **simulation and a software foundation**. It does not
control real drones, robots or AI systems. It cannot do any of these:

- It cannot see a real drone in the sky. Real use needs hardware
  sensors: radar, radio-frequency (RF) detection, cameras.
- It cannot stop a machine it does not own. For machines owned by
  someone else it only builds an **evidence report** for the owner or
  the authorities.
- It cannot delete a program from a computer it does not own. That
  would be hacking, and it is illegal.
- It cannot give a 100% guarantee. Mathematics proves that no test
  can prove an AI will always be safe (Rice's theorem), and any
  information channel can leak (Shannon). AEGIS reduces risk; it does
  not remove it.
- **Quantum limits (v1.1):** there is no real quantum hardware here.
  The QRNG is operating-system randomness standing in for a QRNG chip;
  the post-quantum key exchange is a SIMULATED hybrid shape built from
  SHA-3/SHAKE — production must use a certified NIST ML-KEM library
  and hand-rolled crypto must never be used in production; Grover's
  search simulates 4 qubits (16 items) only; the quantum radar numbers
  come from an illustrative 6 dB model, not a measurement. **Quantum
  computing does NOT change the Shannon/Turing/Rice impossibility
  theorems** — it makes some calculations faster, nothing more.
- **Public-data limits (v1.2):** the OpenSky feed only shows
  COOPERATIVE aircraft — planes with their transponder switched ON.
  A military jet, a stealth aircraft, a drone with its transponder
  OFF, or any non-cooperative target is INVISIBLE here. Real
  military / civil radar data is NOT public and AEGIS does not have
  it: "nearby radars" in real life means national air-traffic and
  military radar, which only governments operate. **AEGIS can never
  shoot down, force down, or physically stop an aircraft.** When it
  finds a threat in the sky it alerts the aviation authorities
  (air-traffic control) with evidence, and THEY act under their own
  rules. Live data needs internet access and the public API to be
  up; when the API cannot be reached, AEGIS says so clearly and
  uses clearly-marked SAMPLE data instead of pretending it is live.
- **Out-of-the-box limits (v1.3):** the engine only PLANS and
  SIMULATES. AEGIS transmits no radio signal, sends no code to a
  real machine, and touches no real drone or robot. Real RF action
  (jamming, spoofing, protocol commands) needs licensed transmitters
  (for example a software-defined radio) AND legal authority.
  Civilian jamming / spoofing is illegal in most countries,
  including Pakistan — legality is a FACT written on every plan as
  a label, not a gate: v1.4 chooses and simulates the best plan on
  its own, and the label says which steps would need legal authority
  in the real world. Protocol takeover of a real drone needs that
  drone's protocol knowledge and authority; this project stores no
  protocol frames, keys, or code that talks to a real drone.
- **Autonomous-action limits (v1.4):** human confirmation is no
  longer required IN SIMULATION - that is the point of this version.
  But simulation is not the real world: real RF or weapons actions
  still need legal authority and licensed hardware, and AEGIS has
  neither. A human still reviews the audit log after every
  autonomous stop; the log is the oversight now, not a permission
  slip before.
- **Daily-watch limits (v1.4):** the watch reads public sources only
  (NVD, CISA KEV, The Hacker News, BleepingComputer - no keys, no
  sign-ins). Scores come from keyword matching on public titles and
  descriptions, not from a human analyst: a HIGH score means "look
  at this", not "this will hurt you". A source that cannot be reached
  is marked OFFLINE in the briefing - AEGIS never fakes live data and
  never invents a threat. GitHub Advisory Database was tested live
  and DROPPED: unauthenticated requests from this machine are
  rate-limited to 0 by the shared egress IP, and AEGIS uses no keys
  by design. NVD without a key allows 5 requests per 30 seconds; the
  daily watch makes one NVD request per run.

Real use also needs: legal authority, integration with the machines'
authorised control systems, trained human operators, and regular
testing (like a fire drill).

## How to run

Python 3, standard library only. No installs needed.

```bash
cd aegis-guardian
python3 main.py --list-scenarios
python3 main.py --scenario rogue-ai-replication
python3 main.py --scenario drone-swarm
python3 main.py --scenario robot-dog
python3 main.py --scenario benign-delivery
python3 main.py --scenario quantum-intercept
python3 main.py --scenario global-watch
python3 main.py --scenario rogue-drone-takeover
python3 main.py --scenario daily-watch
python3 main.py --scenario daily-target
python3 main.py --scenario hunt-report
python3 main.py --scenario self-harden
python3 main.py --global-watch-live
python3 main.py --daily-watch
python3 main.py --all
```

`--scenario global-watch` runs the air-traffic scan on clearly-marked
SAMPLE data (no internet needed). `--global-watch-live` fetches the
REAL live OpenSky feed for southern Pakistan; if the API cannot be
reached it falls back to marked sample data and says so.

`--daily-watch` runs the autonomous daily threat watch: it fetches
the public threat sources (NVD, CISA KEV, The Hacker News,
BleepingComputer), scores new AI threats, adds a tripwire for every
HIGH or CRITICAL item, TARGETS every CRITICAL/HIGH threat through
the full 6-phase cycle in simulation (v1.5 — one incident file per
threat, status ELIMINATED or OUT OF REACH — ALERTED WITH EVIDENCE),
collects hard evidence and DRAFTS anonymous reports for READY
threats (v1.6), SEALS every evidence pack and draft report in the
vault and VERIFIES every seal (v1.7 — a changed seal is a TAMPERED
alert and a RED incident), HARDENS itself against attacks on AEGIS
itself (v1.7 — the security level rises by one when something new
appears), updates the local blocklist (`blocklist.json`) with the
day's indicators, checks whether any targeted threat reappeared
inside its 7-day verify window, and writes
`briefings/YYYY-MM-DD.md` plus `threats.json`. Run it once a day
(for example from a cron job) and AEGIS reads the news — and acts
on it — on its own.

## Public data sources (v1.2)

| Source | Covers | Key needed? | Live? |
|---|---|---|---|
| OpenSky Network (`opensky-network.org`) | Live aircraft positions (ADS-B) | No | Yes, tested live |
| USGS Earthquake Feed (`earthquake.usgs.gov`) | Earthquakes magnitude 2.5+ (past day) | No | Yes, tested live |

The registry lives in `aegis/osint.py` (`PublicSourceRegistry`).
Only aircraft with their transponder ON appear in ADS-B data.

Run the tests:

```bash
python3 -m unittest discover -s tests -v
```

## Scenarios

| Scenario | What happens | Result |
|---|---|---|
| `rogue-ai-replication` | A rogue AI copies itself to 3 servers | RED — isolated, shut down, verified clean |
| `drone-swarm` | 3 armed drones enter a school no-fly zone | RED — network cut, evidence reports for the authorities |
| `robot-dog` | An armed robot dog arms its weapon near people | RED — network cut, evidence report for the authorities |
| `benign-delivery` | A normal delivery drone flies its route | GREEN — no action, nothing shut down |
| `quantum-intercept` | A rogue AI breaks RSA keys with a quantum computer (simulated) | RED — 1 min-cut link isolates both copies, RSA flagged, hybrid PQC re-key, stopped |
| `global-watch` | Public air traffic over southern Pakistan; a hostile aircraft squawks 7500 in a school no-fly zone | RED — aviation authorities alerted, normal traffic untouched |
| `rogue-drone-takeover` | A hostile drone with a known protocol flies toward a crowd; a police counter-drone unit is on site | RED — engine invents ranked plans incl. the Triple Lock, chosen plan simulated to a forced landing |
| `daily-watch` | AEGIS reads its own simulated threat feed, adds a tripwire for the HIGH item, and stops the agent that shows the new behaviour — on its own | RED — tripwire added automatically, agent stopped, verified clean |
| `daily-target` | AEGIS targets two simulated daily threats through the full cycle: a CRITICAL fake agent kit stealing API keys, and a HIGH attack on another company's cloud | RED — kit ELIMINATED in simulation (stopped, C2 isolation plan), cloud attack OUT OF REACH — ALERTED WITH EVIDENCE |
| `hunt-report` | AEGIS hunts with hard evidence first: a fake MCP server kit with 2 independent sources and a CVE, and an AI agent update with 1 source and no indicators | RED — kit READY TO REPORT (anonymous draft report for GitHub), update INSUFFICIENT EVIDENCE (watching) |
| `self-harden` | A sealed evidence pack is tampered with and two attacks on AEGIS itself arrive (a PyPI supply-chain attack and an agent hijack) | RED — vault check flags TAMPERED, security level rises 1 → 2, new tripwires SELF_SUPPLY_CHAIN + SELF_AGENT_ATTACK, attacker stopped |

## Project layout

```
main.py                  CLI entry point
aegis/
  __init__.py            package, version
  config.py              tripwire weights, threat levels, response targets,
                         Bayesian likelihood ratios, PREVENT checks
  entities.py            RogueAI, Agent, Drone, RobotDog, BenignDrone,
                         Aircraft (v1.2, ADS-B)
  watcher.py             Phase 1 WATCH - tripwire engine + Bayesian scoring
  tracer.py              Phase 2 TRACE - threat map
  graphcut.py            v1.1 min-cut isolation (Edmonds-Karp max-flow)
  quantum.py             v1.1 simulated QRNG, PQC crypto registry, Grover
                         search simulator, quantum sensing models
  osint.py               v1.2 live public data: OpenSky ADS-B client,
                         threat rules (squawk codes, no-fly zones),
                         public-source registry, region scan
  outofthebox.py         v1.3 out-of-the-box engine: 12 neutralisation
                         primitives, ranked planner (incl. Triple Lock),
                         legality label, borrowed hands, plan simulation
  threat_intel.py        v1.4 autonomous daily watch: public threat
                         sources (NVD, CISA KEV, RSS feeds), keyword
                         scoring, auto-tripwires, daily briefings;
                         v1.5 blocklist path + targeting hook
  daily_target.py        v1.5 daily target and eliminate: reach
                         classification (ELIMINATED vs OUT OF REACH),
                         threat entities from intel items, out-of-the-box
                         plan per threat, recommended actions, blocklist
                         (add / hit / reappearance), idempotent targeting
  evidence.py            v1.6 hard evidence first: corroboration by 2+
                         independent sources, evidence score 0-100,
                         threshold 60, evidence packs (JSON)
  report.py              v1.6 global authority mapping, anonymous draft
                         reports (DRAFT ONLY, never sent), anonymity
                         check (refuses any report with personal
                         identity)
  evidence_vault.py      v1.7 evidence vault: SHA-256 seals in a hash
                         chain (tamper-evident ledger), mode 0600,
                         daily integrity check, TAMPERED RED incident
  self_harden.py         v1.7 self-hardening: security level that rises
                         by one when a NEW attack on AEGIS itself
                         appears (supply chain, agent attack, account
                         takeover, tampered vault) - new tripwire +
                         blocklist, level never goes down
  authorities.json       v1.6 global abuse / takedown contacts, all
                         verified live 4 Dec 2026 (GitHub, Cloudflare,
                         MSRC, Safe Browsing, NCCIA, FIA, CISA, NCSC,
                         CERT-In, ACSC, ENISA route, WHOIS fallback)
  isolator.py            Phase 3 ISOLATE - min-cut strategy (block-all
                         fallback) + firewall commands as text prepared
                         by AEGIS (never run); aircraft are only flagged
                         to air-traffic control, never "isolated"
  stopper.py             Phase 4 STOP - simulated shutdown / evidence reports
                         (aircraft: alert to aviation authorities only);
                         acts on its own in v1.4, audit-logged
  verifier.py            Phase 5 VERIFY - 7-day watch for reappearance
  incident.py            incident record, JSON + plain-text reports
  guardian.py            the master loop (all 6 phases) + autonomous
                         action (v1.4) + post-quantum response +
                         quantum sensing notes
simulator/
  scenarios.py           the 11 scenarios (incl. daily-watch, v1.4,
                         daily-target, v1.5, hunt-report, v1.6, and
                         self-harden, v1.7)
  run_scenario.py        scenario runner
tests/
  test_watcher.py        tripwires, scoring, levels, Bayesian scoring
  test_guardian.py       full pipeline, autonomous stop, benign case
  test_verifier.py       reappearance detection
  test_scenarios.py      all scenarios + helpers
  test_quantum.py        v1.1 QRNG, PQC registry, Grover, quantum sensing
  test_graphcut.py       v1.1 Edmonds-Karp + min-cut on threat maps
  test_osint.py          v1.2 OpenSky parsing, threat rules, offline mode,
                         cache, source registry, global-watch scenario
  test_outofthebox.py    v1.3 primitives, planner ranking, Triple Lock,
                         legality label, borrowed hands, takeover scenario
  test_threat_intel.py   v1.4 keyword scoring, parsers, offline fallback,
                         auto-tripwires, daily-watch run
  test_daily_target.py   v1.5 reach classification, recommended actions,
                         indicators + blocklist, targeting end to end,
                         idempotency, upgrade path (seen-but-untargeted),
                         reappearance, briefing action lines
  test_hunt_report.py    v1.6 corroboration + evidence scoring, threshold,
                         authority mapping, anonymous draft reports,
                         anonymity check (email / phone / CNIC /
                         reported-by / first-person), idempotency,
                         briefing evidence section
  test_evidence_vault.py v1.7 seal / verify round-trip, tamper
                         detection, hash-chain break, 0600
                         permissions, manifest handling, tamper
                         incident
  test_self_harden.py    v1.7 level rises on a new self-attack pattern
                         (and on a tampered vault), no rise on
                         ordinary threats or repeats, new-variant
                         rise, tripwire + blocklist growth, briefing
                         sections, full daily-watch run
CHANGELOG.md             version history
UPGRADES.md              future upgrade suggestions beyond v1.1
incidents/               incident reports (created when scenarios run)
briefings/               daily threat briefings (created by --daily-watch)
threats.json             seen threats + auto-tripwires (created by
                         --daily-watch; never committed)
blocklist.json           v1.5 defence blocklist: domains, repos, IPs and
                         CVEs from targeted threats (created by
                         --daily-watch; never committed)
evidence/                v1.6 evidence packs (one JSON per targeted
                         threat, created by --daily-watch; never
                         committed)
reports/                 v1.6 anonymous DRAFT takedown / abuse reports
                         (one Markdown file per READY threat, created
                         by --daily-watch; never sent, never committed)
identity_blocklist.json  v1.6 local-only identity strings for the
                         anonymity check (created on the reporter's own
                         machine; never committed, never sent)
vault-manifest.json      v1.7 the vault ledger: one SHA-256 seal per
                         sealed file, hash-chained in order (created
                         by --daily-watch; never committed)
self_harden_state.json   v1.7 the security level, the attack keywords
                         seen per pattern, tampered days and the full
                         hardening history (created by --daily-watch;
                         never committed)
aegis.log                audit log (created when scenarios run)
```

## What v1.7 adds (and what it does not)

- **The evidence vault (`aegis/evidence_vault.py`).** After AEGIS
  collects hard evidence (v1.6), the evidence itself must stay
  SECURE: an attacker who can change the evidence can frame an
  innocent person, or hide a real threat. Every evidence pack and
  every draft report is sealed with SHA-256 in a hash chain: seal
  = SHA-256(previous seal + SHA-256(file contents)), kept in the
  ledger `vault-manifest.json` (git-ignored runtime output).
  Change one file and its seal breaks; change one ledger entry and
  every LATER seal breaks too. Sealed files are set to mode 0600
  (owner-only). Every daily run seals new files and then VERIFIES
  the whole vault: it re-hashes every sealed file and checks the
  chain. A mismatch is a TAMPERED result - AEGIS raises a RED
  incident (status TAMPERED_DETECTED) and says so at the top of
  the briefing, in exact words: "TAMPERED ALERT: the seal on
  <file> does NOT match the vault ledger - the file was changed
  after it was sealed. Treat as an attack on AEGIS itself." AEGIS
  never silently re-seals a tampered file: the seal stays broken
  until a human checks what changed.
- **Self-hardening (`aegis/self_harden.py`).** A guardian is a
  target: if some agent tries to hack AEGIS (or the operator it
  protects), AEGIS must get HARDER every day. Every daily run it
  reviews attacks against ITSELF and its operator - supply-chain
  attacks on the tools it uses (Python, PyPI, GitHub,
  dependencies), AI-agent attacks (prompt injection, agent
  hijack, rogue AI), account-takeover patterns (stolen
  credentials, tokens, API keys), attacks on the tools
  themselves, and ANY tampered evidence vault. When a NEW pattern
  appears, or a NEW variant of a known pattern (a keyword AEGIS
  has not seen for that pattern before), or the vault is
  tampered, the security level RISES BY ONE and the defences
  tighten: a new tripwire for the attack keywords (SELF_SUPPLY_
  CHAIN, SELF_AGENT_ATTACK, ...), the attack's indicators onto
  the blocklist, and a log entry saying what hardened and why.
  The level never goes down on its own - the guardian only ever
  gets harder. A day with no new attack on AEGIS itself leaves
  the level unchanged (a repeat of yesterday's attack is not a
  new lesson). The state lives in `self_harden_state.json`
  (git-ignored runtime output): the level, the keywords seen per
  pattern, the tampered days, and the full hardening history. The
  briefing gains an "Evidence vault integrity" section and a
  "Self-hardening" section, and `python3 main.py --daily-watch`
  prints the integrity result and the security level.
- **New scenario `self-harden`.** A sealed evidence pack is
  tampered with (edited after sealing) and two attacks on AEGIS
  itself arrive (a PyPI supply-chain attack and an agent hijack):
  the vault check flags TAMPERED, the security level rises 1 →
  2, new tripwires SELF_SUPPLY_CHAIN + SELF_AGENT_ATTACK are
  added, the attack's indicator goes on the blocklist, and the
  attacker (disable_monitoring + forbidden_access) is stopped.
  No network in tests.
- **What v1.7 does NOT add:** prevention. Sealing PROVES
  tampering; it does not stop a determined attacker with full
  access to this machine - such an attacker can delete the vault
  itself (files + ledger together). What sealing gives is
  DETECTION: any change to a sealed file is caught the next
  morning, and the alarm is raised. Real protection also needs
  backups kept somewhere the attacker cannot reach - that is
  outside this version. The security level is a ladder of
  hardening steps, not a promise that AEGIS cannot be beaten.

## What v1.6 adds (and what it does not)

- **Hunt and report — global, evidence first
  (`aegis/evidence.py`, `aegis/report.py`,
  `aegis/authorities.json`).** v1.5 targeted threats on AEGIS's own
  side. v1.6 goes after threats on OTHER people's servers worldwide
  — legally. For every targeted CRITICAL/HIGH threat AEGIS collects
  HARD EVIDENCE first: exact indicators (URL, domain, IP, repo,
  CVE id) and the same threat confirmed by 2+ INDEPENDENT sources
  (different feeds, or a feed plus an official advisory). Evidence
  score 0-100: +25 per independent source (max 50), +10 per
  indicator type present (max 40), +20 when an official advisory
  (NVD / CISA KEV / CVE) backs it. Threshold 60: score >= 60 is
  READY TO REPORT; below is INSUFFICIENT EVIDENCE — the threat
  stays on the 7-day watch and is re-checked the next day, because
  a second source tomorrow can raise its score. Evidence packs are
  saved as JSON in `evidence/` (git-ignored runtime output).
- **The global authority directory (`aegis/authorities.json`,
  committed).** Public, well-known abuse / takedown contacts,
  every one verified live from public pages on 4 Dec 2026: GitHub
  abuse form, Cloudflare abuse form, Microsoft MSRC (portal +
  secure@microsoft.com), Google Safe Browsing (phishing + malware
  forms), Pakistan NCCIA (helpline 1799 + complaint portal) and
  FIA (general complaints), US CISA (report@cisa.gov), UK NCSC
  (report@phishing.gov.uk + scam-site form), India CERT-In
  (incident@cert-in.org.in + portal), Australia ACSC (ReportCyber
  on cyber.gov.au), and the EU route (ENISA takes no public
  reports — the national CSIRT of the affected member state
  decides). The fallback is the hosting provider / registrar abuse
  desk, found via WHOIS — never guessed. The directory maps threat
  type + platform + country to the right authority: a GitHub repo
  goes to GitHub, a Microsoft product flaw goes to MSRC, a named
  victim country goes to that country's national authority, a
  malicious URL goes to Google Safe Browsing (browser warning)
  with Cloudflare as a secondary. Two contacts were deliberately
  NOT included as email routes: Cloudflare abuse email (Cloudflare
  says emailed complaints are generally not processed — the form
  is the route) and a GitHub abuse email (GitHub publishes none —
  the form is the route).
- **Anonymous draft reports (`reports/`, git-ignored runtime
  output).** For every READY threat AEGIS drafts a takedown /
  abuse report as text (Markdown + a plain email body in one
  file): what happened, the evidence list with links and dates,
  the evidence score, the indicators, exactly what AEGIS asks the
  authority to do (take down / block / investigate), and the
  anonymous reporter line — "Reported anonymously via AEGIS
  Guardian (automated defensive threat-intelligence system)". The
  report describes the THREAT only, never the reporter.
- **AEGIS NEVER sends anything.** Every report file says DRAFT —
  NOT SENT, and carries a short "How to send anonymously" note:
  send it through the authority's anonymous tip / abuse form,
  never from a personal email account, never add personal details.
  A human checks the draft and sends it themselves — or does not
  send it at all.
- **The anonymity check (`aegis/report.py`).** Before ANY report
  or evidence pack is saved, the check scans its full text and
  REFUSES to save it if any personal identity is found: any email
  address, any CNIC-shaped number, any phone-like number (IPs,
  CVE ids, dates and version numbers are excluded), any "reported
  by <name>" line, any first-person reporter phrase ("my name
  is", "I live in", ...), any reporter-location phrase, and any
  string from the local identity blocklist
  (`identity_blocklist.json` — local only, git-ignored, never
  committed, never sent anywhere). No personal data is hard-coded
  in the shipped code: this code lives in a public repository, so
  the reporter's identity must not be in it. The authority's own
  published contacts (their emails and phone numbers) are allowed
  — they are public and are meant to be in the report.
- **The daily briefing gains an "Evidence & reports" section.**
  One line per CRITICAL/HIGH threat: evidence score, status
  (READY TO REPORT with the draft report file and the authority,
  or INSUFFICIENT EVIDENCE — watching until the verify date), and
  the authority the report goes to.
- **New scenario `hunt-report`.** A simulated feed: a fake MCP
  server kit with strong evidence (2 independent sources +
  CVE-2026-1234 → evidence 100, READY TO REPORT, anonymous draft
  report for GitHub) and an AI agent update with weak evidence (1
  source, no indicators → evidence 25, INSUFFICIENT EVIDENCE,
  watching). No network in tests.
- **What v1.6 does NOT add:** any sending. AEGIS still never
  emails, messages or contacts any authority, host or platform —
  it only drafts. It still never hacks, never breaks into another
  computer, never attacks. A READY report is a draft with evidence,
  not an accusation proven in court — the authority decides what
  happens. And two articles about the same threat still produce
  two reports (one per article) — dedupe by threat identity is
  future work.

## What v1.5 adds (and what it does not)

- **Daily target and eliminate (`aegis/daily_target.py`).** v1.4
  only READ the news. v1.5 makes the daily watch ACT on every new
  CRITICAL or HIGH threat: for each one AEGIS runs the full 6-phase
  guardian cycle in simulation — WATCH (already scored), TRACE
  (build a threat entity: RogueAI or Agent, with the source, URL,
  keywords and affected systems from the intel), ISOLATE (firewall
  commands as TEXT ONLY, never executed), STOP (autonomous stop,
  v1.4 rules, audit-logged), VERIFY (a 7-day watch note: the threat
  is re-checked in later daily runs), PREVENT (its indicators go on
  the blocklist — see below). Targeting is idempotent per URL: a
  threat already targeted is never targeted twice.
- **Two statuses only, in exact words.** ELIMINATED means
  "simulated — the simulated instance was isolated and stopped in
  AEGIS's sandbox, with the action plan". OUT OF REACH — ALERTED
  WITH EVIDENCE means "this threat lives on someone else's system
  that AEGIS does not control — AEGIS cannot delete it there;
  instead it wrote an evidence report and the exact recommended
  actions for the owner (for example 'update Docker', 'block this
  domain', 'disable this Copilot feature')". AEGIS never claims a
  real-world elimination that did not happen. Each targeted threat
  gets its own incident file in `incidents/` with that status, and
  the briefing lists an "AEGIS action" line per threat.
- **The defence blocklist (`blocklist.json`, git-ignored runtime
  output).** Every daily run collects malicious domains, URLs, repo
  names, IPs and CVEs from that day's intel (for example fake MCP
  server repos) and adds them to the blocklist. The watcher checks
  new intel against the blocklist first — a hit adds +25 to the
  score (capped at 100), so a threat that comes back is treated as
  more dangerous. A hit on an indicator from a targeted threat
  inside its 7-day verify window marks that threat REAPPEARED in
  the briefing.
- **Out-of-the-box plan per threat.** For each targeted
  CRITICAL/HIGH threat AEGIS asks the out-of-the-box engine for the
  best neutralisation plan for that threat type (for an agent kit:
  C2 isolation; for a rogue agent: protocol takeover) and includes
  the top plan plus its legality label in the incident and the
  briefing. Simulation only, as before.
- **The backlog is targeted too.** The first v1.5 run also targets
  HIGH/CRITICAL threats AEGIS has already SEEN but never targeted
  (everything v1.4 read before v1.5 existed) — they are rebuilt
  from `threats.json`, including the old v1.4 seen schema.
- **New scenario `daily-target`.** A simulated feed: a CRITICAL
  fake agent kit stealing API keys (ELIMINATED in simulation) and
  a HIGH attack on another company's cloud (OUT OF REACH —
  ALERTED WITH EVIDENCE). No network in tests.
- **What v1.5 does NOT add:** any real-world elimination. AEGIS
  still cannot delete a threat from someone else's system, still
  transmits no radio, still sends no code to a real machine, and
  still touches no weapon. ELIMINATED always means "in simulation".

## What v1.4 adds (and what it does not)

- **The autonomous daily watch (`aegis/threat_intel.py`).** AEGIS
  reads NEW AI threats every day on its own from public, no-key
  sources — NVD CVE API (CVEs modified in the last 2 days), CISA
  Known Exploited Vulnerabilities (entries added in the last 7
  days), The Hacker News RSS and BleepingComputer RSS (items from
  the last 3 days). Every item is scored by keyword (prompt
  injection, autonomous agent, jailbreak, rogue AI, LLM, drone
  swarm, and more) and given a severity (LOW / MEDIUM / HIGH /
  CRITICAL). Findings are deduped by URL and stored in
  `threats.json`. Run it with `python3 main.py --daily-watch` —
  once a day, for example from a cron job.
- **Auto-tripwires.** A HIGH or CRITICAL new item automatically
  becomes a watcher tripwire (`INTEL_<KEYWORD>`, weight 30–40) —
  no human approval, just an audit entry. The tripwires persist in
  `threats.json` and are re-registered on the next run. The
  `daily-watch` scenario proves it end to end with simulated feed
  items (so tests never need the network).
- **The human-first gates are removed.** A RED stop is done by
  AEGIS alone in simulation; firewall commands are prepared
  without waiting for approval; the best neutralisation plan is
  chosen and simulated on its own. Legality stays as a factual
  label on every plan (see below). Every autonomous action is
  written to the audit log for review AFTER. `RequiresHumanConfirmation`
  and `confirm_red_stop` are retired; `--auto-confirm` is retired
  too (kept only so old commands do not break).
- **What v1.4 does NOT add:** any real radio transmission, any code
  that talks to a real machine, or any weapon. Real RF or weapons
  actions still need legal authority and licensed hardware, and
  AEGIS has neither. GitHub Advisory Database was tested live and
  DROPPED from the watch: unauthenticated requests from this
  machine are rate-limited to 0 by the shared egress IP, and AEGIS
  uses no keys by design.

## What v1.3 adds (and what it does not)

- **The out-of-the-box engine (`aegis/outofthebox.py`).** A library
  of 12 real, documented defensive techniques (control-link jamming,
  GNSS spoofing, protocol takeover, C2 isolation, failsafe
  triggering, decoy landing beacon, interceptor / net drone, Remote
  ID operator tracing, manufacturer kill / geofence, sensor
  overload, automated defence trigger, area warning broadcast),
  each with its requirements, legality, effectiveness,
  collateral risk, feasibility and actor (SELF = AEGIS does it
  alone, BORROWED = needs authorities / a human / outside
  hardware). A creative planner searches singles and combinations
  of 2–3, scores them as (effectiveness × feasibility) against
  (collateral risk + legality penalty + time), and returns them
  ranked — always including the novel **Triple Lock** (jam + spoof
  + C2 cut at once). The score knows the difference between a
  technique that STOPS a machine and one that only helps (tracing,
  warning), and it knows an autonomous drone is not stopped by
  cutting its C2 link alone. SELF plans get a small score bonus,
  so the planner prefers AEGIS's own hands when they can solve
  the threat (see The Self-Reliance Principle above).
- **The legality label (v1.4: a fact, not a gate).** Every plan
  carries its legality: civilian-legal plans run for anyone,
  authority-only plans (jamming, spoofing, protocol commands) are
  labelled NEEDS AUTHORITY — doing them without authority is
  illegal in most countries, including Pakistan — and sensor
  overload is military-only. v1.4 no longer blocks a plan on this
  label: the best plan is chosen and simulated on its own, and the
  label says which steps would need legal authority in the real
  world. The report always shows at least one labelled plan, so
  nothing is hidden.
- **Borrowed hands.** Every incident report says who can execute
  the chosen plan: the human operator, the police / a licensed
  counter-drone authority, or military command only. AEGIS is the
  brain; the hands are borrowed (see The Brain Principle above).
  It also separates "Done by AEGIS itself" from "Needs others",
  because AEGIS does everything it can alone first (see The
  Self-Reliance Principle above).
- **New scenario `rogue-drone-takeover`.** A hostile drone with a
  known protocol flies toward a crowd; a police counter-drone unit
  is on site. The engine produces ranked plans including the Triple
  Lock, the chosen plan is simulated to a forced landing, and the
  military-only plan is shown as NEEDS AUTHORITY. The drone-swarm
  scenario now lists ranked plans in its report too.
- **What v1.3 does NOT add:** any real radio transmission, any code
  that talks to a real drone, or any weapon. AEGIS plans and
  simulates only. The hands that execute a plan are always human or
  authorised systems outside AEGIS.

## What v1.2 adds (and what it does not)

- **Live public air traffic (OSINT).** The OpenSky public ADS-B feed
  is fetched live (no key, cached 60 s so the rate limit is
  respected). Aircraft are checked against public rules: squawk 7500
  (hijack), 7700 (emergency), 7600 (radio failure), no-fly-zone
  entry, no callsign while low and fast, and steep descent while low.
- **Public-source registry.** OpenSky (live aircraft) and the USGS
  earthquake feed, each with a live/unreachable status check.
- **Global-watch scenario.** Scans southern Pakistan, injects one
  SIMULATED hostile aircraft (squawk 7500 in a school no-fly zone),
  raises RED, alerts the aviation authorities, and leaves normal
  traffic alone. `--global-watch-live` runs it on the real feed.
- **What v1.2 does NOT add:** real radar. ADS-B only shows aircraft
  with their transponder ON. Military, stealth and transponder-off
  targets are invisible, and AEGIS cannot physically stop any
  aircraft — it alerts the authorities, who act.

## What v1.1 adds (and what it does not)

- **QRNG (simulated).** A quantum random source interface used for
  unpredictable monitor scheduling, so an adversary cannot time an
  attack between checks. v1.1 uses OS entropy behind the interface;
  production needs a certified QRNG chip.
- **Post-quantum crypto readiness.** A crypto-agility registry
  (RSA-2048 / ECC-P256 flagged QUANTUM-VULNERABLE; ML-KEM-768,
  ML-DSA-65, HYBRID-X25519-ML-KEM-768 safe). Algorithms swap by
  name, without code changes. The hybrid exchange is SIMULATED with
  hashes — production must use a certified ML-KEM library.
- **Grover's search (simulated, 4 qubits).** A real state-vector
  simulator that finds a marked threat pattern among 16 items in 3
  steps with ~96% probability, and a helper that searches the
  incident log for a threat fingerprint.
- **Quantum sensing (simulated).** Detection-probability models for
  classical vs quantum-enhanced radar (6 dB quantum-illumination
  advantage). In the drone scenario, quantum radar detects at 38%
  vs classical 13% at 8 km, and reaches 90% detection 4.08 km out
  vs 2.89 km — earlier warning, more time to act.
- **Min-cut isolation.** Edmonds-Karp max-flow finds the smallest set
  of links to cut. In `quantum-intercept`, both rogue copies share
  one gateway, so ONE link cut isolates both. Falls back to block-all
  when no finite cut exists. Min-cut never cuts more than block-all.
- **Bayesian tripwire scoring.** Each tripwire has a likelihood ratio;
  Bayes' rule gives P(threat). One weak signal alone (one compute
  spike, one forbidden access) stays low and cannot escalate to
  ORANGE/RED. Combined strong evidence reaches 0.97–0.999 and the
  score level stands. The benign drone stays at the 0.02 prior.

What v1.1 does NOT change: the impossibility theorems. Quantum
computing makes some calculations faster; it does not make a perfect
cut-off possible, and it does not make an AI provably safe.

## How the algorithm works (short version)

1. **PREVENT** — startup checks: sandbox on? kill switch present?
   audit log active? monitor separate? v1.1 adds two quantum
   checks: post-quantum crypto migration status, and QRNG availability
   for unpredictable monitor scheduling. v1.2 adds one more: the live
   OSINT feed (OpenSky) is reachable. v1.4 replaced the retired
   human-approval check with the audit-log check (every autonomous
   stop is recorded for review after). If a check fails, AEGIS
   warns loudly and keeps going, because the guarded system must be
   fixed before real use.
2. **WATCH** — every behaviour event is checked against 10 tripwires
   (self-replication, forbidden access, weapon arming, geofence
   breach, mass outbound calls, disabling monitoring, compute spike,
   targeting civilians, quantum key break, OSINT threat). Threat score = sum of fired
   tripwire weights. Score 0 = GREEN, 1–24 = YELLOW, 25–49 = ORANGE,
   50+ = RED. v1.1 also reports a Bayesian P(threat): one weak signal
   alone cannot escalate to ORANGE/RED; combined strong evidence can.
3. **TRACE** — a map is built: every entity, IP and cloud account,
   marked CONFIRMED / SUSPECTED / CLEAN.
4. **ISOLATE** — the network is cut (simulated). v1.1 uses MIN-CUT:
   the smallest set of links whose removal separates the rogue nodes
   from the clean network (a shared gateway is cut once, not once per
   machine). Keys are still revoked, DNS still cut, cloud accounts
   still frozen for every confirmed entity. If no finite cut exists,
   the old block-all strategy runs instead. Firewall commands are
   also written out as text prepared by AEGIS. AEGIS never
   runs them itself.
5. **STOP** — controlled systems are shut down (simulated). For
   systems we do not control, AEGIS builds an evidence report for
   the owner or the authorities instead of acting. v1.4: AEGIS acts
   on its own — no human confirmation is asked for, and every stop
   is audit-logged for review after.
6. **VERIFY** — 7-day watch (accelerated in simulation). If the same
   fingerprint (file hash, process, IP, behaviour) appears again,
   AEGIS goes back to TRACE and repeats once.

Every action is written to the incident record and the audit log
with a timestamp.

## 10–20 year roadmap

- **v1.0 — 2026: simulation.** The foundation. Tripwires, scoring,
  isolation, shutdown, verification, audit log. All tested.
- **v1.4 — 2026: autonomous daily watch (this version).** AEGIS
  reads new AI threats every day on its own from public sources,
  adds tripwires for HIGH/CRITICAL items by itself, and acts on its
  own in simulation — no human confirmation, audit-logged for
  review after. Still a simulation; the maths limits are unchanged.
- **v1.2 — 2026: global watch.** Live public data:
  OpenSky ADS-B aircraft feed, public-source registry, threat rules
  for squawk codes and no-fly zones, the global-watch scenario
  (offline sample mode by default, `--global-watch-live` for the real
  feed). Still a simulation for anything it cannot see or own; the
  maths limits are unchanged.
- **v1.1 — 2026: quantum upgrade.** Simulated QRNG,
  post-quantum crypto readiness, Grover search simulator, quantum
  sensing models, min-cut isolation, Bayesian scoring, and the
  quantum-intercept scenario. Still a simulation; the maths limits
  are unchanged.
- **v2 — real network monitoring.** Connect to real logs and a SIEM
  (security information system). Real process monitors, real firewall
  APIs (autonomous action, audit-logged). More tripwires from real incident data.
- **v3 — drone and RF sensor integration.** Radar, radio-frequency
  detectors and cameras feed real drone and robot sightings into the
  watcher. Geofence data becomes live. First field tests with
  authorities in a controlled area.
- **v4 — certified hardware + legal framework.** Hardened, certified
  hardware, formal safety review, clear legal authority for
  isolation and shutdown, trained operators, regular drills. Only
  then is AEGIS a real guardian, not a simulation.

## Licence

Free to use for defensive safety research and learning. Never use it
to attack a system you do not own.
