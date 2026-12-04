# AEGIS Changelog

## v1.7.0 "Evidence Vault & Self-Hardening" — 4 December 2026

After finding hard evidence first, the evidence itself must be
kept SECURE - and if some agent tries to hack AEGIS, AEGIS must
get harder and harder every day. That is what this version does:
the evidence vault seals every pack and draft report in a
tamper-evident hash chain and verifies it every morning, and the
guardian raises its own security level by one whenever a new
attack on itself appears. Sealing proves tampering; it does not
stop an attacker with full machine access - detection is the
protection, and the alarm is raised.

### Added
- `aegis/evidence_vault.py` (new):
  - Seal: SHA-256 of the file contents, chained - seal =
    SHA-256(previous seal + SHA-256(contents)) - in the ledger
    `vault-manifest.json` (git-ignored runtime output). The
    ledger is append-only: a file whose contents legitimately
    changed (a pack whose score grew) gets a NEW entry chained
    after the old one, never an edited one. Sealed files are set
    to mode 0600 (owner-only).
  - `seal_vault()`: seals every file in evidence/ and reports/
    that is not yet sealed (idempotent - a second sweep seals
    nothing new).
  - `verify_vault()`: re-hashes every sealed file, checks the
    chain link by link (each entry's previous_seal AND its own
    seal recomputed), and reports {"ok", "checked", "tampered",
    "missing", "chain_ok", "unsealed"} - unsealed files (written
    outside the vault) are noted, not counted as tampered.
  - `raise_tamper_incident()`: a TAMPERED vault raises a RED
    incident (status TAMPERED_DETECTED, score 100) with the
    exact alert text per file: "TAMPERED ALERT: the seal on
    <file> does NOT match the vault ledger - the file was changed
    after it was sealed. Treat as an attack on AEGIS itself."
  - Wired into the save steps: `collect_evidence()` and
    `draft_report()` seal the pack / draft report right after
    writing it.
- `aegis/self_harden.py` (new):
  - Self-attack patterns (word-boundary matching): supply-chain
    (supply chain, PyPI, malicious package, typosquat, dependency
    confusion, GitHub action, ...), agent-attack (prompt
    injection, agent hijack, autonomous agent, rogue AI,
    jailbreak), account-takeover (stolen credentials / tokens /
    API keys, session hijack), tool-attack (GitHub breach,
    backdoored library, Python vulnerability, ...).
  - `harden()`: one daily step. The level rises BY ONE when
    something NEW appears - a pattern never seen, a new variant
    (a keyword not seen before for a known pattern), or a
    tampered vault. A repeat leaves the level unchanged. On a
    rise: a tripwire for each newly hardened pattern
    (SELF_SUPPLY_CHAIN, SELF_AGENT_ATTACK, ... - weight 40),
    the matched items' indicators onto the blocklist, and a log
    entry with the reasons. The level never goes down on its own.
  - State in `self_harden_state.json` (git-ignored runtime
    output): level (starts at 1), keywords seen per pattern,
    tampered days, full hardening history.
- `aegis/threat_intel.py`: `run_daily_watch()` now seals the
  vault, verifies it (TAMPERED raises the RED incident), and
  hardens - in that order - and the briefing gains an "Evidence
  vault integrity" section and a "Self-hardening" section
  (security level, what hardened, why), plus matching lines in
  "What AEGIS did on its own". The summary dict carries
  "sealed", "integrity", "tamper_incident_id" and
  "self_hardening".
- `simulator/scenarios.py`: new `self-harden` scenario (11th) -
  a sealed evidence pack is tampered with (edited after sealing)
  and two attacks on AEGIS itself arrive (PyPI supply-chain
  attack, agent hijack): the vault check flags TAMPERED, the
  level rises 1 -> 2, tripwires SELF_SUPPLY_CHAIN +
  SELF_AGENT_ATTACK are added, the attack's indicator goes on
  the blocklist, and the attacker (disable_monitoring +
  forbidden_access) reaches RED and is stopped. Simulated feed,
  no network.
- `main.py`: `--daily-watch` now prints the vault integrity
  result (sealed count, checked count, OK or TAMPERED with the
  exact alert lines + the tamper incident id) and the
  self-hardening result (security level, whether it rose, the
  reasons, new tripwires, indicators blocked).
- `.gitignore`: `vault-manifest.json`, `self_harden_state.json`
  (runtime outputs, never committed).
- Tests: `tests/test_evidence_vault.py` (new, 9 tests) +
  `tests/test_self_harden.py` (new, 11 tests) + scenario test in
  `tests/test_scenarios.py` + count updates in
  `tests/test_outofthebox.py`. Full suite 220/220 pass; all 11
  scenarios run (10 RED/STOPPED, 1 GREEN).

### Honest limits (v1.7)
- Sealing PROVES tampering; it does not PREVENT it. An attacker
  with full access to this machine can delete the vault itself
  (files + ledger together) - then there is nothing left to
  verify. Detection is the protection here, not prevention, and
  the alarm is raised the next morning. Real protection also
  needs backups kept somewhere the attacker cannot reach.
- The security level is a ladder of hardening steps (new
  tripwires, new blocklist entries), not a promise that AEGIS
  cannot be beaten. A new attack variant AEGIS has never seen
  the keywords for is not recognised until the next day's intel
  names it.

## v1.6.0 "Hunt and Report — Global, Evidence First" — 4 December 2026

The daily watch now hunts threats on OTHER people's servers
worldwide — legally. Hard evidence FIRST: a threat is reported
only when its evidence score reaches 60 (the same threat confirmed
by 2+ independent sources, with exact indicators). Then AEGIS
DRAFTS an anonymous takedown / abuse report for the right authority
in the right country — and never sends it. Reports carry NO name at
all: no name, no email, no phone, no location of the reporter, so
reporting a threat cannot get the reporter in trouble. This version
was built after the user corrected the first design ("reports must
NOT be in my name — send anonymously, keep my identity completely
hidden, it could get me in trouble") and after real offensive
hacking was refused (illegal, including Pakistan PECA). The legal
way to stop a threat on someone else's server is evidence first,
then a report to the authority that can take it down.

### Added
- `aegis/evidence.py` (new):
  - Corroboration: the same threat confirmed by 2+ INDEPENDENT
    sources. Two items are the same threat when they share an exact
    indicator (CVE id, domain, repo, IP) or at least 3 distinctive
    words. Two stories on the SAME source never count as two
    (different `source` values only).
  - Evidence score 0-100: +25 per independent source (max 50), +10
    per indicator type present (domains / repos / IPs / CVEs, max
    40), +20 when an official advisory backs it (source is NVD or
    CISA KEV, or a CVE id is present). Capped at 100.
  - Threshold 60: >= 60 is READY TO REPORT; below is INSUFFICIENT
    EVIDENCE — the threat stays on the 7-day watch and is re-checked
    the next day (evidence can grow: a second source tomorrow can
    raise the score).
  - Evidence packs as JSON in `evidence/` (git-ignored runtime
    output): threat URL, title, severity, evidence score, status,
    sources with links and dates, indicators, official-advisory
    flag, recommended action, verify-until date. Idempotent per day:
    a second run returns the same pack unless the score grew. The
    pack describes the THREAT only — the anonymity check runs on
    it before it is saved.
- `aegis/authorities.json` (new, committed): global abuse /
  takedown directory, every contact verified live from public
  pages on 4 Dec 2026 — GitHub abuse form, Cloudflare abuse form,
  Microsoft MSRC (portal + secure@microsoft.com), Google Safe
  Browsing (phishing + malware forms), Pakistan NCCIA (helpline
  1799 + complaint portal) and FIA (general complaints portal),
  US CISA (report@cisa.gov), UK NCSC (report@phishing.gov.uk +
  scam-site form), India CERT-In (incident@cert-in.org.in +
  portal), Australia ACSC (ReportCyber on cyber.gov.au), EU route
  (ENISA takes no public reports — the national CSIRT of the
  affected member state decides; the CRA Single Reporting Platform
  is manufacturers-only), and the hosting / registrar fallback
  (abuse contact from WHOIS, never guessed). Deliberately NOT
  included as email routes: Cloudflare abuse email (Cloudflare
  says emailed complaints are generally not processed) and a
  GitHub abuse email (GitHub publishes none).
- `aegis/report.py` (new):
  - `authority_for()`: maps threat type + platform + country to
    the right authority — GitHub repo → GitHub; Microsoft product
    → MSRC; named victim country → that country's national
    authority; malicious URL → Google Safe Browsing (browser
    warning) with Cloudflare as a secondary; anything else → the
    WHOIS fallback. A malicious domain always adds Google Safe
    Browsing and Cloudflare as secondaries.
  - `draft_report()`: writes `reports/YYYY-MM-DD-<slug>.md`
    (Markdown + plain email body in one file): what happened,
    evidence with links and dates, evidence score, indicators,
    exactly what AEGIS asks the authority to do (take down /
    block / investigate), the anonymous reporter line, and a "How
    to send anonymously" note (authority's anonymous tip / abuse
    form, never a personal email account, never add personal
    details). DRAFT ONLY — AEGIS never sends anything. Idempotent:
    a READY threat is never re-drafted; below-threshold packs
    raise ValueError (no report is written).
  - `check_anonymity()`: before ANY report or evidence pack is
    saved, the full text is scanned and the save is REFUSED when
    any personal identity is found — any email address, any
    CNIC-shaped number, any phone-like number (10-15 digits; IPs,
    CVE ids, dates and version numbers excluded), any "reported
    by <name>" line, any first-person reporter phrase, any
    reporter-location phrase, and any string from the local
    identity blocklist (`identity_blocklist.json` — local only,
    git-ignored, never committed, never sent). No personal data is
    hard-coded in the shipped code. The authority's own published
    contacts are allowed (they are public and meant to be there).
- `aegis/threat_intel.py`: `run_daily_watch()` now collects
  evidence for every targeted threat (new ones plus any targeted
  before without a pack — INSUFFICIENT threats are re-checked
  every day inside their 7-day window; READY threats with a
  drafted report are never re-drafted), and the briefing gains an
  "Evidence & reports" section per CRITICAL/HIGH threat: evidence
  score, status (READY TO REPORT with the draft report file and
  the authority, or INSUFFICIENT EVIDENCE — watching), and the
  authority the report goes to.
- `simulator/scenarios.py`: new `hunt-report` scenario (10th) —
  a fake MCP server kit with strong evidence (2 independent
  sources + CVE-2026-1234 → evidence 100, READY TO REPORT,
  anonymous draft report for GitHub) and an AI agent update with
  weak evidence (1 source, no indicators → evidence 25,
  INSUFFICIENT EVIDENCE, watching). Simulated feed, no network.
- `main.py`: `--daily-watch` now prints the evidence summary
  (READY vs INSUFFICIENT, draft report paths, authorities).
- `.gitignore`: `evidence/`, `reports/`,
  `identity_blocklist.json` (runtime outputs, never committed).
- Tests: `tests/test_hunt_report.py` (new, 37 tests) + scenario
  test in `tests/test_scenarios.py` + count updates in
  `tests/test_outofthebox.py`. Full suite 199/199 pass; all 10
  scenarios run (9 RED/STOPPED, 1 GREEN).

### Honest limits (v1.6)
- A READY report is a draft with evidence, not an accusation
  proven in court — the authority decides what happens. A single
  news story is never enough to report anyone.
- AEGIS still never sends email, messages or contacts any
  authority, host or platform. It still never hacks, never breaks
  into another computer, never attacks.
- Two articles about the same threat still produce two reports
  (one per article) — dedupe by threat identity is future work.
- Authority contacts change: the directory was verified on
  4 Dec 2026 and must be re-checked before relying on it months
  later.

## v1.5.0 "Daily Target and Eliminate" — 4 December 2026

The daily watch no longer just FINDS threats — it TARGETS and
ELIMINATES them early, every day. The user asked for exactly this:
v1.4 read the news, scored it and added tripwires, but took no
action on the threats themselves. v1.5 runs every CRITICAL/HIGH
threat through the full 6-phase guardian cycle in simulation and
records one of exactly two statuses — ELIMINATED (simulated) or
OUT OF REACH — ALERTED WITH EVIDENCE. Simulation-only still
applies: nothing here transmits radio, sends code to a real
machine, or touches a weapon, and AEGIS never claims a real-world
elimination that did not happen.

### Added
- `aegis/daily_target.py` (new):
  - Reach classification: OUT OF REACH when the title/summary
    says the attack already happened on a victim's system (data
    breach / breach / breached / discloses / disclosed / victim /
    stolen data / customer data stolen, word-boundary match);
    otherwise ELIMINATED (simulated).
  - Threat entity from an intel item: RogueAI when "rogue ai"
    matched, Agent otherwise, Drone for drone/robot-dog items;
    controlled when ELIMINATED, uncontrolled when OUT OF REACH;
    deterministic id `INTEL-<8 hex of sha256(url)>`, TEST-NET
    dummy IP 203.0.113.x, events from the item's matched keywords
    (intel tripwire + mass_outbound / forbidden_access) — every
    HIGH/CRITICAL item reaches RED.
  - `target_intel_item()` / `target_intel_items()`: full Guardian
    run in simulation, out-of-the-box plan, recommended action,
    per-threat incident file (`incidents/`, status ELIMINATED or
    ALERTED_WITH_EVIDENCE, `incident.daily_target` record), 7-day
    verify window. Idempotent per URL — a second run never
    re-targets the same threat.
  - Recommended actions, in order: out-of-reach → owner reset
    accounts / tell customers / apply vendor fix; docker → update
    Docker + revoke API keys; mcp → remove fake MCP server, trusted
    sources only; copilot → apply Microsoft fix, review Copilot
    access; prompt injection → treat tool output as untrusted,
    update agent; jailbreak → update to patched version; CVE-xxxx
    → apply vendor patch; default → follow vendor fix in article,
    indicator on blocklist.
  - Blocklist (`blocklist.json`, git-ignored runtime output):
    `extract_indicators()` pulls domains / repos / IPs / CVEs from
    an item (news domains excluded), `add_indicators()` stores them
    linked to the threat they came from, `blocklist_hit()` checks
    new intel (+25 score bonus, capped at 100),
    `check_reappearances()` marks a targeted threat REAPPEARED when
    a new item hits one of its indicators inside its 7-day window.
  - Upgrade path: `candidates_from_store()` rebuilds HIGH/CRITICAL
    items seen before but never targeted (including the old v1.4
    seen schema), so the first v1.5 run targets the backlog.
- `aegis/threat_intel.py`: `run_daily_watch()` now checks every
  item against the blocklist first, targets every CRITICAL/HIGH
  threat (new + backlog), updates the blocklist, checks
  reappearances, and writes briefings with an "AEGIS action" line
  per CRITICAL/HIGH threat (STOPPED in simulation / ISOLATED /
  PLAN READY / ALERTED WITH EVIDENCE + the one most important
  recommended action), a "Defence updates" section (blocklist
  indicators added, reappeared threats), and the v1.4 sources
  section with honest offline/dropped-source notes. `blocklist_path()`
  helper added next to `threats_path()`.
- New scenario `daily-target`: simulated feed — a CRITICAL fake
  agent kit stealing API keys (ELIMINATED in simulation, C2
  isolation plan, civilian-legal) and a HIGH attack on another
  company's cloud (OUT OF REACH — ALERTED WITH EVIDENCE, evidence
  report for the owner). No network in tests.
- `main.py --daily-watch` now prints the targeting summary
  (counts by status, recommended action and plan per threat,
  blocklist indicators added, reappeared threats).
- `tests/test_daily_target.py` (new, 28 tests): reach
  classification, recommended actions, indicator extraction,
  blocklist add / hit / idempotency, entity building (RED),
  out-of-the-box plan per threat, end-to-end targeting (both
  statuses, per-threat incident files), idempotency, upgrade path,
  blocklist-hit scoring, reappearance inside/after the window,
  full daily-watch run with briefing action lines.
- Version bump to 1.5.0 (`aegis/config.py`, `aegis/__init__.py`).

### Changed
- `tests/test_scenarios.py`: 9 scenarios (was 8), new
  `test_daily_target_eliminates_kit_and_alerts_cloud`.
- `tests/test_outofthebox.py`: scenario count 8 → 9.
- `.gitignore`: `blocklist.json` added (runtime output, like
  `threats.json`).

## v1.4.0 "Autonomous Daily Watch" — 4 December 2026

AEGIS reads new AI threats every day ON ITS OWN, and it acts on
its own — the human-first gates are gone. The user asked for both,
inspired by a video about AI agents changing the internet: the
guardian must watch the news by itself, and it must not ask a human
first. Simulation-only still applies: nothing here transmits radio,
sends code to a real machine, or touches a weapon. The Brain
Principle and the Self-Reliance Principle are untouched.

### Added
- `aegis/threat_intel.py` (new):
  - Public, no-key, no-sign-in sources ONLY: NVD CVE API 2.0
    (CVEs modified in the last 2 days, one request per run — inside
    the no-key limit of 5 requests per 30 seconds), CISA Known
    Exploited Vulnerabilities JSON (entries added in the last 7
    days), The Hacker News RSS and BleepingComputer RSS (items from
    the last 3 days, parsed with stdlib `xml` only).
  - Keyword scoring for AI/agent threats (prompt injection,
    autonomous agent, agent hijack, rogue AI, model theft,
    jailbreak, AI agent, LLM, MCP, deepfake, drone swarm, and
    more — word-boundary matching, so "said" never matches "ai").
    Score 0–100, severity LOW / MEDIUM / HIGH / CRITICAL.
  - Dedupe by URL (highest score wins); findings stored in local
    `threats.json` (runtime output, git-ignored).
  - AUTO-TRIPWIRES: a HIGH or CRITICAL new item automatically
    becomes a watcher tripwire (`INTEL_<KEYWORD>`, weight 30–40,
    likelihood ratio 15) — no human approval, just an audit entry.
    Registration is idempotent, and tripwires persist in
    `threats.json` and are re-registered on the next run.
  - `run_daily_watch()` — fetch, score, dedupe, auto-tripwire,
    save `threats.json`, write `briefings/YYYY-MM-DD.md` (date,
    sources checked live vs offline, new threats with scores,
    tripwires added, what AEGIS did on its own). A source that
    cannot be reached is marked OFFLINE — never faked, never
    invented.
- New CLI: `python3 main.py --daily-watch` (run once a day, for
  example from a cron job).
- New scenario `daily-watch`: simulated feed items (1 CRITICAL, 1
  MEDIUM, 1 LOW), so tests never need the network. AEGIS adds the
  `INTEL_PROMPT_INJECTION` tripwire itself and stops the agent
  that shows the new behaviour — RED, score 60, STOPPED, on its
  own.
- `tests/test_threat_intel.py` (new, 18 tests): scoring (incl.
  word-boundary false matches), severity boundaries, NVD / CISA /
  RSS parsers, offline fallback, dedupe, auto-tripwire
  registration + watcher firing, idempotency, full daily-watch run
  (threats.json + briefing written), second run finds nothing new,
  tripwires persist across runs.

### Sources kept / dropped (all verified live from this machine)
- KEPT (live 200): NVD CVE API 2.0, CISA KEV JSON (1,811
  entries), The Hacker News RSS, BleepingComputer RSS.
- DROPPED: GitHub Advisory Database (`api.github.com/advisories`).
  Tested live twice on 4 Dec 2026: both times 403 "API rate limit
  exceeded" — the shared egress IP had already used its whole
  unauthenticated quota (60/hour, remaining 0; two different egress
  IPs, both exhausted). Authenticated requests would work, but
  AEGIS uses no keys by design, so the source stays dropped. The
  daily briefing says so.

### Human-first gates REMOVED (every one)
- `aegis/stopper.py`: `stop_all()` no longer takes
  `human_confirmed` and no longer raises `ValueError` — a RED stop
  acts in simulation on its own. Every stop is audit-logged
  (review-after, not approval-before).
- `aegis/guardian.py`: `RequiresHumanConfirmation` retired (class
  removed; `aegis/__init__.py` no longer exports it) and
  `confirm_red_stop()` replaced by `record_autonomous_stop()`,
  which records the autonomous decision in the incident and the
  audit log. The STOP phase no longer branches on RED for a
  confirmation. `--auto-confirm` is retired (kept as a no-op flag
  so old commands do not break).
- `aegis/isolator.py`: `generate_firewall_commands()` no longer
  says "HUMAN APPROVAL REQUIRED". Commands are still TEXT ONLY
  (never executed by AEGIS — that rule stays), now listed as
  "AEGIS prepared these; run them, or let the automated defence
  use them".
- `aegis/outofthebox.py`: the NEEDS AUTHORITY blocking gate is
  removed — the guardian now chooses the BEST-RANKED plan and
  simulates it, whatever its legality label says. `legality_gate()`
  stays as a FACTUAL LABEL (it still answers what a plan's
  legality is and who may run it in the real world), so the report
  still shows which steps would need legal authority. Civilian
  jamming/spoofing is illegal in most countries, including
  Pakistan — that is a fact, not a gate.
- `aegis/config.py`: LEVEL_RED comment updated (no human
  confirmation); PREVENT check `human_approval_required` replaced
  by `audit_log_active` ("Audit log records every autonomous stop
  (review-after, not approval-before)") — PREVENT still has 10
  checks.
- `aegis/incident.py`: the "Human approvals" section is now the
  "Autonomous decisions (review-after audit trail)" section; the
  incident text says "CHOSEN (autonomous, SIMULATED)" instead of
  "CHOSEN (authorised)".
- README / `aegis/__init__.py` / `main.py`: every "human must
  confirm / human in the loop / human approval" line updated to
  the autonomous rule; version bumped to 1.4.0, codename
  "Autonomous Daily Watch".

### KEPT (not removed)
- Simulation-only: no real radio transmission, no code sent to any
  real machine, no weapons, never attacks. Firewall commands stay
  TEXT ONLY and are never executed by AEGIS.
- The Brain Principle and the Self-Reliance Principle (the user's
  own design rules) — in README and code, unchanged.
- The audit log — it is now the oversight: review-after instead of
  approval-before.
- The honest-limits section — updated: human confirmation is no
  longer required IN SIMULATION, but real-world RF/weapons actions
  still need legal authority and licensed hardware (fact, not a
  gate).

### Tests
- 133 tests, all passing (115 from v1.3 + 18 new).
- Updated for the removed gates: `test_guardian.py` (RED now stops
  autonomously without confirmation; PREVENT count still 10 with
  `audit_log_active`), `test_scenarios.py` (8 scenarios incl.
  `daily-watch`), `test_outofthebox.py` (8 scenarios listed).
  The legality-gate unit tests still pass unchanged — the label
  function itself was kept.

## v1.3.0 "Out-of-the-Box Engine" — 3 December 2026

The brain that invents neutralisation plans. For cyber threats
isolation IS elimination; for physical threats AEGIS plans how to
stop the machine and the authorised hands carry it out. The user
corrected the "brain without hands is useless" idea: people without
hands earn, live, work and find solutions — so the README now
carries the Brain Principle (warn early, make the plan, guide the
operator step by step, borrow hands), and every incident report
says who can execute the chosen plan ("Borrowed hands: ..."). He
added the second half too: a person without hands does not ask
others for help with every task — so the README also carries the
Self-Reliance Principle (do it yourself first), every primitive
has an actor (SELF / BORROWED), SELF plans get a score bonus, and
the incident report separates "Done by AEGIS itself" from "Needs
others".

### Added
- `aegis/outofthebox.py` (new):
  - 12 neutralisation primitives (control-link jamming, GNSS
    spoofing, protocol takeover, C2 isolation, failsafe triggering,
    decoy landing beacon, interceptor / net drone, Remote ID
    operator tracing, manufacturer kill / geofence, sensor
    overload, automated defence trigger, area warning broadcast),
    each with description, targets, requirements,
    legality, effectiveness, collateral risk, feasibility and a
    simulated effect.
  - Every primitive has an `actor`: SELF (AEGIS does it alone:
    C2 isolation, Remote ID tracing, automated defence trigger,
    area warning broadcast) or BORROWED (the other 8: they need
    authorities, a human operator, or outside hardware). SELF-only
    plans get a +5 self-reliance bonus in the planner score.
  - `plan_neutralisation()` — combinatorial planner over singles
    and combinations of 2-3, scored as (effectiveness x
    feasibility) against (collateral risk + legality penalty +
    time). Always includes the novel Triple Lock (jam + spoof + C2
    cut). Distinguishes stop techniques from enable techniques
    (tracing helps but does not stop), and knows an autonomous
    drone is not stopped by cutting its C2 link alone. The ranking
    depends on the operator's authority: an authorised operator
    pays no legality penalty, a civilian sees safe legal plans
    first.
  - `legality_gate()` — authority-only plans are NEEDS AUTHORITY
    for a civilian (civilian jamming / spoofing is illegal in most
    countries, including Pakistan); sensor overload is
    military-only. The ranked list always shows at least one
    ruled-out plan.
  - `borrowed_hands_for()` — who can execute the chosen plan
    (human operator / police / military command).
  - `simulate_plan()` — step-by-step simulated outcome with a
    success probability; a successful plan forces a landing (drone)
    or a power-down in place (robot dog) via the machine's own
    failsafe. Simulation only: nothing is transmitted.
- Guardian STOP phase consults the engine for physical threats
  (drone, robot_dog, aircraft): ranked plans, best authorised plan
  simulated, all recorded in the incident (JSON + text) with the
  borrowed-hands line. Cyber threats keep the existing
  isolate/stop path. New PREVENT check: out-of-the-box engine
  loaded (12 primitives).
- New scenario `rogue-drone-takeover`: a hostile drone with a known
  protocol flies toward a crowd; a police counter-drone unit is on
  site. Engine produces ranked plans incl. the Triple Lock, the
  chosen plan (jam + C2 cut + area warning) is simulated to a
  forced landing at T+40s, and a military-only plan is shown as
  NEEDS AUTHORITY. The drone-swarm scenario's report now lists
  ranked plans too. The incident record separates "Done by AEGIS
  itself" from "Needs others" for the chosen plan.
- `tests/test_outofthebox.py` (new, 21 tests): primitives, planner
  ranking, Triple Lock, legality gate (civilian / police /
  military), borrowed hands, benign + aircraft get no plans,
  takeover scenario end to end, drone-swarm plans, min-cut intact.
- README: Brain Principle section + v1.3 section + v1.3 honest
  limits; 7 scenarios; layout updated.

### Honest limits
- Simulation only: no radio transmission, no code that talks to a
  real drone, no protocol frames or keys stored anywhere, no
  weapon. Real RF action needs licensed transmitters and legal
  authority. Protocol takeover of a real drone needs that drone's
  protocol knowledge and authority.

## v1.2.0 "Global Watch" — 3 December 2026

Live public data (OSINT) + global watch. The OpenSky public ADS-B
API was tested live from this machine (real aircraft over southern
Pakistan returned), as was the USGS earthquake feed. Everything is
defensive-only: AEGIS never touches an aircraft, it alerts the
aviation authorities.

### Added
- `aegis/osint.py` (new):
  - `OpenSkyClient` — live aircraft states from the OpenSky public
    REST API (no key), with a 60-second cache and graceful fallback
    to clearly-marked SAMPLE data when the API is unreachable.
  - `parse_state_vector()` — parses OpenSky state vectors (icao24,
    callsign, origin country, lat/lon, baro + geo altitude, velocity,
    heading, vertical rate, squawk, on-ground).
  - `ThreatRules` — public rules: squawk 7500 (hijack, CRITICAL),
    7700 (emergency, CRITICAL), 7600 (radio failure, HIGH),
    no-fly-zone entry below ceiling, no callsign + low + fast,
    steep descent while low.
  - `NoFlyZone` — protected sky box (name, lat/lon bounds,
    max altitude in ft).
  - `PublicSourceRegistry` — OpenSky (live aircraft, no key) and
    USGS earthquake feed (no key), each with a live/unreachable
    status check.
  - `scan_region()` — fetches a region and runs the rules; always
    reports honestly whether the data is live or sample.
- `OSINT_THREAT` tripwire (weight 45, likelihood ratio 50) — a
  hijack/emergency squawk on the public feed.
- `Aircraft` entity (`aegis/entities.py`) — an ADS-B aircraft;
  always uncontrolled. Isolation only FLAGS it to air-traffic
  control; STOP only sends an authorities alert + evidence report.
  AEGIS never touches an aircraft.
- New scenario `global-watch`: scans southern Pakistan (sample data
  by default), injects one SIMULATED hostile aircraft (squawk 7500,
  no callsign, inside the Karachi school no-fly zone, low and
  diving). Raises RED, alerts the aviation authorities, leaves
  normal traffic alone. `--global-watch-live` runs it on the real
  live OpenSky feed.
- PREVENT checks grew from 8 to 9: "live OSINT feed reachable".
  The check is set from the scan itself (live data = pass, sample
  fallback = fail with a warning, and AEGIS continues).
- Incident reports now include the OSINT scan summary (JSON + text).
- `aegis/isolator.py`: aircraft are flagged to ATC, never
  "isolated"; `aegis/stopper.py`: aircraft get an authorities alert
  and an aviation-authorities evidence report.

### Honest limits (v1.2)
- ADS-B only shows aircraft with their transponder ON. Military,
  stealth and transponder-off targets are invisible.
- Real military / civil radar data is NOT public. AEGIS does not
  have it; only governments operate those radars.
- AEGIS cannot shoot down, force down, or physically stop any
  aircraft. It alerts the aviation authorities, who act.

### Tests
- 69 old tests still passing + new `tests/test_osint.py` (23 tests):
  state-vector parsing (incl. geo-altitude fallback), every threat
  rule, benign aircraft with no findings, offline fallback with the
  sample flag, cache behaviour, source registry live/unreachable,
  and the global-watch scenario (RED, authorities alert, normal
  traffic untouched).
- Two old count assertions updated to the counts this version
  mandates: scenarios 5 -> 6, PREVENT checks 8 -> 9. Every other
  old assertion is untouched.

## v1.1.0 "Quantum Upgrade" — 3 December 2026

Quantum-inspired upgrades + advanced maths, all simulated on
classical hardware. No real quantum computer exists here, and the
Shannon/Turing/Rice impossibility theorems are unchanged.

### Added
- `aegis/quantum.py` (new):
  - `SimulatedQRNG` — quantum random source interface (OS entropy
    behind it; production must use certified QRNG hardware). Used for
    unpredictable monitor scheduling.
  - `CryptoRegistry` — crypto-agility registry: RSA-2048 and ECC-P256
    flagged QUANTUM-VULNERABLE; ML-KEM-768, ML-DSA-65 and
    HYBRID-X25519-ML-KEM-768 safe. Algorithms swap by name.
  - `hybrid_key_exchange()` — SIMULATED hybrid exchange (SHA-3/SHAKE
    shape only; production must use a certified ML-KEM library).
  - `grover_search()` — real 4-qubit state-vector Grover simulator:
    finds a marked item among 16 in 3 steps with ~96% probability.
  - `search_incident_log()` — finds a threat fingerprint in the
    incident log with Grover's search.
  - Quantum sensing models — classical vs quantum-enhanced radar
    detection probability (6 dB quantum-illumination advantage,
    illustrative model).
- `aegis/graphcut.py` (new): Edmonds-Karp max-flow/min-cut with
  node splitting. ISOLATE now cuts the smallest set of links that
  separates rogue nodes from the clean network; falls back to
  block-all when no finite cut exists.
- `QUANTUM_KEY_BREAK` tripwire (weight 35) — a quantum computer
  breaking legacy keys (Shor's algorithm, simulated).
- Bayesian tripwire scoring in `aegis/watcher.py`: each tripwire has
  a likelihood ratio; the evaluation now reports P(threat). A single
  weak signal alone cannot escalate to ORANGE/RED (level capped at
  YELLOW); combined strong evidence keeps the score level.
- New scenario `quantum-intercept`: a rogue AI breaks RSA-2048 keys
  with a quantum computer; two rogue copies share one gateway, so the
  min-cut isolates both with ONE link cut; AEGIS flags the keys,
  migrates to hybrid PQC, re-keys the control server, and stops the
  intrusion. The victim control server is re-keyed, not shut down.
- Quantum sensing note in the drone-swarm scenario: quantum radar
  detects at 38% vs classical 13% at 8 km; 90% detection at 4.08 km
  vs 2.89 km.
- PREVENT startup checks grew from 6 to 8: "PQC migration status"
  and "QRNG available".
- Incident reports now include Bayesian probability, min-cut links,
  and the quantum response record (JSON + plain text).
- `UPGRADES.md` (new): further upgrade suggestions beyond v1.1.

### Changed
- `isolate_threat_map()` now returns `(actions, min_cut)` instead of
  just `actions`; the guardian records the min-cut in the incident.
- Version 1.0.0 -> 1.1.0, codename "Foundation Build" ->
  "Quantum Upgrade".

### Tests
- 69 tests, all passing (33 from v1.0 + 36 new).
- Two v1.0 count assertions were updated to the new counts the task
  itself mandated: scenarios 4 -> 5, PREVENT checks 6 -> 8. Every
  other v1.0 assertion is untouched and still passes.
- New: `tests/test_quantum.py` (19 tests), `tests/test_graphcut.py`
  (8 tests), 7 Bayesian tests in `test_watcher.py`, 2 quantum
  scenario tests in `test_scenarios.py`.

## v1.0.0 "Foundation Build" — 3 December 2026

First working version. 6-phase shutdown algorithm (WATCH, TRACE,
ISOLATE, STOP, VERIFY, PREVENT), 8 tripwires, additive threat
scoring, block-all isolation, simulated shutdown / evidence reports,
7-day verification, human confirmation for RED, audit log, 4
scenarios, 33 tests passing.
