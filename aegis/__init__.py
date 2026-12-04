"""AEGIS - Autonomous Guardian for Emergency Intervention & Shutdown.

Version 1.7 "Evidence Vault & Self-Hardening".

A DEFENSIVE-ONLY safety system. It is a simulation and detection/response
framework based on the 6-phase rogue-AI shutdown algorithm:

    WATCH -> TRACE -> ISOLATE -> STOP -> VERIFY, with PREVENT at startup.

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

v1.6 hunts threats on other people's servers worldwide - legally.
Hard evidence FIRST: a threat is reported only when its evidence
score reaches 60 (the same threat confirmed by 2+ independent
sources, with exact indicators). Then AEGIS DRAFTS an anonymous
takedown / abuse report for the right authority in the right
country (GitHub, Cloudflare, Microsoft, Google Safe Browsing,
NCCIA, CISA, NCSC, CERT-In, ACSC, or the hosting / registrar
abuse desk via WHOIS). Reports carry NO name at all - no name, no
email, no phone, no location of the reporter - and AEGIS NEVER
sends anything: a human checks the draft and sends it anonymously
themselves. An anonymity check refuses to save any report or
evidence pack that contains personal identity.

v1.5 makes the daily watch ACT: every CRITICAL/HIGH threat it reads
is TARGETED through the full 6-phase cycle in simulation and
eliminated early - or, when the threat lives on someone else's
system, alerted with evidence. Two outcomes only, in exact words:
ELIMINATED (simulated) or OUT OF REACH - ALERTED WITH EVIDENCE.
The blocklist hardens AEGIS's own defences every day, and a threat
that comes back inside its 7-day verify window is targeted again.

v1.4 adds the autonomous daily watch: AEGIS reads new AI threats
every day on its own from public, no-key sources (NVD, CISA KEV,
The Hacker News, BleepingComputer), scores them, and automatically
adds a tripwire to the watcher for every HIGH or CRITICAL item - no
human help, no approval. v1.4 also removes the human-first gates:
a RED stop is done by AEGIS alone in simulation, firewall commands
are prepared without waiting for approval, and neutralisation plans
are chosen and simulated on their own. Legality stays as a factual
label on every plan (civilian jamming/spoofing is illegal in most
countries, including Pakistan) - a fact, not a gate. Every
autonomous action is written to the audit log for review AFTER.

v1.3 adds the out-of-the-box engine: for physical threats the
guardian invents neutralisation plans (radio techniques, failsafes,
manufacturer grounding) and ranks them. AEGIS itself never transmits
anything; it is the brain, and the hands are the authorised
operators. The Brain Principle (see README) says a brain alone is
still not useless: it warns early, makes the plan, guides the
operator, and borrows hands.

It never hacks, never attacks a network, never controls a real weapon.
Every shutdown or isolation action is SIMULATED, or written out as a
command AEGIS prepared. AEGIS acts on its own in simulation; a human
reviews the audit log after.
"""

__version__ = "1.7.0"
__codename__ = "Evidence Vault & Self-Hardening"

from aegis.guardian import Guardian  # noqa: F401
from aegis.config import VERSION, CODENAME  # noqa: F401
