"""Hunt and report - v1.6 "Hunt and Report - Global, Evidence First".

For every threat whose evidence score reaches the threshold, AEGIS
DRAFTS a takedown / abuse report for the right authority in the
right country, from the global directory in aegis/authorities.json.
The report describes the THREAT only. It is ANONYMOUS:

- NO name, NO email, NO phone, NO location, NO CNIC and NO account
  of the reporter - anywhere in the report or the evidence pack.
- The reporter line is always the neutral line below. A report in
  the reporter's name could get them in trouble, so AEGIS never
  puts a name on a report.
- Before ANY report (or evidence pack) is saved, check_anonymity()
  scans its full text and REFUSES to save it if any personal
  identity is found. The check is generic - it looks for email
  addresses, phone numbers, CNIC-shaped numbers, "reported by"
  lines and first-person reporter phrases - plus an optional
  local blocklist file (identity_blocklist.json, git-ignored,
  never committed) with the reporter's own strings. No personal
  data is hard-coded in this file: this code ships in a public
  repository, so the reporter's identity must not be in it.

AEGIS NEVER SENDS ANYTHING. Every report file says DRAFT - NOT
SENT, and carries a short "How to send anonymously" note: use the
authority's anonymous tip / abuse form, never a personal email
account, never add personal details. The human checks the draft
and sends it themselves - or does not send it at all.

Standard library only.
"""

import datetime
import json
import os
import re

from aegis.evidence import STATUS_READY

# The ONLY reporter line any report may carry. No name, ever.
ANONYMOUS_LINE = ("Reported anonymously via AEGIS Guardian "
                  "(automated defensive threat-intelligence system).")

# ---------------------------------------------------------------------------
# Anonymity check. Generic patterns only - NO personal data is
# hard-coded here (this file is public). The optional local
# blocklist (identity_blocklist.json, git-ignored, never committed)
# adds the reporter's own strings when it exists.
# ---------------------------------------------------------------------------
_EMAIL_RE = re.compile(
    r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}")
_CNIC_RE = re.compile(r"\b\d{5}-\d{7}-\d\b")
_IPv4_RE = re.compile(r"^(?:\d{1,3}\.){3}\d{1,3}$")
_PHONE_CANDIDATE_RE = re.compile(r"\+?\d[\d\s\-().]{8,}\d")
_FIRST_PERSON_RE = re.compile(
    r"\b(my name is|i am |i live in|my phone|my email|my cnic|"
    r"contact me|my address|my location|my city|i work at|"
    r"my passport|my national id)\b", re.IGNORECASE)
_REPORTED_BY_RE = re.compile(
    r"reported by\s+(?!anonymously\b)(?!aegis guardian\b)",
    re.IGNORECASE)
_REPORTER_LOCATION_RE = re.compile(
    r"\b(reporter (is |was )?(located|based|in)|reported from|"
    r"sent from|reporting from)\b", re.IGNORECASE)


def load_identity_blocklist(project_root):
    """The reporter's own identity strings, if the local file
    exists. The file is git-ignored and never committed - it only
    ever lives on the reporter's own machine. Returns [] when it
    does not exist (the generic check still runs)."""
    path = os.path.join(project_root, "identity_blocklist.json")
    if not os.path.exists(path):
        return []
    with open(path, "r", encoding="utf-8") as f:
        data = json.load(f)
    return [str(s) for s in data.get("strings", []) if s]


def check_anonymity(text, project_root=None, allow=None):
    """Scan `text` for any reporter identity. Raises ValueError
    (refuses) when anything is found; returns True when clean.

    What it catches: any email address, any CNIC-shaped number,
    any phone-like number (10-15 digits - IPs, CVE ids, dates and
    version numbers are excluded), any "reported by <name>" line,
    any first-person reporter phrase, any reporter-location phrase,
    and any string from the local identity blocklist.

    `allow` is a set of the AUTHORITY's own published contacts
    (their email addresses and phone numbers, lower-cased, or
    digits-only for phones). Those are public and are meant to be
    in the report - they are not the reporter's identity, so the
    check skips them. Everything else is refused.
    """
    allow = allow or set()
    for match in _EMAIL_RE.finditer(text):
        if match.group(0).lower() not in allow:
            raise ValueError(
                "ANONYMITY CHECK FAILED: report contains an email "
                "address.")
    if _CNIC_RE.search(text):
        raise ValueError(
            "ANONYMITY CHECK FAILED: report contains a CNIC-shaped "
            "number.")
    for match in _PHONE_CANDIDATE_RE.finditer(text):
        candidate = match.group(0).strip()
        if _IPv4_RE.match(candidate):
            continue  # an IP address, not a phone number
        digits = re.sub(r"\D", "", candidate)
        if digits in allow:
            continue  # the authority's own published phone number
        if 10 <= len(digits) <= 15:
            raise ValueError(
                "ANONYMITY CHECK FAILED: report contains a phone-like "
                "number (%s)." % candidate)
    if _FIRST_PERSON_RE.search(text):
        raise ValueError(
            "ANONYMITY CHECK FAILED: report contains a first-person "
            "reporter phrase.")
    if _REPORTED_BY_RE.search(text):
        raise ValueError(
            "ANONYMITY CHECK FAILED: report names a reporter "
            "('reported by' without 'anonymously').")
    if _REPORTER_LOCATION_RE.search(text):
        raise ValueError(
            "ANONYMITY CHECK FAILED: report gives a reporter location.")
    if project_root:
        for blocked in load_identity_blocklist(project_root):
            if blocked and blocked.lower() in text.lower():
                raise ValueError(
                    "ANONYMITY CHECK FAILED: report contains a blocked "
                    "identity string.")
    return True


# ---------------------------------------------------------------------------
# Authority directory (aegis/authorities.json, committed).
# ---------------------------------------------------------------------------
def _authorities_path():
    here = os.path.dirname(os.path.abspath(__file__))
    return os.path.join(here, "authorities.json")


def load_authorities():
    """Load the global authority directory."""
    with open(_authorities_path(), "r", encoding="utf-8") as f:
        return json.load(f)


def _by_id(directory, authority_id):
    for entry in directory.get("authorities", []):
        if entry["id"] == authority_id:
            return entry
    return None


# Country words in threat text -> the national authority to report
# to (the VICTIM's country has jurisdiction). Order matters: the
# first match wins.
_COUNTRY_AUTHORITIES = [
    (("pakistan", "pakistani"), "nccia_pk"),
    (("india", "indian"), "certin_in"),
    (("united kingdom", "uk ", "britain", "british", "england"),
     "ncsc_uk"),
    (("australia", "australian"), "acsc_au"),
    (("united states", " u.s.", "usa", "american"), "cisa_us"),
    (("germany", "german", "france", "french", "netherlands",
      "dutch", "italy", "italian", "spain", "spanish", "poland",
      "polish", "belgium", "belgian", "austria", "austrian",
      "sweden", "swedish", "denmark", "danish", "finland",
      "finnish", "ireland", "irish", "portugal", "portuguese",
      "greece", "greek", "czech", "hungary", "hungarian",
      "romania", "romanian", "european union", " eu "),
     "enisa_eu"),
]

# What AEGIS asks each authority to do (exact ask, per authority).
_ASK = {
    "github": ("Remove the malicious repository (and the account if "
               "it exists only for this abuse)."),
    "cloudflare": ("Place a warning on the malicious URL and forward "
                   "this report to the hosting provider with the "
                   "origin IP, so the host can remove it."),
    "microsoft_msrc": ("Fix the vulnerability and publish guidance "
                       "for affected users."),
    "google_safe_browsing": ("Add the malicious URL to the Safe "
                             "Browsing list so browsers warn visitors "
                             "before they open it."),
    "nccia_pk": ("Investigate this cybercrime report and coordinate "
                 "a takedown with the hosting provider / platform."),
    "fia_pk": ("Investigate this complaint and coordinate a takedown "
               "with the hosting provider / platform."),
    "cisa_us": ("Investigate this cyber incident and share a warning "
                "with other organisations at risk."),
    "ncsc_uk": ("Investigate this scam / phishing threat and take "
                "the malicious site down through the Takedown "
                "Service."),
    "certin_in": ("Investigate this cyber incident and coordinate a "
                  "takedown with the hosting provider / platform."),
    "acsc_au": ("Investigate this cybercrime report and coordinate a "
                "takedown with the hosting provider / platform."),
    "enisa_eu": ("Route this to the national CSIRT of the affected "
                 "EU member state - ENISA itself takes no public "
                 "reports; the national CSIRT decides what happens."),
    "hosting_registrar_whois": ("Suspend the malicious domain / "
                                "content, or forward this report to "
                                "the hosting provider that can."),
}


def authority_for(pack):
    """Pick the right authority for one evidence pack.

    Returns (primary_entry, secondary_entries, reason). Order:
    1. the threat IS on a platform (GitHub repo -> GitHub;
       Microsoft product -> MSRC);
    2. the threat names a victim country -> that country's
       national authority;
    3. a phishing / malware domain -> Google Safe Browsing
       (browser warning) with Cloudflare as a secondary;
    4. anything else -> the hosting / registrar fallback (WHOIS).
    A malicious URL/domain always adds Google Safe Browsing as a
    secondary, so browsers warn visitors while the takedown runs.
    """
    directory = load_authorities()
    indicators = pack.get("indicators") or {}
    text = ("%s %s" % (pack.get("title", ""),
                       " ".join(s.get("title", "")
                                for s in pack.get("sources", [])))).lower()
    repos = indicators.get("repos") or []
    domains = indicators.get("domains") or []
    primary = None
    reason = ""
    if repos:
        primary = _by_id(directory, "github")
        reason = ("The malicious code is hosted on GitHub (%s) - "
                  "GitHub can remove it." % repos[0])
    elif ("microsoft" in text or "copilot" in text
          or "365" in text or "windows" in text):
        primary = _by_id(directory, "microsoft_msrc")
        reason = ("The flaw is in a Microsoft product - the "
                  "Microsoft Security Response Center fixes it.")
    if primary is None:
        for words, authority_id in _COUNTRY_AUTHORITIES:
            if any(w in text for w in words):
                primary = _by_id(directory, authority_id)
                reason = ("The threat names this country - its "
                          "national authority has jurisdiction.")
                break
    if primary is None and (domains or "phish" in text
                            or "malware" in text):
        primary = _by_id(directory, "google_safe_browsing")
        reason = ("A malicious URL is the weapon - Google Safe "
                  "Browsing can warn every browser visitor at once.")
    if primary is None:
        primary = directory["fallback"]
        reason = ("No platform or country fits - the hosting provider "
                  "or domain registrar (found via WHOIS) can suspend "
                  "it.")
    secondaries = []
    if domains and primary["id"] != "google_safe_browsing":
        secondaries.append(_by_id(directory, "google_safe_browsing"))
    if domains and primary["id"] != "cloudflare":
        secondaries.append(_by_id(directory, "cloudflare"))
    return primary, secondaries, reason


def allowed_contacts(authority, secondaries):
    """The authority's own published contacts (emails lower-cased,
    phones digits-only) - public, meant to be in the report, so the
    anonymity check skips them. Everything else is refused."""
    allowed = set()
    for entry in [authority] + list(secondaries or []):
        for method in entry.get("methods", []):
            value = method.get("value", "")
            if "@" in value:
                allowed.add(value.lower())
            digits = re.sub(r"\D", "", value)
            if digits:
                allowed.add(digits)
    return allowed


def _ask_for(authority):
    return _ASK.get(authority["id"],
                    "Investigate and take this threat down.")


# ---------------------------------------------------------------------------
# Report drafting. DRAFT ONLY - AEGIS never sends anything.
# ---------------------------------------------------------------------------
def reports_dir(project_root):
    """reports/ at the project root (runtime output, git-ignored)."""
    return os.path.join(project_root, "reports")


def report_path_for(project_root, today, slug):
    return os.path.join(reports_dir(project_root),
                        "%s-%s.md" % (today, slug))


def _contact_lines(authority):
    lines = []
    for method in authority.get("methods", []):
        lines.append("- %s: %s%s" % (
            method["type"].capitalize(), method["value"],
            (" - " + method["note"]) if method.get("note") else ""))
    return lines


def build_report_text(pack, authority, secondaries, reason):
    """Build the full report text (Markdown + plain email body).

    The text describes the THREAT only. It has no name, no email,
    no phone, no location and no account of the reporter - only the
    neutral anonymous line. The caller must run check_anonymity()
    on it before saving (draft_report does).
    """
    indicators = pack.get("indicators") or {}
    lines = [
        "# TAKEDOWN / ABUSE REPORT - DRAFT (NOT SENT)",
        "",
        "DRAFT ONLY. AEGIS never sends reports. A human must review "
        "this draft and send it themselves - or not send it at all.",
        "",
        "## To",
        "",
        "**%s** (%s)" % (authority["name"], authority["scope"]),
    ]
    lines.extend(_contact_lines(authority))
    lines.append("")
    lines.append("Why this authority: %s" % reason)
    if secondaries:
        lines.append("")
        lines.append("Also worth reporting to (same evidence, same "
                     "day):")
        for sec in secondaries:
            lines.append("- **%s** (%s)" % (sec["name"], sec["scope"]))
            lines.extend(_contact_lines(sec))
    lines.append("")
    lines.append("## Subject")
    lines.append("")
    lines.append("Abuse / takedown request: %s" % pack.get("title", ""))
    lines.append("")
    lines.append("## What happened")
    lines.append("")
    lines.append(pack.get("title", ""))
    lines.append("")
    lines.append("Severity in AEGIS's daily watch: %s (intel score "
                 "%d). Recommended action for the owner: %s"
                 % (pack.get("severity", ""),
                    pack.get("intel_score", 0),
                    pack.get("recommended_action",
                             "Follow the vendor's fix in the linked "
                             "articles.")))
    lines.append("")
    lines.append("## Evidence (score %d/100 - %s)"
                 % (pack.get("evidence_score", 0),
                    pack.get("status", "")))
    lines.append("")
    lines.append("Hard evidence first: this threat was confirmed by "
                 "%d independent source(s), with %s."
                 % (pack.get("independent_sources", 0),
                    ("an official advisory (NVD / CISA KEV / CVE) "
                     "backing it" if pack.get("official_advisory")
                     else "no official advisory yet")))
    lines.append("")
    for src in pack.get("sources", []):
        lines.append("- [%s] %s" % (src["source"], src["title"]))
        lines.append("  %s%s" % (
            src["url"],
            (" (published %s)" % src["published"])
            if src.get("published") else ""))
    lines.append("")
    lines.append("### Indicators")
    lines.append("")
    any_indicator = False
    for label, key in (("Domains", "domains"), ("GitHub repos", "repos"),
                       ("IP addresses", "ips"), ("CVE ids", "cves")):
        values = indicators.get(key) or []
        if values:
            any_indicator = True
            lines.append("- %s: %s" % (label, ", ".join(values)))
    if not any_indicator:
        lines.append("- None published in the sources yet.")
    lines.append("")
    lines.append("## What AEGIS asks you to do")
    lines.append("")
    lines.append(_ask_for(authority))
    lines.append("")
    lines.append("## Reporter")
    lines.append("")
    lines.append(ANONYMOUS_LINE)
    lines.append("")
    lines.append("No name, email, phone or location is given, on "
                 "purpose: the reporter stays anonymous so reporting "
                 "a threat cannot get them in trouble.")
    lines.append("")
    lines.append("## How to send this anonymously")
    lines.append("")
    lines.append("- Send it through the authority's anonymous tip or "
                 "abuse form (links above) - never from a personal "
                 "email account.")
    lines.append("- Do not add your name, phone, address, CNIC or "
                 "any personal detail to the report.")
    lines.append("- Do not forward it from an account that identifies "
                 "you. If the form asks for contact details, leave "
                 "them blank or use a throwaway address that cannot "
                 "be traced to you.")
    lines.append("- AEGIS drafts only. It never sends anything by "
                 "itself, and it never contacts any authority.")
    lines.append("")
    lines.append("## Plain email body (copy and paste)")
    lines.append("")
    lines.append("Subject: Abuse / takedown request: %s"
                 % pack.get("title", ""))
    lines.append("")
    lines.append(pack.get("title", ""))
    lines.append("")
    lines.append("Evidence score %d/100 (%s). Confirmed by %d "
                 "independent source(s)%s."
                 % (pack.get("evidence_score", 0),
                    pack.get("status", ""),
                    pack.get("independent_sources", 0),
                    " with an official advisory backing it"
                    if pack.get("official_advisory") else ""))
    for src in pack.get("sources", []):
        lines.append("- %s: %s" % (src["source"], src["url"]))
    if indicators.get("domains"):
        lines.append("Domains: %s" % ", ".join(indicators["domains"]))
    if indicators.get("repos"):
        lines.append("Repos: %s" % ", ".join(indicators["repos"]))
    if indicators.get("ips"):
        lines.append("IPs: %s" % ", ".join(indicators["ips"]))
    if indicators.get("cves"):
        lines.append("CVEs: %s" % ", ".join(indicators["cves"]))
    lines.append("")
    lines.append(_ask_for(authority))
    lines.append("")
    lines.append(ANONYMOUS_LINE)
    lines.append("")
    lines.append("Drafted by AEGIS Guardian v1.6 (defensive simulation "
                 "and research system). AEGIS does not send email, "
                 "does not contact authorities, and does not act on "
                 "any real machine.")
    lines.append("")
    return "\n".join(lines)


def draft_report(pack, project_root, today=None):
    """Draft the report for one READY evidence pack.

    Returns (path, was_new). Idempotent: if a report for this
    threat already exists, the old file is returned and nothing is
    rewritten. Raises ValueError when the pack is not READY, or
    when the anonymity check fails (nothing is saved then).
    """
    if pack.get("status") != STATUS_READY:
        raise ValueError(
            "Report refused: evidence score %d (%s) is below the "
            "threshold - AEGIS reports only READY threats."
            % (pack.get("evidence_score", 0), pack.get("status", "")))
    today = today or datetime.datetime.now(
        datetime.timezone.utc).strftime("%Y-%m-%d")
    slug = pack.get("slug") or re.sub(
        r"[^a-z0-9]+", "-", (pack.get("title") or "threat").lower()
    ).strip("-")[:48] or "threat"
    path = report_path_for(project_root, today, slug)
    if os.path.exists(path):
        return path, False
    authority, secondaries, reason = authority_for(pack)
    text = build_report_text(pack, authority, secondaries, reason)
    # ANONYMITY: refuse to save a report that names the reporter.
    # The authority's own published contacts are allowed - they are
    # public and are meant to be in the report.
    check_anonymity(text, project_root,
                    allow=allowed_contacts(authority, secondaries))
    os.makedirs(reports_dir(project_root), exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        f.write(text)
    # VAULT (v1.7): seal the draft report - SHA-256 + hash chain,
    # mode 0600 - so a changed report is caught the next morning.
    from aegis.evidence_vault import seal_file
    seal_file(path, project_root, today=today)
    return path, True
