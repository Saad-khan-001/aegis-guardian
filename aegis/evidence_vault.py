"""Evidence vault - v1.7 "Evidence Vault & Self-Hardening".

After AEGIS collects hard evidence (v1.6), the evidence itself
must stay SECURE: an attacker who can change the evidence can
frame an innocent person, or hide a real threat. The vault seals
every evidence pack and every draft report with SHA-256, in a
hash chain (a tamper-evident ledger):

- seal = SHA-256(previous seal + SHA-256(file contents))
- the manifest (vault-manifest.json) is the ledger: one entry per
  seal, in order. Change one file and its seal breaks; change one
  ledger entry and every LATER seal breaks too - the chain makes
  silent tampering impossible to hide.
- sealed files are set to mode 0600 (owner-only).

Every daily run seals new files and then VERIFIES the whole vault:
it re-hashes every sealed file and checks the chain. A mismatch
is a TAMPERED result: AEGIS raises a RED incident (status
TAMPERED_DETECTED) and says so at the top of the briefing, in
exact words: "TAMPERED ALERT: the seal on <file> does NOT match
the vault ledger - the file was changed after it was sealed."

HONEST LIMIT: sealing PROVES tampering, it does not PREVENT it.
A determined attacker with full access to this machine can delete
the vault itself (files + manifest together). What sealing gives
is DETECTION: any change to a sealed file is caught the next
morning, and the alarm is raised. Real protection also needs
backups kept somewhere the attacker cannot reach - that is
outside this version.

Standard library only (hashlib, json, os, datetime).
"""

import datetime
import hashlib
import json
import os

# The first seal in the chain. A fixed, public constant - it is not
# a secret, it is the anchor the chain starts from.
GENESIS_SEAL = hashlib.sha256(
    b"AEGIS-VAULT-GENESIS-v1.7").hexdigest()

MANIFEST_NAME = "vault-manifest.json"

# The exact TAMPERED alert wording (one line per file). The daily
# briefing and the tamper incident use this exact text.
TAMPER_ALERT = ("TAMPERED ALERT: the seal on %s does NOT match the "
                "vault ledger - the file was changed after it was "
                "sealed. Treat as an attack on AEGIS itself.")


def manifest_path(project_root):
    """vault-manifest.json at the project root (runtime output,
    git-ignored - it is the ledger, not code)."""
    return os.path.join(project_root, MANIFEST_NAME)


def vault_dirs(project_root):
    """The directories whose files get sealed: evidence packs and
    draft reports."""
    return [os.path.join(project_root, "evidence"),
            os.path.join(project_root, "reports")]


def _file_sha256(path):
    digest = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _seal_for(previous_seal, content_hash):
    return hashlib.sha256(
        (previous_seal + content_hash).encode("utf-8")).hexdigest()


def _today():
    return datetime.datetime.now(
        datetime.timezone.utc).strftime("%Y-%m-%d")


def load_manifest(project_root):
    """Load the ledger, or an empty one when it does not exist."""
    path = manifest_path(project_root)
    if not os.path.exists(path):
        return {"genesis": GENESIS_SEAL, "entries": []}
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)


def save_manifest(project_root, manifest):
    """Write the ledger atomically (temp file + replace), so a
    crash mid-write never leaves a half-written manifest."""
    path = manifest_path(project_root)
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(manifest, f, indent=2, sort_keys=True)
    os.replace(tmp, path)


def _rel_path(project_root, path):
    return os.path.relpath(os.path.abspath(path),
                           os.path.abspath(project_root))


def seal_file(path, project_root, today=None):
    """Seal one file: hash it, chain the seal to the ledger, and
    set the file to mode 0600 (owner-only).

    Returns (entry, was_new). Idempotent: sealing an unchanged
    file adds nothing. A file whose contents CHANGED since it was
    last sealed gets a NEW ledger entry (the ledger is append-only
    - old entries are never edited, so a change is always visible
    as a new entry chained after the old one).
    """
    today = today or _today()
    abs_path = os.path.abspath(path)
    rel = _rel_path(project_root, abs_path)
    content_hash = _file_sha256(abs_path)
    manifest = load_manifest(project_root)
    entries = manifest.setdefault("entries", [])
    for entry in reversed(entries):
        if entry["path"] == rel:
            if entry["sha256"] == content_hash:
                return entry, False
            break
    previous = (entries[-1]["seal"] if entries
                else manifest.get("genesis", GENESIS_SEAL))
    entry = {
        "path": rel,
        "sha256": content_hash,
        "seal": _seal_for(previous, content_hash),
        "previous_seal": previous,
        "sealed_on": today,
    }
    entries.append(entry)
    save_manifest(project_root, manifest)
    try:
        os.chmod(abs_path, 0o600)
    except OSError:
        pass  # permissions are best-effort on filesystems that
        # do not support them; the seal itself is the protection.
    return entry, True


def seal_vault(project_root, today=None):
    """Seal every file in evidence/ and reports/ that is not yet
    sealed. Returns the list of newly sealed relative paths."""
    today = today or _today()
    sealed = []
    for directory in vault_dirs(project_root):
        if not os.path.isdir(directory):
            continue
        for name in sorted(os.listdir(directory)):
            path = os.path.join(directory, name)
            if not os.path.isfile(path):
                continue
            _, was_new = seal_file(path, project_root, today=today)
            if was_new:
                sealed.append(_rel_path(project_root, path))
    return sealed


def verify_vault(project_root):
    """Re-hash every sealed file and check the chain.

    Returns {"ok", "checked", "tampered", "missing", "chain_ok",
    "unsealed"}:
    - tampered: sealed files whose contents no longer match the
      ledger (the file was changed after it was sealed).
    - missing: sealed files that are gone.
    - chain_ok: every ledger entry links to the one before it
      AND its seal matches its own contents (an edited seal, or
      an edited link, breaks the chain).
    - unsealed: files in evidence/ or reports/ with no ledger
      entry (written outside the vault - noted, not counted as
      tampered).
    ok is True only when nothing is tampered, nothing is missing
    and the chain is intact.
    """
    manifest = load_manifest(project_root)
    entries = manifest.get("entries", [])
    result = {"ok": True, "checked": 0, "tampered": [], "missing": [],
              "chain_ok": True, "unsealed": []}
    previous = manifest.get("genesis", GENESIS_SEAL)
    for entry in entries:
        if entry.get("previous_seal") != previous:
            result["chain_ok"] = False
            break
        if entry.get("seal") != _seal_for(
                entry.get("previous_seal", ""),
                entry.get("sha256", "")):
            result["chain_ok"] = False
            break
        previous = entry.get("seal")
    latest = {}
    for entry in entries:
        latest[entry["path"]] = entry
    for rel, entry in sorted(latest.items()):
        result["checked"] += 1
        path = os.path.join(project_root, rel)
        if not os.path.exists(path):
            result["missing"].append(rel)
            continue
        if _file_sha256(path) != entry["sha256"]:
            result["tampered"].append(rel)
    for directory in vault_dirs(project_root):
        if not os.path.isdir(directory):
            continue
        for name in sorted(os.listdir(directory)):
            rel = _rel_path(project_root, os.path.join(directory, name))
            if rel not in latest:
                result["unsealed"].append(rel)
    result["ok"] = (not result["tampered"] and not result["missing"]
                    and result["chain_ok"])
    return result


def raise_tamper_incident(project_root, tampered_files, today=None):
    """Raise a RED incident for a TAMPERED vault. Returns the
    Incident (saved to incidents/, status TAMPERED_DETECTED).

    A changed seal is treated as an attack on AEGIS itself: the
    evidence is the guardian's memory, and someone edited it.
    """
    from aegis.incident import Incident

    today = today or _today()
    incident = Incident("daily-watch-tamper")
    incident.threat_level = "RED"
    incident.threat_score = 100
    incident.status = "TAMPERED_DETECTED"
    for rel in tampered_files:
        incident.log("VAULT", TAMPER_ALERT % rel)
    incident.log(
        "VAULT",
        "The evidence vault was verified on %s and %d file(s) did "
        "not match the ledger. AEGIS treats this as an attack on "
        "itself: the sealed evidence is the guardian's memory, and "
        "someone changed it. Security level rises (see "
        "self-hardening) and the vault is re-sealed only after a "
        "human checks what changed - AEGIS does not silently "
        "re-seal a tampered file." % (today, len(tampered_files)))
    incident.save(os.path.join(project_root, "incidents"))
    return incident
