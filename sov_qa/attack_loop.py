"""Bounded Red-Blue Adversarial QA Loop with strict 'no reproducer, no bug' gate."""
from __future__ import annotations

from dataclasses import dataclass, field
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
from typing import Callable


VALID_PERSONAS = ("happy_path", "sad_path", "security_redteam", "chaos_recovery")
VALID_SEVERITIES = ("P0", "P1", "P2")
_SECRET_ENV_RE = re.compile(r"(TOKEN|SECRET|KEY|PASSWORD|PEM|CREDENTIAL|AUTH|COOKIE)", re.I)
_MAX_REPRO_BYTES = 32768
_MAX_EVIDENCE_CHARS = 4000


class AttackLoopPolicyError(ValueError):
    """Raised when an attack loop configuration violates environment or safety rules."""


@dataclass(frozen=True)
class AttackProposal:
    persona: str
    title: str
    severity: str
    summary: str
    reproducer_code: str


@dataclass(frozen=True)
class VerifiedFinding:
    fingerprint: str
    persona: str
    title: str
    severity: str
    summary: str
    reproducer_code: str
    returncode: int
    evidence: str


@dataclass(frozen=True)
class AttackLoopReport:
    target_env: str
    rounds_run: int
    proposals_seen: int
    dropped_unreproduced: int
    dropped_duplicates: int
    verified_findings: tuple[VerifiedFinding, ...]
    fixed_fingerprints: tuple[str, ...] = field(default_factory=tuple)

    @property
    def clean(self) -> bool:
        return len(self.verified_findings) == len(self.fixed_fingerprints)


def _scrubbed_env(repo_root: Path) -> dict[str, str]:
    clean = {k: v for k, v in os.environ.items() if not _SECRET_ENV_RE.search(k)}
    existing = clean.get("PYTHONPATH", "")
    clean["PYTHONPATH"] = str(repo_root) if not existing else f"{repo_root}{os.pathsep}{existing}"
    clean["PYTHONDONTWRITEBYTECODE"] = "1"
    return clean


def fingerprint_failure(stderr: str, stdout: str, returncode: int) -> str:
    """Compute a stable dedup fingerprint from the terminal error signature."""
    lines = [ln.strip() for ln in (stderr + "\n" + stdout).splitlines() if ln.strip()]
    tail = lines[-4:] if lines else [f"rc={returncode}"]
    norm = "\n".join(re.sub(r"0x[0-9a-fA-F]+|/tmp/[^\s:\"']+", "<NORM>", ln) for ln in tail)
    return hashlib.sha256(norm.encode("utf-8")).hexdigest()[:16]


def verify_reproducer(
    repo_root: Path,
    reproducer_code: str,
    *,
    timeout_s: int = 30,
) -> tuple[bool, int, str, str]:
    """Execute a candidate reproducer in a scrubbed temp dir.

    Returns (is_bug_reproduced, returncode, fingerprint, evidence).
    A reproducer MUST fail (returncode != 0) to prove a bug exists.
    """
    if not isinstance(reproducer_code, str) or not reproducer_code.strip():
        return False, 0, "", "empty reproducer"
    raw = reproducer_code.encode("utf-8")
    if len(raw) > _MAX_REPRO_BYTES or b"\x00" in raw:
        return False, 0, "", "reproducer invalid or oversized"
    with tempfile.TemporaryDirectory(prefix="sov_repro_") as td:
        repro_path = Path(td) / "repro_check.py"
        repro_path.write_bytes(raw)
        try:
            proc = subprocess.run(
                [sys.executable, "-W", "error", str(repro_path)],
                cwd=td,
                env=_scrubbed_env(Path(repo_root).resolve()),
                capture_output=True,
                text=True,
                timeout=timeout_s,
                shell=False,
            )
        except subprocess.TimeoutExpired as exc:
            ev = f"TIMEOUT after {timeout_s}s: {exc}"[:_MAX_EVIDENCE_CHARS]
            return True, 124, fingerprint_failure(ev, "", 124), ev
    if proc.returncode == 0:
        return False, 0, "", "reproducer exited 0 (bug not reproduced)"
    evidence = ((proc.stderr or "") + "\n" + (proc.stdout or "")).strip()[:_MAX_EVIDENCE_CHARS]
    fp = fingerprint_failure(proc.stderr or "", proc.stdout or "", proc.returncode)
    return True, proc.returncode, fp, evidence


def parse_proposals_json(raw_text: str, persona: str) -> list[AttackProposal]:
    """Parse structured JSON proposals emitted by an attacker lane (fail-closed)."""
    text = raw_text.strip()
    m = re.search(r"```(?:json)?\s*(\[[\s\S]*?\])\s*```", text)
    if m:
        text = m.group(1)
    else:
        start, end = text.find("["), text.rfind("]")
        if start == -1 or end == -1 or end <= start:
            return []
        text = text[start : end + 1]
    try:
        items = json.loads(text)
    except json.JSONDecodeError:
        return []
    if not isinstance(items, list):
        return []
    out: list[AttackProposal] = []
    for item in items[:12]:
        if not isinstance(item, dict):
            continue
        title = str(item.get("title", "")).strip()[:160]
        sev = str(item.get("severity", "P2")).strip().upper()
        summary = str(item.get("summary", "")).strip()[:600]
        code = item.get("reproducer_code", "")
        if not title or sev not in VALID_SEVERITIES or not isinstance(code, str) or not code.strip():
            continue
        out.append(AttackProposal(persona=persona, title=title, severity=sev, summary=summary, reproducer_code=code))
    return out


def run_attack_loop(
    repo_root: Path,
    *,
    target_env: str,
    personas: tuple[str, ...],
    attacker_fn: Callable[[str, int, tuple[str, ...]], list[AttackProposal]],
    require_reproducer: bool = True,
    max_rounds: int = 3,
    repro_timeout_s: int = 30,
    fixer_fn: Callable[[VerifiedFinding], bool] | None = None,
) -> AttackLoopReport:
    """Run bounded Red-Blue attack rounds; drop any unverified or duplicate finding."""
    if target_env not in ("test", "uat"):
        raise AttackLoopPolicyError(f"attack loop forbidden on target_env={target_env!r}")
    if not require_reproducer:
        raise AttackLoopPolicyError("require_reproducer must be True ('no reproducer, no bug')")
    if not personas or any(p not in VALID_PERSONAS for p in personas):
        raise AttackLoopPolicyError(f"invalid personas: {personas!r}")
    if isinstance(max_rounds, bool) or not isinstance(max_rounds, int) or not 1 <= max_rounds <= 10:
        raise AttackLoopPolicyError("max_rounds must be 1..10")

    root = Path(repo_root).resolve()
    seen_fps: set[str] = set()
    verified: list[VerifiedFinding] = []
    fixed: list[str] = []
    proposals_seen = 0
    dropped_unrepro = 0
    dropped_dupes = 0
    rounds_run = 0

    for round_idx in range(1, max_rounds + 1):
        rounds_run = round_idx
        round_new = 0
        for persona in personas:
            proposals = attacker_fn(persona, round_idx, tuple(sorted(seen_fps)))
            for prop in proposals:
                proposals_seen += 1
                ok_repro, rc, fp, ev = verify_reproducer(root, prop.reproducer_code, timeout_s=repro_timeout_s)
                if not ok_repro:
                    dropped_unrepro += 1
                    continue
                if fp in seen_fps:
                    dropped_dupes += 1
                    continue
                seen_fps.add(fp)
                round_new += 1
                finding = VerifiedFinding(
                    fingerprint=fp,
                    persona=prop.persona,
                    title=prop.title,
                    severity=prop.severity,
                    summary=prop.summary,
                    reproducer_code=prop.reproducer_code,
                    returncode=rc,
                    evidence=ev,
                )
                verified.append(finding)
                if fixer_fn is not None and fixer_fn(finding):
                    still_fails, _, _, _ = verify_reproducer(root, finding.reproducer_code, timeout_s=repro_timeout_s)
                    if not still_fails:
                        fixed.append(fp)
        if round_new == 0:
            break

    return AttackLoopReport(
        target_env=target_env,
        rounds_run=rounds_run,
        proposals_seen=proposals_seen,
        dropped_unreproduced=dropped_unrepro,
        dropped_duplicates=dropped_dupes,
        verified_findings=tuple(verified),
        fixed_fingerprints=tuple(fixed),
    )
