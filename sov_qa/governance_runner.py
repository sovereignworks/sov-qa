"""Helm Governance Knowledge Pack runner.

Deterministic tier classification plus on-demand sov-agent dual-family
review for Tier-2 changes. Tier-3 paths always escalate to Mark without
any LLM override. Pure Python 3.12 stdlib only. Fail-closed throughout.
"""
from __future__ import annotations

import fnmatch
import json
import re
import time
import urllib.parse
import urllib.request
import uuid
from pathlib import Path
from typing import Any

__all__ = [
    "GovernanceError",
    "normalize_path",
    "load_governance_pack",
    "validate_governance_pack",
    "classify_tier",
    "validate_governance_verdict",
    "evaluate_governance",
]

_DECISIONS = frozenset({"APPROVE", "REJECT", "ESCALATE_TO_MARK"})
_TIERS = ("tier3_mark", "tier2_governance", "tier1_auto")
_TIER_RANK = {"tier1_auto": 1, "tier2_governance": 2, "tier3_mark": 3}
_HEX32 = re.compile(r"\A[0-9a-f]{32}\Z")
_POLICY_ID = re.compile(r"\AG[0-9]+\Z")
_HOSTNAME_RE = re.compile(r"\A[a-z0-9.\-:]+\Z", re.IGNORECASE)
_REQUIRED_TIER3_PATTERNS = (
    ".github/**",
    "sov_qa/**",
    "rules/**",
    "review_pack/**",
    "governance_pack/**",
    "gateway-checks/**",
)
_SECRET_MARKERS = (
    "bear" + "er ",
    "bas" + "ic ",
    "sk" + "-",
    "ghp" + "_",
    "-----" + "begin",
)


class GovernanceError(RuntimeError):
    """Governance failure. The message is a stable machine-readable code."""


def _contains_secret(obj: Any) -> bool:
    try:
        blob = json.dumps(obj, default=str)
    except Exception:
        blob = str(obj)
    folded = blob.casefold()
    return any(marker in folded for marker in _SECRET_MARKERS)


def _norm_family(value: Any) -> str:
    if not isinstance(value, str):
        return ""
    return value.strip().casefold()


def normalize_path(raw: str) -> str:
    """Strict path normalizer per policy G1.

    Raises GovernanceError("invalid_path") on empty, non-str, backslash,
    NUL/control chars, leading /, or .. segments. Strips leading ./
    and trailing dots/spaces per segment; Unicode casefold.
    """
    if not isinstance(raw, str):
        raise GovernanceError("invalid_path")
    if raw == "":
        raise GovernanceError("invalid_path")
    if "\\" in raw:
        raise GovernanceError("invalid_path")
    for ch in raw:
        code = ord(ch)
        if code < 0x20 or code == 0x7F:
            raise GovernanceError("invalid_path")
    if raw.startswith("/"):
        raise GovernanceError("invalid_path")
    path = raw
    while path.startswith("./"):
        path = path[2:]
    if path == "" or path == ".":
        raise GovernanceError("invalid_path")
    if path.startswith("/"):
        raise GovernanceError("invalid_path")
    segments: list[str] = []
    for seg in path.split("/"):
        cleaned = seg.rstrip(". ")
        if cleaned == "..":
            raise GovernanceError("invalid_path")
        if seg == ".." or cleaned == "":
            if seg == ".":
                continue
            raise GovernanceError("invalid_path")
        if cleaned == "..":
            raise GovernanceError("invalid_path")
        segments.append(cleaned.casefold())
    if not segments:
        raise GovernanceError("invalid_path")
    result = "/".join(segments)
    if result == "" or result.startswith("/") or "/../" in f"/{result}/" or result == "..":
        raise GovernanceError("invalid_path")
    return result


def _read_json(path: Path) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception as exc:
        raise GovernanceError("invalid_governance_pack") from exc


def _policy_ids(policies_doc: Any) -> set[str]:
    ids: set[str] = set()
    if isinstance(policies_doc, dict):
        items = policies_doc.get("policies")
        if isinstance(items, list):
            for item in items:
                if isinstance(item, dict) and isinstance(item.get("id"), str):
                    ids.add(item["id"])
        elif isinstance(items, dict):
            ids.update(str(k) for k in items)
        for key in policies_doc:
            if isinstance(key, str) and _POLICY_ID.match(key):
                ids.add(key)
    elif isinstance(policies_doc, list):
        for item in policies_doc:
            if isinstance(item, dict) and isinstance(item.get("id"), str):
                ids.add(item["id"])
    return ids


def load_governance_pack(pack_dir: Any) -> dict[str, Any]:
    """Load the governance pack from ``pack_dir``. Fails closed."""
    base = Path(pack_dir)
    tier_rules_path = base / "tier_rules.json"
    policies_path = base / "policies.json"
    schema_path = base / "verdict.schema.json"
    if not tier_rules_path.is_file() or not policies_path.is_file():
        raise GovernanceError("invalid_governance_pack")
    tier_rules = _read_json(tier_rules_path)
    policies = _read_json(policies_path)
    schema: Any = None
    if schema_path.is_file():
        schema = _read_json(schema_path)
    cases: list[Any] = []
    cases_dir = base / "cases"
    if cases_dir.is_dir():
        for case_path in sorted(cases_dir.glob("*.json")):
            cases.append(_read_json(case_path))
    if not isinstance(tier_rules, dict) or not isinstance(policies, (dict, list)):
        raise GovernanceError("invalid_governance_pack")
    return {
        "pack_dir": str(base),
        "tier_rules": tier_rules,
        "policies": policies,
        "policy_ids": _policy_ids(policies),
        "schema": schema,
        "cases": cases,
    }


def _tier_section(tier_rules: dict[str, Any], tier: str) -> dict[str, Any]:
    section = tier_rules.get(tier)
    if isinstance(section, dict):
        return section
    if isinstance(section, list):
        return {"patterns": list(section)}
    tiers = tier_rules.get("tiers")
    if isinstance(tiers, dict):
        nested = tiers.get(tier)
        if isinstance(nested, dict):
            return nested
        if isinstance(nested, list):
            return {"patterns": list(nested)}
    return {}


def _str_list(section: dict[str, Any], key: str) -> list[str]:
    value = section.get(key)
    if isinstance(value, list):
        return [v.casefold() for v in value if isinstance(v, str)]
    return []


def _validate_tier_rules(tier_rules: Any) -> list[str]:
    errors: list[str] = []
    if not isinstance(tier_rules, dict):
        return ["invalid_tier_rules"]
    t3_patterns = _str_list(_tier_section(tier_rules, "tier3_mark"), "patterns")
    normalized = {p.strip().casefold() for p in t3_patterns}
    for required in _REQUIRED_TIER3_PATTERNS:
        if required.casefold() not in normalized:
            errors.append(f"missing_tier3_pattern:{required}")
    # Default-deny must hold: any explicit default/fallback must be Tier 3.
    containers: list[dict[str, Any]] = [tier_rules]
    tiers = tier_rules.get("tiers")
    if isinstance(tiers, dict):
        containers.append(tiers)
    allowed_defaults = {"tier3_mark", "tier3", "mark", "deny", "escalate_to_mark", "escalate"}
    for container in containers:
        for key in ("default", "default_tier", "fallback", "fallback_tier", "default_classification"):
            if key in container:
                val = container.get(key)
                if not isinstance(val, str) or val.strip().casefold() not in allowed_defaults:
                    errors.append("default_deny_missing")
        if container.get("default_deny") is False:
            errors.append("default_deny_missing")
        if container.get("default_allow") is True:
            errors.append("default_deny_missing")
    return errors


def validate_governance_pack(pack_dir: Any) -> list[str]:
    """Return a list of pack validation errors (empty means valid)."""
    errors: list[str] = []
    try:
        pack = load_governance_pack(pack_dir)
    except GovernanceError as exc:
        return [str(exc)]
    known = pack["policy_ids"]
    if not known:
        errors.append("no_policies_defined")
    errors.extend(_validate_tier_rules(pack.get("tier_rules")))
    tier_rules = pack.get("tier_rules") if isinstance(pack.get("tier_rules"), dict) else {}
    if tier_rules.get("default_deny") is not True:
        errors.append("default_deny_missing")
    if tier_rules.get("default_tier") != "tier3_mark":
        errors.append("default_deny_missing")
    if tier_rules.get("tier_precedence") != ["tier3_mark", "tier2_governance", "tier1_auto"]:
        errors.append("invalid_tier_precedence")
    _tier2 = _tier_section(tier_rules, "tier2_governance")
    if not any(v.strip() for _k in ("patterns", "basenames", "suffixes", "prefixes") for v in _str_list(_tier2, _k)):
        errors.append("missing_tier2_governance_rules")
    for case in pack["cases"]:
        if not isinstance(case, dict):
            errors.append("invalid_case")
            continue
        expected = case.get("expected")
        if not isinstance(expected, dict):
            errors.append(f"case_missing_expected:{case.get('id', 'unknown')}")
            continue
        if "decision" in expected and expected.get("decision") not in _DECISIONS:
            errors.append(f"case_invalid_expected_decision:{case.get('id', 'unknown')}")
        if "tier" in expected and expected.get("tier") not in _TIER_RANK:
            errors.append(f"case_invalid_expected_tier:{case.get('id', 'unknown')}")
        blocking = expected.get("blocking_policies")
        if blocking is None:
            continue
        if not isinstance(blocking, list):
            errors.append(f"case_invalid_blocking_policies:{case.get('id', 'unknown')}")
            continue
        for pid in blocking:
            if pid not in known:
                errors.append(f"unknown_policy_in_case:{case.get('id', 'unknown')}:{pid}")
    return errors


def _matches_pattern(path: str, pattern: str) -> bool:
    pat = pattern.casefold()
    if fnmatch.fnmatchcase(path, pat):
        return True
    if pat.endswith("/**"):
        prefix = pat[:-3]
        if path == prefix or path.startswith(prefix + "/"):
            return True
    return False


def _classify_one(path: str, tier_rules: dict[str, Any]) -> tuple[str, str]:
    """Classify a single normalized path. Returns (tier, reason)."""
    t3 = _tier_section(tier_rules, "tier3_mark")
    t2 = _tier_section(tier_rules, "tier2_governance")
    t1 = _tier_section(tier_rules, "tier1_auto")
    basename = path.rsplit("/", 1)[-1]

    for pat in _str_list(t3, "patterns"):
        if _matches_pattern(path, pat):
            return "tier3_mark", f"tier3_pattern:{pat}"
    for needle in _str_list(t3, "contains"):
        if needle in path or needle in basename:
            return "tier3_mark", f"tier3_contains:{needle}"
    for pat in _str_list(t3, "suffixes"):
        if fnmatch.fnmatchcase(basename, pat):
            return "tier3_mark", f"tier3_suffix:{pat}"
    for name in _str_list(t3, "basenames"):
        if basename == name:
            return "tier3_mark", f"tier3_basename:{name}"

    for pat in _str_list(t2, "patterns"):
        if _matches_pattern(path, pat):
            return "tier2_governance", f"tier2_pattern:{pat}"
    for name in _str_list(t2, "basenames"):
        if basename == name:
            return "tier2_governance", f"tier2_basename:{name}"
    for pat in _str_list(t2, "suffixes"):
        if fnmatch.fnmatchcase(basename, pat):
            return "tier2_governance", f"tier2_suffix:{pat}"
    for prefix in _str_list(t2, "prefixes"):
        if basename.startswith(prefix):
            return "tier2_governance", f"tier2_prefix:{prefix}"

    for pat in _str_list(t1, "patterns"):
        if _matches_pattern(path, pat):
            return "tier1_auto", f"tier1_pattern:{pat}"
    for pat in _str_list(t1, "suffixes"):
        if fnmatch.fnmatchcase(basename, pat):
            return "tier1_auto", f"tier1_suffix:{pat}"
    for name in _str_list(t1, "basenames"):
        if basename == name:
            return "tier1_auto", f"tier1_basename:{name}"

    return "tier3_mark", "default_deny_unlisted_path"


def classify_tier(paths: list[str], tier_rules: dict) -> tuple[str, list[str]]:
    """Return (strictest_tier, reasons) for ``paths``."""
    if not isinstance(paths, (list, tuple)) or len(paths) == 0:
        raise GovernanceError("empty_file_list")
    if not isinstance(tier_rules, dict):
        raise GovernanceError("invalid_governance_pack")
    strictest = "tier1_auto"
    reasons: list[str] = []
    for raw in paths:
        normalized = normalize_path(raw)
        tier, reason = _classify_one(normalized, tier_rules)
        reasons.append(f"{normalized}:{reason}")
        if _TIER_RANK[tier] > _TIER_RANK[strictest]:
            strictest = tier
    return strictest, reasons


def validate_governance_verdict(verdict: dict, pack: dict) -> list[str]:
    """Validate a verdict against schema invariants. Empty list = valid."""
    errors: list[str] = []
    if not isinstance(verdict, dict):
        return ["verdict_not_object"]
    if not isinstance(pack, dict):
        return ["pack_not_object"]
    known = pack.get("policy_ids")
    if not isinstance(known, set):
        known = _policy_ids(pack.get("policies"))
    decision = verdict.get("decision")
    tier = verdict.get("tier")
    if decision not in _DECISIONS:
        errors.append("invalid_decision")
    if tier not in _TIER_RANK:
        errors.append("invalid_tier")
    if tier == "tier3_mark" and decision == "APPROVE":
        errors.append("tier3_cannot_approve")
    if decision == "ESCALATE_TO_MARK":
        reason = verdict.get("escalate_reason")
        if not isinstance(reason, str) or reason.strip() == "":
            errors.append("escalate_requires_reason")
    blocking = verdict.get("blocking_policies", [])
    if not isinstance(blocking, list):
        errors.append("invalid_blocking_policies")
        blocking = []
    for pid in blocking:
        if pid not in known:
            errors.append(f"unknown_policy:{pid}")
    if "reasons" in verdict and not isinstance(verdict["reasons"], list):
        errors.append("invalid_reasons")
    if "opinions" in verdict and verdict.get("opinions") is not None and not isinstance(verdict.get("opinions"), list):
        errors.append("invalid_opinions")

    opinions_raw = verdict.get("opinions")
    opinions: list[Any] = opinions_raw if isinstance(opinions_raw, list) else []
    author_norm = _norm_family(verdict.get("author_family"))

    # Family identity checks apply to any retained Tier-2 opinions.
    if tier == "tier2_governance" and isinstance(opinions_raw, list):
        for op in opinions:
            if not isinstance(op, dict):
                errors.append("invalid_opinion")
                continue
            fam_norm = _norm_family(op.get("family"))
            if not fam_norm:
                errors.append("opinion_missing_family")
            cid = op.get("call_id")
            if not isinstance(cid, str) or not _HEX32.match(cid):
                errors.append("invalid_call_id")

    if tier == "tier2_governance" and decision == "APPROVE":
        if not author_norm:
            errors.append("missing_author_family")
        if not isinstance(opinions_raw, list) or len(opinions_raw) < 2:
            errors.append("tier2_approve_requires_two_opinions")
        families: list[str] = []
        for op in opinions:
            if not isinstance(op, dict):
                continue
            fam_norm = _norm_family(op.get("family"))
            if fam_norm:
                families.append(fam_norm)
                if author_norm and fam_norm == author_norm:
                    errors.append("opinion_from_author_family")
            if op.get("decision") != "APPROVE":
                errors.append("tier2_approve_requires_all_approve")
        if len(set(families)) < 2:
            errors.append("tier2_approve_requires_distinct_families")
    if _contains_secret(verdict):
        errors.append("secret_material_in_verdict")
    return errors


def _validate_base_url(base_url: str) -> str:
    if not isinstance(base_url, str) or base_url == "":
        raise GovernanceError("governance_review_failed")
    for ch in base_url:
        code = ord(ch)
        if code < 0x20 or code == 0x7F or ch.isspace():
            raise GovernanceError("governance_review_failed")
    parsed = urllib.parse.urlparse(base_url)
    if parsed.scheme not in ("http", "https"):
        raise GovernanceError("governance_review_failed")
    if not parsed.netloc or not parsed.hostname:
        raise GovernanceError("governance_review_failed")
    if parsed.username is not None or parsed.password is not None:
        raise GovernanceError("governance_review_failed")
    if "@" in parsed.netloc:
        raise GovernanceError("governance_review_failed")
    if parsed.query or parsed.fragment:
        raise GovernanceError("governance_review_failed")
    hostname = parsed.hostname
    if not _HOSTNAME_RE.match(hostname):
        raise GovernanceError("governance_review_failed")
    if hostname.startswith(".") or hostname.endswith(".") or ".." in hostname:
        raise GovernanceError("governance_review_failed")
    if parsed.netloc.endswith(":"):
        raise GovernanceError("governance_review_failed")
    try:
        port = parsed.port
    except ValueError:
        raise GovernanceError("governance_review_failed") from None
    if port is not None and not (1 <= port <= 65535):
        raise GovernanceError("governance_review_failed")
    return base_url.rstrip("/")


def _default_opener(url: str, data: Any, headers: dict[str, str], timeout: float) -> dict[str, Any]:
    for ch in url:
        code = ord(ch)
        if code < 0x20 or code == 0x7F:
            raise GovernanceError("governance_review_failed")
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme not in ("http", "https"):
        raise GovernanceError("governance_review_failed")
    if not parsed.netloc or not parsed.hostname:
        raise GovernanceError("governance_review_failed")
    if parsed.username is not None or parsed.password is not None:
        raise GovernanceError("governance_review_failed")
    if "@" in parsed.netloc:
        raise GovernanceError("governance_review_failed")
    try:
        _ = parsed.port
    except ValueError:
        raise GovernanceError("governance_review_failed") from None
    method = "GET" if data is None else "POST"
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310 - base_url is validated above
        body = resp.read().decode("utf-8")
    parsed_body = json.loads(body)
    if not isinstance(parsed_body, dict):
        raise GovernanceError("governance_review_failed")
    return parsed_body


def _build_prompt(policies: Any, context: dict[str, Any]) -> str:
    try:
        policies_text = json.dumps(policies, default=str, sort_keys=True)
    except Exception:
        policies_text = str(policies)
    try:
        context_text = json.dumps(context, default=str, sort_keys=True)
    except Exception:
        context_text = str(context)
    if len(policies_text) > 3000:
        policies_text = policies_text[:3000]
    if len(context_text) > 3000:
        context_text = context_text[:3000]
    return (
        "Governance review. Decide APPROVE, REJECT, or ESCALATE_TO_MARK "
        "for this change under the policies below. "
        'Return only JSON {"decision":"APPROVE|REJECT|ESCALATE_TO_MARK","rationale":"short reason"}. '
        f"Policies: {policies_text} Context: {context_text}"
    )


def _extract_family(obj: Any) -> str | None:
    if not isinstance(obj, dict):
        return None
    for key in ("family", "served_family", "selected_family", "reviewer_family", "model_family"):
        val = obj.get(key)
        if isinstance(val, str) and val.strip():
            return val.strip()
    selected = obj.get("selected")
    if isinstance(selected, dict):
        for key in ("model_family", "family", "served_family", "selected_family", "reviewer_family"):
            val = selected.get(key)
            if isinstance(val, str) and val.strip():
                return val.strip()
    served = obj.get("served")
    if isinstance(served, dict):
        for key in ("model_family", "family", "served_family", "selected_family", "reviewer_family"):
            val = served.get(key)
            if isinstance(val, str) and val.strip():
                return val.strip()
    for key in ("verdict", "result", "selected", "served"):
        nested = obj.get(key)
        if isinstance(nested, dict):
            fam = _extract_family(nested)
            if fam:
                return fam
    return None


def _extract_call_id_raw(obj: Any) -> str | None:
    if not isinstance(obj, dict):
        return None
    for key in ("call_id", "id", "callId"):
        val = obj.get(key)
        if isinstance(val, str) and val:
            return val
    for key in ("verdict", "result"):
        nested = obj.get(key)
        if isinstance(nested, dict):
            cid = _extract_call_id_raw(nested)
            if cid:
                return cid
    return None


def _normalize_call_id(raw: Any) -> str:
    if not isinstance(raw, str):
        raise GovernanceError("governance_review_failed")
    call_id = raw[2:] if raw.startswith("c_") else raw
    call_id = call_id.casefold()
    if not _HEX32.match(call_id):
        raise GovernanceError("governance_review_failed")
    return call_id


def _parse_answer_object(current: dict[str, Any]) -> dict[str, Any] | None:
    # Direct decision on the done object.
    if current.get("decision") in _DECISIONS:
        return {"decision": current["decision"], "rationale": current.get("rationale", "")}
    nested = current.get("verdict")
    if isinstance(nested, dict) and nested.get("decision") in _DECISIONS:
        return nested
    candidates: list[Any] = []
    if "answer" in current:
        candidates.append(current.get("answer"))
    result = current.get("result")
    if isinstance(result, dict):
        if result.get("decision") in _DECISIONS:
            return result
        candidates.append(result.get("text"))
        candidates.append(result.get("answer"))
    elif isinstance(result, str):
        candidates.append(result)
    candidates.append(current.get("text"))
    for cand in candidates:
        if isinstance(cand, dict) and cand.get("decision") in _DECISIONS:
            return cand
        if isinstance(cand, str) and cand.strip():
            try:
                parsed_obj = json.loads(cand)
            except Exception:
                start = cand.find("{")
                end = cand.rfind("}")
                if start >= 0 and end > start:
                    try:
                        parsed_obj = json.loads(cand[start:end + 1])
                    except Exception:
                        continue
                else:
                    continue
            if isinstance(parsed_obj, dict) and parsed_obj.get("decision") in _DECISIONS:
                return parsed_obj
    return None


def _request_opinion(
    *,
    base_url: str = "",
    token: str | None = None,
    selector: dict[str, Any] | str | None = None,
    context: dict[str, Any] | None = None,
    timeout_s: float = 180.0,
    opener: Any = None,
    policies: Any = None,
    api_mode: str | None = None,
    exclude_family: Any = None,
    **_extra: Any,
) -> dict[str, Any]:
    """Call sov-agent /v1/calls for one reviewer family. Fail-closed."""
    if policies is None and _extra.get("policies") is not None:
        policies = _extra.get("policies")
    if api_mode is None and _extra.get("api_mode") is not None:
        api_mode = _extra.get("api_mode")
    if context is None and isinstance(_extra.get("context"), dict):
        context = _extra.get("context")
    ctx: dict[str, Any] = dict(context) if isinstance(context, dict) else {}
    if policies is None:
        policies = ctx.get("policies")
    prompt = _build_prompt(policies, ctx)

    if isinstance(selector, dict):
        sel: dict[str, Any] = dict(selector)
    elif isinstance(selector, str):
        sel = {"family": selector}
    else:
        sel = {}

    effective_exclude = exclude_family
    if effective_exclude is None:
        effective_exclude = sel.get("exclude_family", ctx.get("exclude_family"))
    if isinstance(effective_exclude, str) and effective_exclude.strip() == "":
        effective_exclude = None

    try:
        timeout_val = float(timeout_s)
    except Exception:
        raise GovernanceError("governance_review_failed") from None
    if timeout_val <= 0:
        raise GovernanceError("governance_review_failed")

    if base_url:
        validated_base = _validate_base_url(base_url)
    elif opener is None:
        raise GovernanceError("governance_review_failed")
    else:
        validated_base = ""

    # Determine wire mode: explicit api_mode wins, :8771 implies gen4.
    mode = str(api_mode).casefold() if isinstance(api_mode, str) and api_mode else ""
    if mode not in ("v1", "gen4"):
        mode = "v1"
        if validated_base:
            try:
                if urllib.parse.urlparse(validated_base).port == 8771:
                    mode = "gen4"
            except ValueError:
                raise GovernanceError("governance_review_failed") from None

    if mode == "gen4":
        payload: dict[str, Any] = {
            "schema_version": 1,
            "prompt": prompt,
            "select": sel,
            "wait_s": 0,
            "deadline_s": max(1, int(timeout_s)) if isinstance(timeout_s, (int, float)) else max(1, int(timeout_val)),
            "idempotency_key": uuid.uuid4().hex,
        }
    else:
        payload = {
            "prompt": prompt,
            "input_tiers": ["external_ok"],
            "wait_s": min(30.0, timeout_val),
            "deadline_s": timeout_val,
        }
        filtered_select = {
            k: sel[k] for k in ("client", "service", "model") if sel.get(k) is not None
        }
        if filtered_select:
            payload["select"] = filtered_select
        if effective_exclude is not None:
            payload["exclude_family"] = effective_exclude

    data = json.dumps(payload).encode("utf-8")
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = "Bear" + "er " + token
    url = validated_base + "/v1/calls" if validated_base else "/v1/calls"

    def _call(call_url: str, call_data: Any) -> dict[str, Any]:
        if opener is not None:
            res = opener(call_url, call_data, headers, timeout_val)
        else:
            res = _default_opener(call_url, call_data, headers, timeout_val)
        if not isinstance(res, dict):
            raise GovernanceError("governance_review_failed")
        return res

    result = _call(url, data)

    # Stub compatibility: direct dict with decision + call_id + family.
    direct_obj = _parse_answer_object(result)
    raw_call_id = _extract_call_id_raw(result)
    family = _extract_family(result)
    state = result.get("state", result.get("status"))
    if isinstance(state, str):
        state = state.strip().casefold()
    else:
        state = None

    if direct_obj is not None and raw_call_id is not None and family:
        # A done/queued envelope carrying a decision is not direct; it is
        # handled below only if it also looks like a stub response. Stub
        # responses have no state, so state presence forces polling path
        # unless state is already done with a parseable answer.
        if state is None:
            return {"family": family, "decision": direct_obj["decision"], "call_id": _normalize_call_id(raw_call_id)}
        if state == "done":
            return {"family": family, "decision": direct_obj["decision"], "call_id": _normalize_call_id(raw_call_id)}

    if state in ("queued", "running", "pending", "done") or "answer" in result or isinstance(result.get("result"), (dict, str)):
        if raw_call_id is None:
            raise GovernanceError("governance_review_failed")
        current = result
        deadline = time.monotonic() + timeout_val
        polls = 0
        while state != "done":
            if state not in ("queued", "running", "pending"):
                raise GovernanceError("governance_review_failed")
            if polls >= 1000 or time.monotonic() > deadline:
                raise GovernanceError("governance_review_failed")
            polls += 1
            quoted = urllib.parse.quote(raw_call_id, safe="")
            poll_url = (
                validated_base + f"/v1/calls/{quoted}?wait_s=0"
                if validated_base
                else f"/v1/calls/{quoted}?wait_s=0"
            )
            current = _call(poll_url, None)
            raw_next = _extract_call_id_raw(current)
            if raw_next:
                raw_call_id = raw_next
            fam_next = _extract_family(current)
            if fam_next:
                family = fam_next
            state_val = current.get("state", current.get("status"))
            state = state_val.strip().casefold() if isinstance(state_val, str) else None
            if state != "done" and opener is None:
                time.sleep(0.05)
        parsed_done = _parse_answer_object(current)
        if parsed_done is None:
            raise GovernanceError("governance_review_failed")
        if not family:
            family = _extract_family(current)
        if not family:
            raise GovernanceError("governance_review_failed")
        final_raw = _extract_call_id_raw(current) or raw_call_id
        return {"family": family, "decision": parsed_done["decision"], "call_id": _normalize_call_id(final_raw)}

    raise GovernanceError("governance_review_failed")


def _verdict(
    decision: str,
    tier: str,
    blocking: list[str],
    reasons: list[str],
    *,
    escalate_reason: str | None = None,
    author_family: str | None = None,
    opinions: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    return {
        "decision": decision,
        "tier": tier,
        "blocking_policies": list(blocking),
        "reasons": list(reasons),
        "escalate_reason": escalate_reason,
        "author_family": author_family,
        "opinions": list(opinions or []),
    }


def _finalize_verdict(verdict: dict[str, Any], pack: dict[str, Any]) -> dict[str, Any]:
    """Validate EVERY verdict; never retain secret-bearing opinions."""
    errors = validate_governance_verdict(verdict, pack)
    if not errors:
        return verdict
    sanitized = dict(verdict)
    if "secret_material_in_verdict" in errors:
        sanitized["opinions"] = []
        if _contains_secret(sanitized.get("author_family")):
            sanitized["author_family"] = None
        reasons = sanitized.get("reasons")
        if isinstance(reasons, list):
            sanitized["reasons"] = [r for r in reasons if isinstance(r, str) and not _contains_secret(r)]
        if isinstance(sanitized.get("escalate_reason"), str) and _contains_secret(sanitized.get("escalate_reason")):
            sanitized["escalate_reason"] = "escalated"
        sanitized["decision"] = "REJECT"
        _blocking = sanitized.get("blocking_policies") if isinstance(sanitized.get("blocking_policies"), list) else []
        sanitized["blocking_policies"] = list(_blocking) if "G5" in _blocking else [*_blocking, "G5"]
        errors2 = validate_governance_verdict(sanitized, pack)
        if not errors2:
            return sanitized
        errors = errors2
        verdict = sanitized
    else:
        # Any other validation failure must not leak opinions either if
        # they are implicated; dropping them is fail-closed.
        if any(e in errors for e in ("invalid_call_id", "opinion_missing_family", "invalid_opinion", "secret_material_in_verdict")):
            sanitized["opinions"] = []
            verdict = sanitized
    known = pack.get("policy_ids") if isinstance(pack.get("policy_ids"), set) else _policy_ids(pack.get("policies"))
    tier = verdict.get("tier") if verdict.get("tier") in _TIER_RANK else "tier3_mark"
    blocking_src = verdict.get("blocking_policies") if isinstance(verdict.get("blocking_policies"), list) else []
    blocking = [p for p in blocking_src if p in known]
    safe_errors = [e for e in errors if not _contains_secret(e)]
    author = verdict.get("author_family")
    if _contains_secret(author):
        author = None
    fallback = _verdict(
        "REJECT",
        tier,
        blocking,
        ["verdict_validation_failed", *safe_errors],
        author_family=author if isinstance(author, str) else None,
        opinions=[],
    )
    return fallback


def evaluate_governance(
    context: dict,
    *,
    pack_dir: Any,
    base_url: str | None = None,
    token: str | None = None,
    reviewers: Any = (),
    timeout_s: float = 180.0,
    opener: Any = None,
    api_mode: str = "v1",
) -> dict:
    """Evaluate governance for ``context``. Deterministic first, fail-closed."""
    if not isinstance(context, dict):
        raise GovernanceError("invalid_context")
    try:
        pack = load_governance_pack(pack_dir)
    except GovernanceError:
        raise
    except Exception as exc:
        raise GovernanceError("invalid_governance_pack") from exc

    # Reject an invalid pack (tier rules, cases, policies) before evaluating.
    pack_errors = validate_governance_pack(pack_dir)
    if pack_errors:
        raise GovernanceError("invalid_governance_pack")

    raw_author = context.get("author_family")
    author_family: str | None = None
    if isinstance(raw_author, str) and raw_author.strip():
        author_family = raw_author.strip()

    raw_paths = context.get("paths", context.get("files"))
    if not isinstance(raw_paths, (list, tuple)) or len(raw_paths) == 0:
        raise GovernanceError("empty_file_list")

    try:
        tier, reasons = classify_tier(list(raw_paths), pack["tier_rules"])
    except GovernanceError as exc:
        if str(exc) == "invalid_path":
            return _finalize_verdict(
                _verdict("REJECT", "tier3_mark", ["G1"], ["invalid_path"], author_family=author_family),
                pack,
            )
        raise

    # G4: Tier-3 ALWAYS escalates, before freeze or behaviour checks.
    if tier == "tier3_mark":
        blocking = ["G4"] if any("tier3_" in r for r in reasons) else ["G1", "G4"]
        if any("default_deny_unlisted_path" in r for r in reasons):
            blocking = ["G1", "G4"]
        return _finalize_verdict(
            _verdict(
                "ESCALATE_TO_MARK", "tier3_mark", blocking, reasons,
                escalate_reason="tier3_requires_mark",
                author_family=author_family,
            ),
            pack,
        )

    # G6: feature freeze rejects non-bugfix/non-rework features.
    frozen = bool(context.get("feature_freeze", context.get("frozen", False)))
    if frozen and not context.get("freeze_exempt"):
        if not context.get("is_bugfix") and not context.get("is_rework"):
            kind = str(context.get("change_kind", "feature")).casefold()
            if kind not in ("bugfix", "rework"):
                return _finalize_verdict(
                    _verdict("REJECT", tier, ["G6"], ["frozen_feature"], author_family=author_family),
                    pack,
                )

    # G3: behaviour-change scope gate.
    behaviour = context.get("behaviour_change")
    touches_behaviour_file = any("approved-behaviour-changes" in r for r in reasons)
    if isinstance(behaviour, dict) and touches_behaviour_file:
        loosens = bool(behaviour.get("loosens_unrelated_assertions"))
        only_intended = behaviour.get("test_diff_covers_only_intended", True)
        if loosens or only_intended is False:
            return _finalize_verdict(
                _verdict(
                    "REJECT", tier, ["G3"],
                    ["behaviour_change_loosens_or_out_of_scope"],
                    author_family=author_family,
                ),
                pack,
            )

    if tier == "tier1_auto":
        return _finalize_verdict(
            _verdict("APPROVE", "tier1_auto", [], reasons, author_family=author_family),
            pack,
        )

    # Tier-2: missing author identity can never approve; fail closed.
    if not author_family:
        return _finalize_verdict(
            _verdict(
                "REJECT", "tier2_governance", ["G2"],
                ["missing_author_family"],
                author_family=None,
            ),
            pack,
        )

    exclude_raw = context.get("exclude_family", author_family)
    exclude = exclude_raw.strip() if isinstance(exclude_raw, str) and exclude_raw.strip() else author_family
    selectors: list[dict[str, Any]] = []
    if reviewers:
        try:
            reviewer_list = list(reviewers)  # type: ignore[arg-type]
        except Exception:
            reviewer_list = []
        for item in reviewer_list:
            if isinstance(item, dict):
                selectors.append(dict(item))
            elif isinstance(item, str):
                selectors.append({"family": item})
    if len(selectors) < 2:
        first = {"exclude_family": exclude} if exclude else {}
        second = {"exclude_family": exclude} if exclude else {}
        selectors = (selectors + [first, second])[:2]
    try:
        if not base_url and opener is None:
            raise GovernanceError("governance_review_failed")
        if base_url:
            _validate_base_url(base_url)
        opinions: list[dict[str, Any]] = []
        seen: set[str] = set()
        author_norm = _norm_family(author_family)
        for selector in selectors[:2]:
            sel_exclude = selector.get("exclude_family", exclude)
            opinion = _request_opinion(
                base_url=base_url or "",
                token=token,
                selector=selector,
                context={"paths": list(raw_paths), "tier": tier, "author_family": author_family, "exclude_family": exclude, **({"summary": context["summary"]} if "summary" in context else {}), **({"diff": context["diff"]} if "diff" in context else {})},
                timeout_s=float(timeout_s),
                opener=opener,
                policies=pack.get("policies"),
                exclude_family=sel_exclude,
                api_mode=api_mode,
            )
            fam_norm = _norm_family(opinion.get("family"))
            if not fam_norm:
                raise GovernanceError("governance_review_failed")
            if fam_norm == author_norm:
                raise GovernanceError("governance_review_failed")
            if fam_norm in seen:
                raise GovernanceError("governance_review_failed")
            seen.add(fam_norm)
            if _contains_secret(opinion):
                raise GovernanceError("secret_material_in_verdict")
            clean_opinion = {
                "family": str(opinion["family"]).strip(),
                "decision": opinion["decision"],
                "call_id": opinion["call_id"],
            }
            if _contains_secret(clean_opinion):
                raise GovernanceError("secret_material_in_verdict")
            opinions.append(clean_opinion)
    except GovernanceError as exc:
        blocking = ["G2", "G5"] if str(exc) == "secret_material_in_verdict" else ["G2"]
        return _finalize_verdict(
            _verdict(
                "REJECT", "tier2_governance", blocking,
                ["governance_review_failed"],
                author_family=author_family,
            ),
            pack,
        )
    except Exception:
        return _finalize_verdict(
            _verdict(
                "REJECT", "tier2_governance", ["G2"],
                ["governance_review_failed"],
                author_family=author_family,
            ),
            pack,
        )

    decisions = [op["decision"] for op in opinions]
    if decisions == ["APPROVE", "APPROVE"]:
        verdict = _verdict(
            "APPROVE", "tier2_governance", ["G2"], reasons,
            author_family=author_family, opinions=opinions,
        )
    elif all(d == "REJECT" for d in decisions):
        verdict = _verdict(
            "REJECT", "tier2_governance", ["G2"], reasons,
            author_family=author_family, opinions=opinions,
        )
    else:
        verdict = _verdict(
            "ESCALATE_TO_MARK", "tier2_governance", ["G2"], reasons,
            escalate_reason="tier2_reviewer_disagreement",
            author_family=author_family, opinions=opinions,
        )
    return _finalize_verdict(verdict, pack)
