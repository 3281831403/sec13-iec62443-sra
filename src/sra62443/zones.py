"""IEC 62443 security risk assessment over zones and conduits.

A zone names its assets and the target security level each asset asks for.  A
zone target is the highest level any asset asks for, lifted to the policy floor.
A gap is the shortfall between the target and the level the zone has reached, and
a conduit must carry at least the higher target of the two zones it joins on a
protocol the assessment accepts.  The walk is zone, target, gap, conduit and
report; a refusal stops at its own stage, reports the stages walked through that
stage and clears the zones, targets and gaps it would publish.
"""

from __future__ import annotations

import re

ERROR = "invalid risk assessment"
STAGES = ("zone", "target", "gap", "conduit", "report")
MAX_LEVEL = 4
MIN_LEVEL = 1
PROTOCOLS = ("modbus-tcp", "opc-ua", "s7comm", "ethernet-ip")
MAX_ASSETS = 12
MAX_ZONES = 8
MAX_CONDUITS = 8
ZONE_PATTERN = re.compile(r"[a-z0-9]+(?:-[a-z0-9]+)*")
ASSET_PATTERN = re.compile(r"[a-z0-9][a-z0-9-]{0,15}")


def _text(value, limit):
    try:
        text = str(value).encode("ascii").decode("ascii")
    except UnicodeEncodeError as exc:
        raise ValueError(ERROR) from exc
    if not 1 <= len(text) <= limit:
        raise ValueError(ERROR)
    return text


def _level(value):
    if not isinstance(value, int) or isinstance(value, bool):
        raise ValueError(ERROR)
    if not MIN_LEVEL <= value <= MAX_LEVEL:
        raise ValueError(ERROR)
    return value


def profile():
    """Report the level range, the protocols and the assessment bounds."""
    return {
        "stages": list(STAGES),
        "min_level": MIN_LEVEL,
        "max_level": MAX_LEVEL,
        "protocols": list(PROTOCOLS),
        "max_assets": MAX_ASSETS,
        "max_zones": MAX_ZONES,
        "max_conduits": MAX_CONDUITS,
    }


def normalize_zone(text):
    """Fold one zone name into its canonical lower case form."""
    body = _text(text, 32).strip().lower().replace(" ", "-")
    if not 2 <= len(body) <= 16 or not ZONE_PATTERN.fullmatch(body):
        raise ValueError(ERROR)
    return body


def parse_zone(text):
    """Read one zone and the target level of each asset."""
    parts = _text(text, 240).split("|")
    if len(parts) != 2:
        raise ValueError(ERROR)
    name = normalize_zone(parts[0])
    chunks = parts[1].split(";")
    if not 1 <= len(chunks) <= MAX_ASSETS:
        raise ValueError(ERROR)
    assets = {}
    for chunk in chunks:
        asset, separator, level = chunk.partition(":")
        if not separator or not ASSET_PATTERN.fullmatch(asset):
            raise ValueError(ERROR)
        if not level.isdigit():
            raise ValueError(ERROR)
        value = int(level)
        if not MIN_LEVEL <= value <= MAX_LEVEL:
            raise ValueError(ERROR)
        # an asset may only be listed once within one zone
        if asset in assets:
            raise ValueError(ERROR)
        assets[asset] = value
    return {"name": name, "assets": assets}


def compute_target(zone, policy=None):
    """Resolve the target level one zone must reach."""
    if not isinstance(zone, dict) or not isinstance(zone.get("assets"), dict):
        raise ValueError(ERROR)
    if not zone["assets"]:
        raise ValueError(ERROR)
    if policy is None:
        policy = {}
    if not isinstance(policy, dict):
        raise ValueError(ERROR)
    floor = policy.get("floor", MIN_LEVEL)
    _level(floor)
    levels = list(zone["assets"].values())
    for value in levels:
        _level(value)
    highest = max(levels)
    return max(highest, floor)


def assess_gap(target, achieved):
    """Measure the shortfall between the target and the achieved level."""
    result = {"state": "ok", "gap": 0, "verdict": ""}
    _level(target)
    if not isinstance(achieved, int) or isinstance(achieved, bool):
        raise ValueError(ERROR)
    if not 0 <= achieved <= MAX_LEVEL:
        raise ValueError(ERROR)
    gap = max(0, target - achieved)
    verdict = "pass" if gap == 0 else ("conditional" if gap == 1 else "fail")
    result.update(gap=gap, verdict=verdict)
    return result


def parse_conduit(text):
    """Read one conduit between two zones."""
    parts = _text(text, 120).split("|")
    if len(parts) != 3:
        raise ValueError(ERROR)
    ends, protocols, level = parts
    left, separator, right = ends.partition(">")
    if not separator:
        raise ValueError(ERROR)
    items = tuple(item for item in protocols.split(",") if item)
    if not items or len(set(items)) != len(items):
        raise ValueError(ERROR)
    if any(item not in PROTOCOLS for item in items):
        raise ValueError(ERROR)
    if not level.isdigit():
        raise ValueError(ERROR)
    value = int(level)
    _level(value)
    return {
        "left": normalize_zone(left),
        "right": normalize_zone(right),
        "protocols": items,
        "sl": value,
    }


def evaluate_conduit(conduit, zones, policy=None):
    """Check that one conduit carries the higher target of its two zones."""
    result = {"state": "rejected", "reason": "", "required": 0}
    if not isinstance(conduit, dict) or not isinstance(zones, dict):
        raise ValueError(ERROR)
    left = zones.get(conduit["left"])
    right = zones.get(conduit["right"])
    if left is None or right is None:
        result["reason"] = "unknown_zone"
        return result
    left_target = compute_target(left, policy)
    right_target = compute_target(right, policy)
    required = max(left_target, right_target)
    if conduit["sl"] < required:
        result["reason"] = "insufficient_sl"
        return result
    result.update(state="ok", required=required)
    return result


def _reject(result, stage, reason):
    result["state"] = "rejected"
    result["stage"] = stage
    result["reason"] = reason
    result["stages"] = list(STAGES[: STAGES.index(stage) + 1])
    result["zones"] = {}
    result["targets"] = {}
    result["gaps"] = {}
    result["verdict"] = ""
    return result


def run_assessment(document):
    """Walk zone, target, gap, conduit and report for one assessment."""
    result = {
        "state": "rejected",
        "stage": "zone",
        "reason": "",
        "stages": [],
        "zones": {},
        "targets": {},
        "gaps": {},
        "verdict": "",
    }
    if not isinstance(document, dict) or set(document) != {
        "zones",
        "conduits",
        "achieved",
        "policy",
    }:
        return _reject(result, "zone", "malformed_document")
    try:
        parsed = {}
        for text in document["zones"]:
            zone = parse_zone(text)
            if zone["name"] in parsed or len(parsed) >= MAX_ZONES:
                raise ValueError(ERROR)
            parsed[zone["name"]] = zone
    except (TypeError, ValueError):
        return _reject(result, "zone", "malformed_zone")
    targets = {}
    try:
        for name in sorted(parsed):
            targets[name] = compute_target(parsed[name], document["policy"])
    except (TypeError, ValueError):
        return _reject(result, "target", "malformed_target")
    gaps = {}
    for name in sorted(targets):
        achieved = document["achieved"].get(name, 0)
        try:
            outcome = assess_gap(targets[name], achieved)
        except (TypeError, ValueError):
            return _reject(result, "gap", "malformed_level")
        gaps[name] = outcome["gap"]
    try:
        conduits = [parse_conduit(text) for text in document["conduits"]]
    except (TypeError, ValueError):
        return _reject(result, "conduit", "malformed_conduit")
    for conduit in conduits:
        verdict = evaluate_conduit(conduit, parsed, document["policy"])
        if verdict["state"] != "ok":
            return _reject(result, "conduit", verdict["reason"])
    worst = max(gaps.values()) if gaps else 0
    if worst >= 2:
        verdict = "fail"
    elif worst == 1:
        verdict = "conditional"
    else:
        verdict = "pass"
    result.update(
        state="accepted",
        stage="report",
        stages=list(STAGES),
        zones=dict((name, dict(zone["assets"])) for name, zone in parsed.items()),
        targets=targets,
        gaps=gaps,
        verdict=verdict,
    )
    return result
