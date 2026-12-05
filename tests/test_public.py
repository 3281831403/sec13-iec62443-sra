"""Public smoke tests for the IEC 62443 zone assessment."""

from __future__ import annotations

import pytest

from sra62443 import (
    MAX_LEVEL,
    PROTOCOLS,
    STAGES,
    assess_gap,
    compute_target,
    evaluate_conduit,
    normalize_zone,
    parse_conduit,
    parse_zone,
    profile,
    run_assessment,
)

ZONE_A = "zone-a|plc-1:2;hmi-1:3"
ZONE_B = "zone-b|plc-2:1"


def _doc(**over):
    base = {
        "zones": [ZONE_A, ZONE_B],
        "conduits": ["zone-a>zone-b|opc-ua|3"],
        "achieved": {"zone-a": 3, "zone-b": 0},
        "policy": {"floor": 1},
    }
    base.update(over)
    return base


def test_profile_zone_and_asset_shape():
    front = profile()
    assert front["stages"] == list(STAGES)
    assert front["min_level"] == 1
    assert front["max_level"] == MAX_LEVEL
    assert front["protocols"] == list(PROTOCOLS)
    assert front["max_assets"] == 12
    assert normalize_zone("Zone A") == "zone-a"
    assert normalize_zone(" ZONE-B ") == "zone-b"
    zone = parse_zone(ZONE_A)
    assert zone["name"] == "zone-a"
    assert zone["assets"] == {"plc-1": 2, "hmi-1": 3}
    with pytest.raises(ValueError):
        parse_zone("zone-a|plc-1:2;plc-1:3")
    with pytest.raises(ValueError):
        parse_zone("zone-a|plc-1:5")
    with pytest.raises(ValueError):
        parse_zone("zone-a|plc-1:0")
    with pytest.raises(ValueError):
        parse_zone("zone-a|plc-1")
    with pytest.raises(ValueError):
        parse_zone("zone-a|" + ";".join("plc-%d:2" % index for index in range(13)))
    with pytest.raises(ValueError):
        parse_zone("zone-a")
    with pytest.raises(ValueError):
        normalize_zone("zone_a")


def test_zone_target_from_assets_and_floor():
    assert compute_target(parse_zone(ZONE_A)) == 3
    assert compute_target(parse_zone(ZONE_A), {"floor": 1}) == 3
    assert compute_target(parse_zone(ZONE_A), {"floor": 4}) == 4
    assert compute_target(parse_zone(ZONE_B)) == 1
    single = {"name": "zone-c", "assets": {"plc-3": 2}}
    assert compute_target(single) == 2
    with pytest.raises(ValueError):
        compute_target(single, {"floor": 0})
    with pytest.raises(ValueError):
        compute_target(single, {"floor": 5})
    with pytest.raises(ValueError):
        compute_target({"name": "zone-c", "assets": {}})
    with pytest.raises(ValueError):
        compute_target("zone-c")


def test_gap_and_verdict():
    assert assess_gap(3, 1)["gap"] == 2
    assert assess_gap(3, 1)["verdict"] == "fail"
    assert assess_gap(3, 2)["gap"] == 1
    assert assess_gap(3, 2)["verdict"] == "conditional"
    assert assess_gap(3, 3)["gap"] == 0
    assert assess_gap(3, 3)["verdict"] == "pass"
    assert assess_gap(1, 0)["gap"] == 1
    assert assess_gap(4, 0)["gap"] == 4
    with pytest.raises(ValueError):
        assess_gap(0, 1)
    with pytest.raises(ValueError):
        assess_gap(3, 5)
    with pytest.raises(ValueError):
        assess_gap(3, -1)


def test_conduit_shape_and_requirement():
    conduit = parse_conduit("zone-a>zone-b|opc-ua|3")
    assert conduit["left"] == "zone-a"
    assert conduit["right"] == "zone-b"
    assert conduit["protocols"] == ("opc-ua",)
    assert conduit["sl"] == 3
    zones = {"zone-a": parse_zone(ZONE_A), "zone-b": parse_zone(ZONE_B)}
    verdict = evaluate_conduit(conduit, zones)
    assert verdict["state"] == "ok"
    assert verdict["required"] == 3
    weak = parse_conduit("zone-a>zone-b|opc-ua|2")
    assert evaluate_conduit(weak, zones)["reason"] == "insufficient_sl"
    assert evaluate_conduit(parse_conduit("zone-a>zone-z|opc-ua|3"), zones)["reason"] == (
        "unknown_zone"
    )
    with pytest.raises(ValueError):
        parse_conduit("zone-a>zone-b|https|3")
    with pytest.raises(ValueError):
        parse_conduit("zone-a>zone-b|opc-ua,opc-ua|3")
    with pytest.raises(ValueError):
        parse_conduit("zone-a>zone-b||3")
    with pytest.raises(ValueError):
        parse_conduit("zone-a-zone-b|opc-ua|3")
    with pytest.raises(ValueError):
        parse_conduit("zone-a>zone-b|opc-ua|5")


def test_assessment_walk_and_rollback():
    accepted = run_assessment(_doc())
    assert accepted["state"] == "accepted"
    assert accepted["stage"] == "report"
    assert accepted["stages"] == list(STAGES)
    assert accepted["targets"] == {"zone-a": 3, "zone-b": 1}
    assert accepted["gaps"] == {"zone-a": 0, "zone-b": 1}
    assert accepted["verdict"] == "conditional"
    strict = run_assessment(_doc(conduits=[]))
    assert strict["verdict"] == "conditional"
    failed = run_assessment(_doc(conduits=[], achieved={"zone-a": 1, "zone-b": 1}))
    assert failed["gaps"] == {"zone-a": 2, "zone-b": 0}
    assert failed["verdict"] == "fail"
    unknown = run_assessment(_doc(conduits=["zone-a>zone-z|opc-ua|3"]))
    assert unknown["stage"] == "conduit"
    assert unknown["stages"] == ["zone", "target", "gap", "conduit"]
    assert unknown["reason"] == "unknown_zone"
    assert unknown["zones"] == {}
    assert unknown["targets"] == {}
    assert unknown["verdict"] == ""
    malformed = run_assessment(_doc(zones=[ZONE_A, "zone-b|plc-2:9"]))
    assert malformed["stage"] == "zone"
    assert malformed["stages"] == ["zone"]
    assert malformed["zones"] == {}
    assert run_assessment(_doc()) == accepted