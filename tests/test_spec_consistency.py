"""The spec and the code must agree on things a machine can check.

These are not conformance tests: they do not exercise behaviour. They assert that
docs/spec/spending-policy.md, docs/spec/spending-policy.schema.json and the Python
reference describe the same policy object and the same reason codes. A spec edit that
forgets the code, or a code change that forgets the spec, fails here rather than
reaching a reader.
"""
from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

DOCS = Path(__file__).resolve().parent.parent / "docs" / "spec"
SPEC = (DOCS / "spending-policy.md").read_text(encoding="utf-8")
SCHEMA = json.loads((DOCS / "spending-policy.schema.json").read_text(encoding="utf-8"))

# Codes §7.4 and the asset binding specify but the Python reference does not yet raise.
# Each entry is a gap to close, not a code to delete; remove it here once implemented.
NOT_YET_IMPLEMENTED = {
    # 4.3 offers two ways to handle an in-tree payee: prevent the spend, or treat it as an
    # internal move. This reference takes the second (Ledger._authorise returns early), so
    # it never raises this code. It belongs to an implementation that takes the first.
    "payee_in_tree",
    # 7.4 is draft and carries no conformance vectors.
    "authority_unreachable",
    # 7.4 copies: nothing in this reference raises it yet (the copy vectors are draft).
    "copy_stale",
}


def _spec_policy_fields() -> set[str]:
    """Field names from the JSON example in §2."""
    block = re.search(r"```json\n(\{.*?\})\n```", SPEC, re.S)
    assert block, "no JSON policy example found in the spec"
    return set(json.loads(block.group(1)))


# Every reason code in this specification is snake_case with at least one underscore,
# which is what separates a code from an ordinary backticked word such as `null` or `exact`.
CODE = r"[a-z][a-z0-9]*(?:_[a-z0-9]+)+"

# Backticked snake_case tokens in the spec that are identifiers, not reason codes.
NOT_A_CODE = {
    "escalation_deadline",  # a field of the Python reference's spend envelope (5)
    "test_copy",            # the test that runs the copy vectors (10)
    "escalated_for_that_account",  # an argument of check() in 4.2, not a code
}


def _spec_codes() -> set[str]:
    """Reason codes the spec names.

    Policy fields are camelCase in this specification, so a backticked snake_case token is
    a reason code unless it is one of the few identifiers listed in NOT_A_CODE. Detecting
    broadly and listing the exceptions is steadier than trying to match every phrasing the
    prose uses to introduce a code; a new non-code token fails here once and is added below.
    """
    return set(re.findall(rf"`({CODE})`", SPEC)) - NOT_A_CODE


def _implemented_codes() -> set[str]:
    """Codes passed as the last argument of a PolicyViolation, however its message is split
    across lines or punctuated; the match stays inside one call."""
    src = "\n".join(p.read_text(encoding="utf-8") for p in (DOCS.parent.parent / "foliant").glob("*.py"))
    return set(re.findall(rf'PolicyViolation\((?:(?!PolicyViolation\().)*?,\s*"({CODE})"\s*,?\s*\)', src, re.S)) | \
           set(re.findall(rf'"({CODE})"\s*#\s*reason code', src))


def test_policy_fields_match_the_schema():
    """§2's example and the schema must require the same eight fields."""
    assert _spec_policy_fields() == set(SCHEMA["required"])


def test_field_count_in_prose_matches_the_schema():
    """§2.2 states the field count in words; it must match."""
    words = {"seven": 7, "eight": 8, "nine": 9}
    m = re.search(r"exactly the (\w+) fields", SPEC)
    assert m, "§2.2 no longer states the field count"
    assert words[m.group(1)] == len(SCHEMA["required"]), \
        f"spec says {m.group(1)} fields, schema requires {len(SCHEMA['required'])}"


def test_every_implemented_code_is_documented():
    """A code the reference can raise must appear in the spec."""
    undocumented = _implemented_codes() - _spec_codes()
    assert not undocumented, f"raised by the reference but absent from the spec: {sorted(undocumented)}"


def test_every_documented_code_is_implemented_or_declared_a_gap():
    """A code the spec names must be raised, or be listed above as a known gap."""
    unimplemented = _spec_codes() - _implemented_codes() - NOT_YET_IMPLEMENTED
    assert not unimplemented, f"named in the spec but never raised: {sorted(unimplemented)}"


@pytest.mark.parametrize("code", sorted(NOT_YET_IMPLEMENTED))
def test_known_gaps_are_still_gaps(code):
    """A listed code must still be unraised; close a gap and this says to update the list."""
    assert code not in _implemented_codes(), f"{code} is implemented now; drop it from NOT_YET_IMPLEMENTED"
