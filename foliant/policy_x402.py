"""Spending-policy binding for the plain x402 `exact` scheme (docs/spec/spending-policy.md §7.2).

A Foliant policy bounds *committed value*. For the channel and pool schemes the
commitment is the deposit and the off-chain updates need no further check. For
the plain x402 `exact` scheme every payment is its own commitment, so every
payment is a spend and is checked as one. This module turns an x402 exact
payment (v1 or v2 wire shape; EVM payloads only: EIP-3009 or Permit2) into the
`(amount, payee)` the policy sees, and checks it against a policy chain the
way the ledger checks a transfer: every ancestor, all or nothing.

It deliberately does not verify the payment's own signature, nonce, balance or
whether its validity has passed: those are the facilitator's job under the x402
specification and are unchanged by a policy. It does read how long the payment can
still settle, because a policy must refuse a payment that would outlive the shortest
window in its chain (spec §7.3). A policy check sits before them (wallet side: should I
sign this?) or beside them (facilitator side: is this payer within policy?).
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Optional, Sequence

from .accounts import Policy, canonical_address
from .errors import PolicyViolation

SCHEME = "exact"
# The exact scheme's EVM asset transfer methods this binding covers (spec §7.2). `erc7710`
# is excluded deliberately: a delegation under it may be multi-use, so one authorisation
# can yield spends an evaluator never sees.
BOUND_TRANSFER_METHODS = frozenset({"eip3009", "permit2"})
UINT = re.compile(r"0|[1-9][0-9]*")
_EIP155 = re.compile(r"eip155:[-_a-zA-Z0-9]{1,32}")

# The x402 Permit2 proxy that honours `witness.to`. A Permit2 payment naming any other
# spender grants that spender the tokens, whatever the witness says (REVIEW-1 S-10). The
# reference SDK deploys one proxy at the same address on every supported EVM network.
PERMIT2_PROXY = "0x402085c248eea27d92e8b30b2c58ed07f9e20001"


@dataclass(frozen=True)
class Spend:
    """What a policy sees of an exact payment."""

    amount: int  # smallest unit of `asset`
    payee: str  # requirements.payTo, canonical
    asset: str
    network: str
    payer: Optional[str]  # canonical, when the payload names one
    # The last second at which the payment can still settle: validBefore - 1 for EIP-3009,
    # whose validBefore is exclusive; deadline for Permit2, whose deadline is inclusive.
    settles_until: int
    x402_version: int = 2  # an x402 v1 spend is in no bound asset (§7.2)


def _uint(v, what: str) -> int:
    """Spec §7.2 amount grammar: a decimal string matching ^(0|[1-9][0-9]*)$."""
    if not isinstance(v, str) or not UINT.fullmatch(v):
        raise PolicyViolation(f"{what} is not a canonical decimal string", "invalid_payload")
    return int(v)


def _addr(v, what: str) -> str:
    if not isinstance(v, str) or not v:
        raise PolicyViolation(f"{what} is not an address string", "invalid_payload")
    return canonical_address(v)


def _canon_req(r: dict) -> tuple:
    """The fields that identify what is being paid (spec §7.2): scheme, network, asset,
    amount, payTo and extra (the EIP-712 domain lives there and changes what a signature
    covers). maxTimeoutSeconds and resource metadata are not part of the payment."""
    return (r.get("scheme"), r.get("network"), canonical_address(str(r.get("asset", ""))),
            str(r.get("amount", r.get("maxAmountRequired"))), canonical_address(str(r.get("payTo", ""))),
            _frozen(None if r.get("extra") == {} else r.get("extra")))  # absent, null and {} are equal (§7.2)


def _frozen(v):
    if isinstance(v, dict):
        return frozenset((k, _frozen(x)) for k, x in v.items())
    if isinstance(v, list):
        return tuple(_frozen(x) for x in v)
    return v


def spend_of_exact(payment: dict, requirements: Optional[dict] = None) -> Spend:
    """Extract the spend from an x402 exact PaymentPayload.

    `payment` is the decoded PAYMENT-SIGNATURE (v2) or X-PAYMENT (v1) body.
    `requirements` is the PaymentRequirements being paid; for v2 it may be
    omitted, in which case `payment["accepted"]` is used, and if given it must
    agree with `accepted`.

    Raises PolicyViolation with a §7.2 reason code, in the precedence the spec
    lists: invalid_x402_version, invalid_payload (shape), requirements_mismatch,
    unsupported_scheme, unsupported_asset_transfer_method, invalid_payload (fields),
    spender_mismatch, asset_mismatch,
    invalid_exact_evm_payload_recipient_mismatch,
    invalid_exact_evm_payload_authorization_value_mismatch.
    """
    version = payment.get("x402Version") if isinstance(payment, dict) else None
    # JSON `true` is not a version, though Python's True == 1; 2.0 is the JSON number 2.
    if isinstance(version, bool) or version not in (1, 2):
        raise PolicyViolation(f"unsupported x402Version {version!r}", "invalid_x402_version")
    # Spec §7.2 "shape": separately supplied requirements, when present, are an object.
    if requirements is not None and not isinstance(requirements, dict):
        raise PolicyViolation("requirements is not an object", "invalid_payload")
    if version == 2:
        accepted = payment.get("accepted")
        if not isinstance(accepted, dict):
            raise PolicyViolation("v2 payment without accepted requirements", "invalid_payload")
        if requirements is not None and _canon_req(requirements) != _canon_req(accepted):
            raise PolicyViolation("requirements do not match payment.accepted", "requirements_mismatch")
        req = accepted
        amount_field = "amount"
    else:
        if requirements is None:
            raise PolicyViolation("v1 payment needs its requirements", "invalid_payload")
        req = requirements
        if payment.get("scheme") != req.get("scheme") or payment.get("network") != req.get("network"):
            raise PolicyViolation("scheme or network differs from requirements", "requirements_mismatch")
        amount_field = "maxAmountRequired"

    if req.get("scheme") != SCHEME:
        raise PolicyViolation(f"scheme {req.get('scheme')!r} is not exact", "unsupported_scheme")
    # Spec §7.2: this binding covers two of the exact scheme's EVM asset transfer methods.
    # The method is declared in extra.assetTransferMethod and defaults to eip3009 (x402 core).
    # An absent or null `extra` declares nothing (the v1 vectors carry none); any other non-object,
    # or a method that is not a string, is malformed.
    extra = req.get("extra")
    if extra is None:
        extra = {}
    if not isinstance(extra, dict):
        raise PolicyViolation("extra is not an object", "invalid_payload")
    method = extra.get("assetTransferMethod", "eip3009")
    if not isinstance(method, str):
        raise PolicyViolation("extra.assetTransferMethod is not a string", "invalid_payload")
    if method not in BOUND_TRANSFER_METHODS:
        raise PolicyViolation(
            f"asset transfer method {method!r} is not bound by draft 0.1",
            "unsupported_asset_transfer_method")
    try:
        required = _uint(req[amount_field], amount_field)
        pay_to = _addr(req["payTo"], "payTo")
        asset = _addr(req["asset"], "asset")
        network = req["network"]
        if not isinstance(network, str):
            raise KeyError("network")
        # Spec §7.2: this binding is EVM-only; a v2 network outside eip155 is a field error
        if version == 2 and not _EIP155.fullmatch(network):
            raise PolicyViolation(f"network {network!r} is not an eip155 chain", "invalid_payload")
    except KeyError as e:
        raise PolicyViolation(f"malformed requirements: missing {e}", "invalid_payload")

    body = payment.get("payload")
    if not isinstance(body, dict):
        raise PolicyViolation("payment without payload", "invalid_payload")
    try:
        # a payload that does not match its declared method is malformed (x402 exact-EVM: Permit2
        # MUST declare "permit2"; EIP-3009 may leave the method to its default)
        expected = "permit2Authorization" if method == "permit2" else "authorization"
        if expected not in body:
            raise PolicyViolation(f"payload does not match the declared method {method!r}", "invalid_payload")
        if method == "permit2":
            a = body["permit2Authorization"]
            value = _uint(a["permitted"]["amount"], "permitted.amount")
            to = _addr(a["witness"]["to"], "witness.to")
            token = _addr(a["permitted"]["token"], "permitted.token")
            spender = _addr(a["spender"], "spender")
            payer = _addr(a["from"], "from")
            settles_until = _uint(a["deadline"], "permit2Authorization.deadline")
            if spender != PERMIT2_PROXY:
                raise PolicyViolation("permit2 spender is not the x402 proxy: witness.to would not bind", "spender_mismatch")
            if token != asset:
                raise PolicyViolation("permit2 token differs from requirements.asset", "asset_mismatch")
        else:
            a = body["authorization"]
            value = _uint(a["value"], "authorization.value")
            to = _addr(a["to"], "authorization.to")
            payer = _addr(a["from"], "authorization.from")
            settles_until = _uint(a["validBefore"], "authorization.validBefore") - 1
    except (KeyError, TypeError) as e:
        raise PolicyViolation(f"malformed payload: {e}", "invalid_payload")

    if to != pay_to:
        raise PolicyViolation("payload recipient differs from requirements.payTo", "invalid_exact_evm_payload_recipient_mismatch")
    if value != required:
        # the exact scheme pays exactly the required amount; a policy never sees a smaller figure
        raise PolicyViolation(f"payload value {value} differs from required {required}", "invalid_exact_evm_payload_authorization_value_mismatch")
    return Spend(amount=value, payee=pay_to, asset=asset, network=network, payer=payer, x402_version=version,
                 settles_until=settles_until)



def _covers(policy_asset: str, spend: "Spend") -> bool:
    """Whether a policy's `asset` (spec §2.1, already canonical) covers this spend (§7.2).

    The spend's asset is `<network>/erc20:<canonical token address>`, compared for equality.
    An x402 v1 payment is in no bound asset, whatever its `network` string looks like.
    """
    if spend.x402_version != 2:
        return False
    return policy_asset == f"{spend.network}/erc20:{spend.asset}"


def check_exact(
    payment: dict,
    requirements: Optional[dict],
    chain: Sequence[Policy],
    spent_in_window: Sequence[int],
    now: int,
    *,
    escalated: bool = False,
    expected_payer: Optional[str] = None,
) -> Spend:
    """Check an exact payment against a policy chain (the paying account first, then each
    ancestor up to the root), exactly as the ledger checks a transfer (§4.2): every policy
    must allow it, each against its own window; `escalated` lifts per_tx_max for the first
    policy only. `expected_payer` is the payment address of the account being evaluated;
    when given, a payload from any other address is `payer_mismatch` (an evaluator must
    not let a payer charge another account's window). Returns the Spend on success; raises
    PolicyViolation otherwise. Recording the spend in each window is the caller's job, and
    only after the payment is accepted.
    """
    if len(chain) != len(spent_in_window) or not chain:
        raise ValueError("one spent_in_window figure per policy, at least one policy")
    spend = spend_of_exact(payment, requirements)
    if expected_payer is not None and spend.payer != canonical_address(expected_payer):
        raise PolicyViolation("payload payer is not the account being evaluated", "payer_mismatch")
    # Spec §7.3: a record counts for windowSecs after it is made (§6.1), so a payment that can
    # still settle at or after now + W would leave the window unrecorded. W is the smallest
    # window in the chain: each policy meters on its own, and within (§4.1) does not
    # constrain windowSecs between parent and child.
    shortest = min(p.window_secs for p in chain)
    if spend.settles_until >= now + shortest:
        raise PolicyViolation(
            f"payment can settle until {spend.settles_until}, past the shortest window "
            f"({shortest}s) from {now}", "validity_exceeds_window")
    for policy in chain:
        if policy.asset is not None and not _covers(policy.asset, spend):
            raise PolicyViolation(
                f"policy binds {policy.asset} but the spend is in {spend.asset} on {spend.network}",
                "asset_not_covered")
    # Policy.check reports escalation_invalid (escalated, but the paying account's policy has no
    # co-signer) before the §3 codes, as the §7.2 precedence lists it
    for i, (policy, spent) in enumerate(zip(chain, spent_in_window)):
        policy.check(amount=spend.amount, payee=spend.payee, now=now, spent_in_window=spent,
                     escalated=escalated and i == 0)
    return spend
