"""Account, policy, attestation and market-object tests."""
import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from foliant import Attestation, Contribution, KeyPair, Ledger, Policy, ServiceOffer, royalty_split, sign
from foliant.accounts import AgentAccount
from foliant.errors import InvalidUpdate, PolicyViolation, Unauthorized
from tests.conftest import ASSET, make_agent


@settings(max_examples=200, deadline=None)
@given(
    per_tx=st.integers(1, 100),
    per_window=st.integers(1, 500),
    window=st.integers(1, 100),
    spends=st.lists(st.tuples(st.integers(0, 50), st.integers(1, 120)), max_size=40),  # (gap secs, amount)
)
def test_policy_window_never_exceeded(per_tx, per_window, window, spends):
    """Whatever sequence of transfers is attempted, committed value in any window <= per_window_max."""
    L = Ledger()
    a = make_agent(L, "a", Policy(per_tx_max=per_tx, per_window_max=per_window, window_secs=window), funds=10**6)
    history: list[tuple[int, int]] = []
    for gap, amt in spends:
        L.advance(gap)
        try:
            a.transfer("sink", ASSET, amt)
            history.append((L.now, amt))
            assert amt <= per_tx
        except PolicyViolation:
            pass
        # check the invariant at every step, from both the signer's and the ledger's view
        in_window = sum(x for t, x in history if t > L.now - window)
        assert in_window <= per_window
        assert a.account.window.spent(L.now, window) == in_window
        assert a.signer.window.spent(L.now, window) == in_window


def test_loaders_reject_an_unknown_field():
    """Spec §2/§2.2 and the schema's `additionalProperties: false`: a policy carrying a field this
    loader does not know is invalid at load. Dropping it would enforce less than the owner signed
    over, and would give two different policies one id."""
    pol = Policy(per_tx_max=10, per_window_max=100, window_secs=60)
    assert Policy.from_wire(pol.wire()).spec_id == pol.spec_id   # the seven fields still parse
    assert Policy.from_dict(pol.to_dict()).id == pol.id
    for loader, good, extra in ((Policy.from_wire, pol.wire(), "perAssetMax"),
                                (Policy.from_dict, pol.to_dict(), "per_asset_max")):
        with pytest.raises(PolicyViolation, match="unknown policy field") as e:
            loader({**good, extra: {"USDC": "1"}})
        assert e.value.code == "policy_invalid"
        assert extra in str(e.value)                             # the message names the offender
    with pytest.raises(PolicyViolation, match="must be an object"):
        Policy.from_wire("abc")                                  # not a dict: still policy_invalid


def test_loaders_reject_a_missing_field():
    """The other half of the unknown-field rule, and the more dangerous half: this reference's
    defaults are the permissive readings, so a field left out widens authority. `from_dict` is
    reached from inside a signed envelope, which means the signature covers the omission."""
    pol = Policy(per_tx_max=10, per_window_max=100, window_secs=60)
    for loader, good in ((Policy.from_wire, pol.wire()), (Policy.from_dict, pol.to_dict())):
        for dropped in list(good):
            short = {k: v for k, v in good.items() if k != dropped}
            with pytest.raises(PolicyViolation, match="missing policy field") as e:
                loader(short)
            assert e.value.code == "policy_invalid"
            assert dropped in str(e.value)


def test_expiry_is_bounded_above():
    """The schema has said `maximum: 18446744073709551615` all along; the code checked only >= 1."""
    with pytest.raises(PolicyViolation, match=r"expiry must be null or an integer in \[1, 2\^64\)"):
        Policy(per_tx_max=1, per_window_max=1, window_secs=60, expiry=1 << 64)
    assert Policy(per_tx_max=1, per_window_max=1, window_secs=60, expiry=(1 << 64) - 1).expiry


def test_an_address_form_co_signer_survives_both_encodings():
    """Spec §2 allows the co-signer as a keyRef object, an address string or null. `wire()` handled
    all three; `to_dict` assumed a keyRef, so an address form raised TypeError on load and
    AttributeError from `Policy.id` -- a 500 at ingress for a policy the spec permits."""
    addr = "0xAB" + "cd" * 19
    pol = Policy(per_tx_max=1, per_window_max=1, window_secs=60, escalation=addr)
    assert pol.escalation == addr.lower()                 # §2.1 canonicalised, not wrapped
    assert pol.to_dict()["escalation"] == addr.lower()
    assert pol.wire()["escalation"] == addr.lower()
    assert pol.id and pol.spec_id                         # neither property raises any more
    assert Policy.from_dict(pol.to_dict()).id == pol.id
    assert Policy.from_wire(pol.wire()).spec_id == pol.spec_id
    key = KeyPair.from_seed(b"co-signer").public          # the keyRef form still round-trips
    keyed = Policy(per_tx_max=1, per_window_max=1, window_secs=60, escalation=key)
    assert Policy.from_dict(keyed.to_dict()).id == keyed.id


@pytest.mark.parametrize("bad,match", [
    ("0x" + "ab" * 20, "must be a list"),                 # a bare string became a set of characters
    ([1], "entries must be strings"),                     # raised AttributeError -> 500
    (["0x" + "ab" * 20, "0x" + "ab" * 20], "duplicate"),  # schema sets uniqueItems: true
])
def test_address_lists_are_lists_of_distinct_strings(bad, match):
    good = Policy(per_tx_max=1, per_window_max=1, window_secs=60).to_dict()
    for field in ("allow_list", "deny_list"):
        with pytest.raises(PolicyViolation, match=match) as e:
            Policy.from_dict({**good, field: bad})
        assert e.value.code == "policy_invalid"


def test_two_spellings_of_one_address_still_collapse():
    """Deliberate, and the reason duplicates are checked before canonicalisation: the schema's
    `uniqueItems` compares the strings as given, so it permits this, and §2.1 defines addresses to
    compare in lowercase. Rejecting it would refuse a policy the schema calls valid."""
    a = "0x" + "ab" * 20
    pol = Policy.from_dict({**Policy(per_tx_max=1, per_window_max=1, window_secs=60).to_dict(),
                            "deny_list": [a, a.upper()]})
    assert pol.deny_list == frozenset({a})


def test_escalation_lets_owner_exceed_per_tx(world):
    L, _ = world
    esc = KeyPair.from_seed(b"esc")
    a = make_agent(L, "a", Policy(per_tx_max=10, per_window_max=1000, window_secs=60, escalation=esc.public))
    with pytest.raises(PolicyViolation):
        a.transfer("sink", ASSET, 50)
    a.transfer("sink", ASSET, 50, escalate_with=esc)
    assert L.balance("sink", ASSET) == 50
    wrong = KeyPair.from_seed(b"wrong")
    with pytest.raises((Unauthorized, PolicyViolation)):
        a.transfer("sink", ASSET, 50, escalate_with=wrong)


def test_invalid_co_signature_refuses_the_spend(world):
    """Spec §5: a co-signature that is present but not from the escalation key, does not bind this
    spend, or is past its deadline refuses the spend with `escalation_invalid`; it is not dropped and
    the spend evaluated unescalated. Each spend here is within per_tx_max, so only fail-closed handling
    refuses it."""
    L, _ = world
    esc = KeyPair.from_seed(b"esc")
    a = make_agent(L, "a", Policy(per_tx_max=10, per_window_max=1000, window_secs=60, escalation=esc.public))
    before = (L.balance("sink", ASSET), a.account.nonce)

    def refused(call):
        with pytest.raises(PolicyViolation) as e:
            call()
        assert e.value.code == "escalation_invalid"
        assert (L.balance("sink", ASSET), a.account.nonce) == before

    # not from the policy's escalation key
    refused(lambda: a.transfer("sink", ASSET, 5, escalate_with=KeyPair.from_seed(b"wrong")))
    # does not bind this spend: the co-signer signed a different amount
    body = {"account": a.account.id, "nonce": a.account.nonce, "op": "transfer", "to": "sink",
            "asset": ASSET, "amount": 5, "escalation_deadline": L.now + 300}
    env = a.signer.sign_plain(body)
    refused(lambda: L.apply(env, sign(esc, {**body, "amount": 4})))
    # past its deadline
    refused(lambda: a.transfer("sink", ASSET, 5, escalate_with=esc, escalation_deadline=L.now - 1))
    # a policy with no escalation key takes no co-signature at all
    b = make_agent(L, "b", Policy(per_tx_max=10, per_window_max=1000, window_secs=60))
    with pytest.raises(PolicyViolation) as e:
        b.transfer("sink", ASSET, 5, escalate_with=esc)
    assert e.value.code == "escalation_invalid"


def test_co_signature_is_valid_through_its_deadline(world):
    """Spec §5: the deadline is the last moment the co-signature is valid ("after which it is
    void"), so a spend at exactly the deadline is escalated and one a second later is refused."""
    L, _ = world
    esc = KeyPair.from_seed(b"esc")
    a = make_agent(L, "a", Policy(per_tx_max=10, per_window_max=1000, window_secs=60, escalation=esc.public))
    a.transfer("sink", ASSET, 50, escalate_with=esc, escalation_deadline=L.now)
    assert L.balance("sink", ASSET) == 50
    with pytest.raises(PolicyViolation) as e:
        a.transfer("sink", ASSET, 50, escalate_with=esc, escalation_deadline=L.now - 1)
    assert e.value.code == "escalation_invalid"


def test_ledger_refuses_a_policy_that_binds_an_asset(world):
    """Spec §2, §8.1: this ledger names assets locally, not by CAIP-19, so it cannot enforce `asset`.
    Registration, set_policy and delegate all refuse a policy that sets it, rather than ignoring it."""
    L, _ = world
    usdc = "eip155:8453/erc20:0x833589fcd6edb6e08f4c7c32d4f71b54bda02913"
    bound = Policy(per_tx_max=10, per_window_max=100, window_secs=60, asset=usdc)
    owner, signer = KeyPair.from_seed(b"ao"), KeyPair.from_seed(b"as")
    with pytest.raises(InvalidUpdate, match="asset"):
        L.register_account(sign(owner, {"op": "register", "signer": signer.public.to_dict(),
                                        "policy_id": bound.id, "salt": 0}),
                           signer=signer.public, policy=bound, salt=0)
    a = make_agent(L, "a")
    env = sign(a.owner, {"account": a.account.id, "nonce": a.account.nonce, "op": "set_policy",
                         "policy": bound.to_dict()})
    with pytest.raises(InvalidUpdate, match="asset"):
        L.apply(env)
    assert a.account.policy.asset is None
    with pytest.raises(InvalidUpdate, match="asset"):
        a.delegate(KeyPair.from_seed(b"child"), bound)
    assert not any(acc.parent == a.account.id for acc in L.accounts.values())


def test_signer_refuses_asset_bound_policy_and_unbacked_escalation():
    """Spec §2, §8.1: AgentSigner is not told a spend's asset, so it refuses a policy that sets one
    rather than sign under it as if nominal. Spec §3 note: a policy with no co-signer cannot be
    escalated; the signer reports escalation_invalid rather than lift per_tx_max."""
    from foliant.accounts import AgentSigner
    kp = KeyPair.from_seed(b"signer")
    nominal = Policy(per_tx_max=10, per_window_max=100, window_secs=60)
    bound = Policy(per_tx_max=10, per_window_max=100, window_secs=60,
                   asset="eip155:8453/erc20:0x833589fcd6edb6e08f4c7c32d4f71b54bda02913")
    with pytest.raises(InvalidUpdate, match="asset"):
        AgentSigner(kp, bound, "acct")
    s = AgentSigner(kp, nominal, "acct")
    with pytest.raises(InvalidUpdate, match="asset"):
        s.set_policy(bound, changed_at=0)
    assert s.policy is nominal
    with pytest.raises(PolicyViolation) as e:
        s.sign_payment(payee="sink", amount=50, now=0, body={"op": "transfer"}, escalated=True)
    assert e.value.code == "escalation_invalid"
    assert s.window.spent(0, 60) == 0


def test_nonce_replay_rejected(world):
    L, _ = world
    a = make_agent(L, "a")
    env = a.signer.sign_plain({"account": a.account.id, "nonce": a.account.nonce, "op": "transfer",
                               "to": "sink", "asset": ASSET, "amount": 1})
    L.apply(env)
    with pytest.raises(InvalidUpdate):
        L.apply(env)


def test_owner_rotates_signer_and_old_key_is_dead(world):
    L, _ = world
    a = make_agent(L, "a")
    old = a.signer
    new_kp = KeyPair.from_seed(b"new")
    env = sign(a.owner, {"account": a.account.id, "nonce": a.account.nonce, "op": "rotate_signer",
                         "new_signer": new_kp.public.to_dict()})
    L.apply(env)
    stale = old.sign_plain({"account": a.account.id, "nonce": a.account.nonce, "op": "transfer",
                            "to": "sink", "asset": ASSET, "amount": 1})
    with pytest.raises(Unauthorized):
        L.apply(stale)
    # and the signer cannot rotate itself
    bad = old.sign_plain({"account": a.account.id, "nonce": a.account.nonce, "op": "rotate_signer",
                          "new_signer": old.public.to_dict()})
    with pytest.raises(Unauthorized):
        L.apply(bad)


def test_attestation_requires_trusted_vendor(world):
    from foliant import Agent
    L, _ = world
    vendor, rogue = KeyPair.from_seed(b"vendor"), KeyPair.from_seed(b"rogue")
    L.trusted_vendors.add(vendor.public.hex)
    signer = KeyPair.from_seed(b"s")
    pol = Policy(1, 1, 1)
    good = Attestation.issue(vendor, "codehash-1", signer.public)
    bad = Attestation.issue(rogue, "codehash-1", signer.public)
    Agent(L, KeyPair.from_seed(b"o1"), signer, pol, attestation=good, salt=1)
    with pytest.raises(Unauthorized):
        Agent(L, KeyPair.from_seed(b"o2"), signer, pol, attestation=bad, salt=2)
    # quote for a different key is rejected
    other = KeyPair.from_seed(b"other")
    mismatched = Attestation.issue(vendor, "codehash-1", other.public)
    with pytest.raises(Unauthorized):
        Agent(L, KeyPair.from_seed(b"o3"), signer, pol, attestation=mismatched, salt=3)


def test_royalty_cascade_conserves_revenue():
    g = {}
    root = Contribution("root", "alice", "CC-BY", royalty_bps=1000)
    mid = Contribution("mid", "bob", "CC-BY", royalty_bps=2000, parent="root")
    leaf = Contribution("leaf", "carol", "CC-BY", royalty_bps=0, parent="mid")
    for c in (root, mid, leaf):
        g[c.id] = c
    split = royalty_split(g, "leaf", 10_000)
    assert sum(split.values()) == 10_000
    assert split["bob"] == 2_000            # 20% of 10,000
    assert split["alice"] == 800            # 10% of the remaining 8,000
    assert split["carol"] == 7_200


def test_offer_id_is_content_addressed():
    o1 = ServiceOffer(provider="p", asset=ASSET, price_per_unit=3, unit="call")
    o2 = ServiceOffer(provider="p", asset=ASSET, price_per_unit=3, unit="call")
    o3 = ServiceOffer(provider="p", asset=ASSET, price_per_unit=4, unit="call")
    assert o1.id == o2.id != o3.id
