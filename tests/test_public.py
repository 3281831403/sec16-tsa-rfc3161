"""Public acceptance tests for RFC 3161 timestamp verification."""

from __future__ import annotations

import pytest

from tsa3161 import (
    STAGES,
    accept_token,
    check_imprint,
    check_policy,
    check_signature,
    check_tstinfo,
    compile_authority,
    parse_request,
    profile,
    run_verify,
)

POLICY = "1.3.6.1.4.1.99999.1"
ALT = "1.3.6.1.4.1.99999.2"
KEY = "tsa-key-01"
DIGEST256 = "a" * 64
DIGEST384 = "b" * 96
NONCE = "0a1b2c3d"


def document(**over):
    raw = {
        "policy": POLICY,
        "policies": [POLICY, ALT],
        "algorithms": ["sha256", "sha384"],
        "tsa_key": KEY,
        "skew": 2,
        "max_accuracy": 5,
    }
    raw.update(over)
    return {"tsa": raw}


def request(**over):
    raw = {
        "version": 1,
        "req_policy": POLICY,
        "algorithm": "sha256",
        "digest": DIGEST256,
        "nonce": NONCE,
        "cert_req": True,
    }
    raw.update(over)
    return raw


def token(**over):
    raw = {
        "policy": POLICY,
        "imprint": {"algorithm": "sha256", "digest": DIGEST256},
        "gen_time": 1000,
        "serial": 42,
        "nonce": NONCE,
        "status": "granted",
        "accuracy": 1,
        "signature": {"algorithm": "sha256", "key_id": KEY},
        "eku": ["timeStamping"],
    }
    raw.update(over)
    return raw


def ready(**over):
    return compile_authority(document(**over))


def parsed(**over):
    return parse_request(ready(), request(**over), 1000)


def policied(tok=None, **over):
    return check_policy(parsed(**over), token(**(tok or {})))


def imprinted(tok=None, **over):
    return check_imprint(policied(tok, **over))


def stamped(tok=None, **over):
    return check_tstinfo(imprinted(tok, **over))


def signed(tok=None, **over):
    return check_signature(stamped(tok, **over))


def test_request_version_and_policy_prefix():
    front = profile()
    assert front["stages"] == list(STAGES)
    assert front["digests"] == {"sha256": 64, "sha384": 96}
    assert front["accuracy"] == [0, 10]
    assert parsed()["state"] == "parsed"

    with pytest.raises(ValueError):
        parse_request(ready(), request(version=2), 1000)

    extended = check_policy(parsed(), token(policy="1.3.6.1.4.1.99999.10"))
    assert extended["state"] == "skipped" and extended["reason"] == "policy"
    assert policied()["state"] == "policied"


def test_imprint_algorithm_and_digest():
    sha384 = imprinted(tok={"imprint": {"algorithm": "sha384", "digest": DIGEST384}}, algorithm="sha384", digest=DIGEST384)
    assert sha384["state"] == "imprinted"

    wrong = imprinted(tok={"imprint": {"algorithm": "sha256", "digest": DIGEST256[:-2] + "00"}})
    assert wrong["state"] == "skipped" and wrong["reason"] == "imprint"


def test_tstinfo_nonce_and_time():
    foreign = stamped(tok={"nonce": "ffffffff"})
    assert foreign["state"] == "skipped" and foreign["reason"] == "nonce"

    future = stamped(tok={"gen_time": 1003})
    assert future["state"] == "skipped" and future["reason"] == "time"
    assert stamped()["state"] == "stamped"


def test_signature_algorithm_key_and_eku():
    wider = signed(tok={"signature": {"algorithm": "sha384", "key_id": KEY}})
    assert wider["state"] == "signed"

    with pytest.raises(ValueError):
        check_signature(stamped(tok={"signature": {"algorithm": "md5", "key_id": KEY}}))

    foreign = signed(tok={"eku": ["keyAgreement"]})
    assert foreign["state"] == "skipped" and foreign["reason"] == "eku"
    assert accept_token(signed(), [])["state"] == "accepted"


def test_acceptance_replay_and_determinism():
    replay = accept_token(signed(), [42, 43])
    assert replay["state"] == "skipped" and replay["reason"] == "replay"

    done = run_verify(document(), request(), token(), [], 1000)
    assert done["state"] == "accepted" and done["stages"] == list(STAGES)
    assert done["receipt"].startswith("tst_") and len(done["receipt"]) == 28
    assert done == run_verify(document(), request(), token(), [], 1000)
    assert run_verify(document(), request(), token(), [], 1003)["reason"] == "time"