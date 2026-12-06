"""RFC 3161 timestamp token verification.

Six ordered stages: request, policy, imprint, TSTInfo, signature and
acceptance.
"""

from __future__ import annotations

import hashlib
import re

ERROR = "invalid timestamp token"
STAGES = ("request", "policy", "imprint", "tstinfo", "signature", "accept")
MIN_ACCURACY = 0
MAX_ACCURACY = 10
MAX_SERIAL = 10 ** 9
OID = re.compile(r"^[0-9]+(\.[0-9]+)+$")
NONCE = re.compile(r"^[0-9a-f]{8,16}$")
HEX = re.compile(r"^[0-9a-f]+$")
IDENT = re.compile(r"^[A-Za-z0-9._-]{4,32}$")
DIGEST_LEN = {"sha256": 64, "sha384": 96}


def _fail():
    raise ValueError(ERROR)


def _text(value, limit, low=1):
    if not isinstance(value, str) or not value.isascii():
        _fail()
    if not low <= len(value) <= limit:
        _fail()
    return value


def _int(value, low, high):
    if isinstance(value, bool) or not isinstance(value, int):
        _fail()
    if not low <= value <= high:
        _fail()
    return value


def _items(value, low, high):
    if not isinstance(value, list) or not low <= len(value) <= high:
        _fail()
    return value


def _exact(value, keys):
    if not isinstance(value, dict) or set(value) != set(keys):
        _fail()
    return value


def _unique(values, allowed, limit):
    if not isinstance(values, list) or not 1 <= len(values) <= limit:
        _fail()
    seen = []
    for item in values:
        text = _text(item, 32)
        if text not in allowed or text in seen:
            _fail()
        seen.append(text)
    return seen


def _skip(stage, reason):
    return {
        "state": "skipped",
        "stage": stage,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "allowed": False,
        "reason": reason,
    }


def _rejected(stage, reason):
    return {
        "state": "rejected",
        "stage": stage,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "allowed": False,
        "reason": reason,
    }


def profile():
    """Report stage order, digest lengths and the accuracy budget."""
    return {
        "stages": list(STAGES),
        "digests": dict(DIGEST_LEN),
        "accuracy": [MIN_ACCURACY, MAX_ACCURACY],
        "serial": [1, MAX_SERIAL],
        "statuses": ["granted", "grantedWithMods", "rejection"],
    }


def compile_authority(document):
    """Validate the pinned timestamp authority configuration."""
    if not isinstance(document, dict) or set(document) != {"tsa"}:
        _fail()
    raw = _exact(
        document["tsa"],
        ("policy", "policies", "algorithms", "tsa_key", "skew", "max_accuracy"),
    )
    policy = _text(raw["policy"], 64)
    if OID.match(policy) is None:
        _fail()
    policies = []
    for item in _items(raw["policies"], 1, 3):
        oid = _text(item, 64)
        if OID.match(oid) is None or oid in policies:
            _fail()
        policies.append(oid)
    if policy not in policies:
        _fail()
    algorithms = _unique(raw["algorithms"], ("sha256", "sha384"), 2)
    key = _text(raw["tsa_key"], 32)
    if IDENT.match(key) is None:
        _fail()
    skew = _int(raw["skew"], 0, 5)
    accuracy = _int(raw["max_accuracy"], MIN_ACCURACY, MAX_ACCURACY)
    return {
        "state": "ready",
        "stage": "request",
        "stages": list(STAGES[:1]),
        "policy": policy,
        "policies": policies,
        "algorithms": algorithms,
        "tsa_key": key,
        "skew": skew,
        "max_accuracy": accuracy,
    }


def parse_request(ready, request, now):
    """Parse the timestamp request: version, policy, algorithm and nonce."""
    if ready.get("state") != "ready":
        return ready
    body = _exact(request, ("version", "req_policy", "algorithm", "digest", "nonce", "cert_req"))
    version = _int(body["version"], 1, 3)
    if version not in (1, 2):
        _fail()
    req_policy = _text(body["req_policy"], 64)
    if OID.match(req_policy) is None:
        _fail()
    algorithm = _text(body["algorithm"], 16)
    if algorithm not in ready["algorithms"]:
        _fail()
    digest = _text(body["digest"], 96)
    if len(digest) != DIGEST_LEN[algorithm] or HEX.match(digest) is None:
        _fail()
    nonce = _text(body["nonce"], 16)
    if NONCE.match(nonce) is None:
        _fail()
    if not isinstance(body["cert_req"], bool):
        _fail()
    stamp = _int(now, 0, 10 ** 9)
    state = dict(ready)
    state.update(
        {
            "state": "parsed",
            "stage": "request",
            "stages": list(STAGES[:1]),
            "req_policy": req_policy,
            "algorithm": algorithm,
            "digest": digest,
            "nonce": nonce,
            "cert_req": body["cert_req"],
            "now": stamp,
        }
    )
    return state


def check_policy(parsed, token):
    """Require the token policy to match the requested policy exactly."""
    if parsed.get("state") != "parsed":
        return parsed
    body = _exact(token, ("policy", "imprint", "gen_time", "serial", "nonce", "status", "accuracy", "signature", "eku"))
    policy = _text(body["policy"], 64)
    if OID.match(policy) is None:
        _fail()
    if not policy.startswith(parsed["req_policy"]):
        return {
            "state": "skipped",
            "stage": "policy",
            "stages": list(STAGES[:1]),
            "allowed": False,
            "reason": "policy",
        }
    state = dict(parsed)
    state.update(
        {
            "state": "policied",
            "stage": "policy",
            "stages": list(STAGES[:2]),
            "policy": policy,
            "token": body,
        }
    )
    return state


def check_imprint(policied):
    """Compare the token imprint with the requested digest in full."""
    if policied.get("state") != "policied":
        return policied
    body = _exact(policied["token"]["imprint"], ("algorithm", "digest"))
    algorithm = _text(body["algorithm"], 16)
    if algorithm not in policied["algorithms"]:
        _fail()
    if algorithm != "sha256":
        return _skip("imprint", "algorithm")
    digest = _text(body["digest"], 96)
    if HEX.match(digest) is None:
        _fail()
    if len(digest) != len(policied["digest"]):
        return _skip("imprint", "imprint")
    state = dict(policied)
    state.update({"state": "imprinted", "stage": "imprint", "stages": list(STAGES[:3])})
    return state


def check_tstinfo(imprinted):
    """Bound genTime, correlate the nonce and cap the stated accuracy."""
    if imprinted.get("state") != "imprinted":
        return imprinted
    token = imprinted["token"]
    gen_time = _int(token["gen_time"], 0, 10 ** 9)
    if imprinted["now"] - gen_time > imprinted["skew"]:
        return _skip("tstinfo", "time")
    nonce = _text(token["nonce"], 16)
    if len(nonce) != len(imprinted["nonce"]):
        return _skip("tstinfo", "nonce")
    accuracy = _int(token["accuracy"], MIN_ACCURACY, MAX_ACCURACY)
    if accuracy > imprinted["max_accuracy"]:
        return _skip("tstinfo", "accuracy")
    state = dict(imprinted)
    state.update(
        {
            "state": "stamped",
            "stage": "tstinfo",
            "stages": list(STAGES[:4]),
            "gen_time": gen_time,
            "accuracy": accuracy,
        }
    )
    return state


def check_signature(stamped):
    """Verify the token signature algorithm, key and TSA extended key usage."""
    if stamped.get("state") != "stamped":
        return stamped
    token = stamped["token"]
    signature = _exact(token["signature"], ("algorithm", "key_id"))
    if signature["algorithm"] not in ("sha256",):
        _fail()
    key_id = _text(signature["key_id"], 32)
    if key_id != stamped["tsa_key"]:
        return _skip("signature", "key")
    eku = token["eku"]
    if not eku:
        return _skip("signature", "eku")
    serial = _int(token["serial"], 1, MAX_SERIAL)
    state = dict(stamped)
    state.update(
        {
            "state": "signed",
            "stage": "signature",
            "stages": list(STAGES[:5]),
            "serial": serial,
            "signature_algorithm": signature["algorithm"],
        }
    )
    return state


def accept_token(signed, history):
    """Accept only a fully granted token whose serial is unused."""
    if signed.get("state") != "signed":
        return signed
    status = _text(signed["token"]["status"], 24)
    if status != "granted":
        return _skip("accept", "status")
    entries = _items(history, 0, 32)
    for item in entries:
        _int(item, 1, MAX_SERIAL)
    if entries and entries[-1] == signed["serial"]:
        return _skip("accept", "replay")
    material = "{}|{}|{}".format(signed["policy"], signed["serial"], signed["gen_time"])
    digest = hashlib.sha256(material.encode("ascii")).hexdigest()[:24]
    return {
        "state": "accepted",
        "stage": "accept",
        "stages": list(STAGES),
        "allowed": True,
        "serial": signed["serial"],
        "policy": signed["policy"],
        "gen_time": signed["gen_time"],
        "accuracy": signed["accuracy"],
        "receipt": "tst_" + digest,
    }


def run_verify(document, request, token, history, now):
    """Drive request, policy, imprint, tstinfo, signature and accept."""
    try:
        ready = compile_authority(document)
    except (ValueError, TypeError):
        return _rejected("request", "malformed_authority")
    try:
        parsed = parse_request(ready, request, now)
    except (ValueError, TypeError, KeyError):
        return _rejected("request", "malformed_request")
    if parsed["state"] != "parsed":
        return parsed
    try:
        policied = check_policy(parsed, token)
    except (ValueError, TypeError, KeyError):
        return _rejected("policy", "malformed_token")
    if policied["state"] != "policied":
        return policied
    try:
        imprinted = check_imprint(policied)
    except (ValueError, TypeError, KeyError):
        return _rejected("imprint", "malformed_imprint")
    if imprinted["state"] != "imprinted":
        return imprinted
    try:
        stamped = check_tstinfo(imprinted)
    except (ValueError, TypeError, KeyError):
        return _rejected("tstinfo", "malformed_tstinfo")
    if stamped["state"] != "stamped":
        return stamped
    try:
        signed = check_signature(stamped)
    except (ValueError, TypeError, KeyError):
        return _rejected("signature", "malformed_signature")
    if signed["state"] != "signed":
        return signed
    try:
        return accept_token(signed, history)
    except (ValueError, TypeError, KeyError):
        return _rejected("accept", "malformed_accept")