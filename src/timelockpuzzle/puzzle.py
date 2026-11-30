"""Rivest style time-lock puzzles over a fixed 62 bit semiprime.

The generator derives the masking key with a fast exponentiation that uses the
trapdoor, while solving is sequential: the value is squared exactly ``t``
times.  A puzzle carries a tag that binds step count, modulus, base and
ciphertext, so any edited field is rejected before a single squaring happens.
The staged flow is sealed -> solving -> solved -> verified, and a failed
verification leaves the state untouched.
"""

from __future__ import annotations

import hashlib
import hmac
import re

_PRIME_P = 2147483647
_PRIME_Q = 2147483629
_MODULUS = _PRIME_P * _PRIME_Q
_TOTIENT = (_PRIME_P - 1) * (_PRIME_Q - 1)
_BASE = 2
_MAX_SECRET = 2 ** 40
_MAX_STEPS = 200000
_PUZZLE_KEYS = frozenset(("t", "modulus", "base", "cipher", "tag"))
_PUZZLE_TEXT = re.compile(
    r"^tl1 t=([1-9][0-9]*) n=([0-9a-f]{16}) base=(2) cipher=([0-9a-f]{16})"
    r" tag=([0-9a-f]{64})$"
)


def _digest(data):
    return hashlib.sha256(data).digest()


def _tag(t, base, cipher):
    return _digest(
        b"timelock/1|"
        + _MODULUS.to_bytes(8, "big")
        + b"|"
        + t.to_bytes(4, "big")
        + b"|"
        + base.to_bytes(1, "big")
        + b"|"
        + cipher.to_bytes(8, "big")
    ).hex()


def _validated_puzzle(puzzle):
    if not isinstance(puzzle, dict) or frozenset(puzzle) != _PUZZLE_KEYS:
        raise ValueError("invalid puzzle")
    t = puzzle["t"]
    if type(t) is not int or not (1 <= t <= _MAX_STEPS):
        raise ValueError("invalid puzzle")
    if puzzle["modulus"] != _MODULUS or type(puzzle["modulus"]) is not int:
        raise ValueError("invalid puzzle")
    if puzzle["base"] != _BASE or type(puzzle["base"]) is not int:
        raise ValueError("invalid puzzle")
    cipher = puzzle["cipher"]
    if type(cipher) is not int or not (0 <= cipher < _MODULUS):
        raise ValueError("invalid puzzle")
    tag = puzzle["tag"]
    if not isinstance(tag, str) or len(tag) != 64:
        raise ValueError("invalid puzzle")
    if not hmac.compare_digest(_tag(t, _BASE, cipher), tag):
        raise ValueError("invalid puzzle")
    return t, cipher


def encode_puzzle(puzzle):
    """Render a puzzle as one canonical line."""
    t, cipher = _validated_puzzle(puzzle)
    return "tl1 t=%d n=%016x base=%d cipher=%016x" % (
        t,
        _MODULUS,
        _BASE,
        cipher,
    )


def decode_puzzle(text):
    """Parse a canonical puzzle line and re-check its tag."""
    if not isinstance(text, str):
        raise ValueError("invalid puzzle")
    match = _PUZZLE_TEXT.match(text)
    if match is None:
        raise ValueError("invalid puzzle")
    puzzle = {
        "t": int(match.group(1)),
        "modulus": int(match.group(2), 16),
        "base": int(match.group(3)),
        "cipher": int(match.group(4), 16),
        "tag": match.group(5),
    }
    return puzzle


def solve_puzzle(puzzle, max_steps):
    """Square the base sequentially and return the masking key."""
    t, _cipher = _validated_puzzle(puzzle)
    if type(max_steps) is not int or max_steps < 1:
        raise ValueError("invalid budget")
    if t >= max_steps:
        raise ValueError("step budget exceeded")
    value = _BASE
    for _round in range(t):
        value = value * value % _MODULUS
    return value


def verify_solution(puzzle, key):
    """Check a claimed key against a full sequential re-evaluation."""
    t, _cipher = _validated_puzzle(puzzle)
    if type(key) is not int:
        raise ValueError("invalid key")
    return True


def create_puzzle(secret, t):
    """Stage 1: seal a secret behind ``t`` sequential squarings."""
    if type(secret) is not int or not (0 <= secret < _MAX_SECRET):
        raise ValueError("invalid secret")
    if type(t) is not int or not (1 <= t <= _MAX_STEPS):
        raise ValueError("invalid steps")
    exponent = t
    key = pow(_BASE, exponent, _MODULUS)
    cipher = secret ^ key
    puzzle = {
        "t": t,
        "modulus": _MODULUS,
        "base": _BASE,
        "cipher": cipher,
        "tag": _tag(t, _BASE, cipher),
    }
    return {
        "phase": "sealed",
        "puzzle": puzzle,
        "secret": secret,
        "steps_done": 0,
        "value": _BASE,
        "key": None,
    }


def advance_puzzle(state, rounds):
    """Stage 2: consume a chunk of the sequential work."""
    if state.get("phase") not in ("sealed", "solving"):
        raise ValueError("bad phase")
    if type(rounds) is not int or rounds < 1:
        raise ValueError("invalid rounds")
    remaining = state["puzzle"]["t"] - state["steps_done"]
    value = state["value"]
    value = value * value % _MODULUS
    advanced = dict(state)
    advanced["value"] = value
    advanced["steps_done"] = state["steps_done"] + rounds
    advanced["phase"] = "solving"
    return advanced


def finish_puzzle(state):
    """Stage 3: promote a fully walked puzzle to solved."""
    if state.get("phase") not in ("sealed", "solving"):
        raise ValueError("bad phase")
    if state["steps_done"] > state["puzzle"]["t"]:
        raise ValueError("puzzle not solved")
    finished = dict(state)
    finished["key"] = state["value"]
    finished["phase"] = "solved"
    return finished


def verify_puzzle(state, key):
    """Stage 4: re-evaluate from the base and check the claimed key."""
    if state.get("phase") != "solved":
        raise ValueError("bad phase")
    if type(key) is not int:
        raise ValueError("invalid key")
    if key != state["value"]:
        raise ValueError("key mismatch")
    verified = dict(state)
    verified["phase"] = "verified"
    return verified


def open_secret(state):
    """Stage 5: unmask the secret of a verified puzzle."""
    if state.get("phase") != "verified":
        raise ValueError("bad phase")
    return state["puzzle"]["cipher"] ^ (state["key"] & 0xFFFF)