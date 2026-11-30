"""Rivest style time-lock puzzles over a fixed 62 bit semiprime.

The masking key is the result of squaring the base exactly ``t`` times:

    key = base ** (2 ** t) mod modulus

The generator computes it with a fast exponentiation that uses the trapdoor
(the factorisation of the modulus), while solving is sequential: the value is
squared one round at a time.  A puzzle carries a tag that binds modulus, step
count, base and ciphertext, so any edited field is rejected before a single
squaring happens.  The staged flow is

    sealed -> solving -> solved -> verified -> opened

and every rejected operation leaves the state untouched.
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
_MIN_STEPS = 1
_MAX_STEPS = 200000
_PUZZLE_KEYS = frozenset(("t", "modulus", "base", "cipher", "tag"))
_PHASES = frozenset(("sealed", "solving", "solved", "verified"))
_PUZZLE_TEXT = re.compile(
    r"^tl1 t=(0|[1-9][0-9]*) n=([0-9a-f]{16}) base=([0-9]+)"
    r" cipher=([0-9a-f]{16}) tag=([0-9a-f]{64})\Z"
)


def _digest(data):
    return hashlib.sha256(data).digest()


def _tag(t, base, cipher):
    """Bind modulus, step count, base and ciphertext into one 64 char tag."""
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


def _key_from_steps(t):
    """Key of a ``t`` round puzzle, computed through the trapdoor.

    The sequential chain is ``value_{k+1} = value_k ** 2``, hence
    ``value_t = base ** (2 ** t)``.  The exponent ``2 ** t`` is reduced modulo
    the group order before exponentiation, which needs the factorisation.
    """
    exponent = pow(2, t, _TOTIENT)
    return pow(_BASE, exponent, _MODULUS)


def _validated_puzzle(puzzle):
    if not isinstance(puzzle, dict) or frozenset(puzzle) != _PUZZLE_KEYS:
        raise ValueError("invalid puzzle")
    t = puzzle["t"]
    if type(t) is not int or not (_MIN_STEPS <= t <= _MAX_STEPS):
        raise ValueError("invalid puzzle")
    modulus = puzzle["modulus"]
    if type(modulus) is not int or modulus != _MODULUS:
        raise ValueError("invalid puzzle")
    base = puzzle["base"]
    if type(base) is not int or base != _BASE:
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


def _validated_state(state, phases):
    if not isinstance(state, dict):
        raise ValueError("invalid state")
    if state.get("phase") not in phases:
        raise ValueError("bad phase")
    t, _cipher = _validated_puzzle(state.get("puzzle"))
    steps_done = state.get("steps_done")
    value = state.get("value")
    if type(steps_done) is not int or not (0 <= steps_done <= t):
        raise ValueError("invalid state")
    if type(value) is not int or not (0 <= value < _MODULUS):
        raise ValueError("invalid state")
    return t


def encode_puzzle(puzzle):
    """Render a puzzle as one canonical line."""
    t, cipher = _validated_puzzle(puzzle)
    return "tl1 t=%d n=%016x base=%d cipher=%016x tag=%s" % (
        t,
        _MODULUS,
        _BASE,
        cipher,
        puzzle["tag"],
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
    _validated_puzzle(puzzle)
    return puzzle


def solve_puzzle(puzzle, max_steps):
    """Square the base sequentially and return the masking key.

    The budget is inclusive: a puzzle that needs exactly ``max_steps`` rounds
    may be solved.
    """
    t, _cipher = _validated_puzzle(puzzle)
    if type(max_steps) is not int or max_steps < 1:
        raise ValueError("invalid budget")
    if max_steps < t:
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
    return key == solve_puzzle(puzzle, t)


def create_puzzle(secret, t):
    """Stage 1: seal a secret behind ``t`` sequential squarings."""
    if type(secret) is not int or not (0 <= secret < _MAX_SECRET):
        raise ValueError("invalid secret")
    if type(t) is not int or not (_MIN_STEPS <= t <= _MAX_STEPS):
        raise ValueError("invalid steps")
    key = _key_from_steps(t)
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
    """Stage 2: consume a chunk of the sequential work.

    ``rounds`` must be a positive int no larger than the rounds still owed.
    An out-of-range chunk raises ``step overflow`` and changes nothing: the
    returned state keeps the step count, the current value and the phase of
    the input state.
    """
    t = _validated_state(state, ("sealed", "solving"))
    if type(rounds) is not int or rounds < 1:
        raise ValueError("invalid rounds")
    steps_done = state["steps_done"]
    if rounds > t - steps_done:
        raise ValueError("step overflow")
    value = state["value"]
    for _round in range(rounds):
        value = value * value % _MODULUS
    advanced = dict(state)
    advanced["value"] = value
    advanced["steps_done"] = steps_done + rounds
    advanced["phase"] = "solving"
    return advanced


def finish_puzzle(state):
    """Stage 3: promote a fully walked puzzle to solved.

    Finishing early or finishing twice raises an error and keeps the state.
    """
    t = _validated_state(state, ("sealed", "solving"))
    if state["steps_done"] != t:
        raise ValueError("puzzle not solved")
    key = _BASE
    for _round in range(t):
        key = key * key % _MODULUS
    finished = dict(state)
    finished["key"] = key
    finished["phase"] = "solved"
    return finished


def verify_puzzle(state, key):
    """Stage 4: re-evaluate the whole chain from the base and check the key.

    The stored ``value`` is never trusted: a full square chain of exactly
    ``t`` rounds is recomputed.  A mismatch raises ``key mismatch`` and the
    state stays solved.
    """
    t = _validated_state(state, ("solved",))
    if type(key) is not int:
        raise ValueError("invalid key")
    expected = _BASE
    for _round in range(t):
        expected = expected * expected % _MODULUS
    if key != expected:
        raise ValueError("key mismatch")
    verified = dict(state)
    verified["key"] = expected
    verified["phase"] = "verified"
    return verified


def open_secret(state):
    """Stage 5: unmask the secret of a verified puzzle.

    The plaintext is the ciphertext XOR the full key, never a truncated one.
    """
    t = _validated_state(state, ("verified",))
    key = state.get("key")
    if type(key) is not int:
        raise ValueError("invalid state")
    return state["puzzle"]["cipher"] ^ key
