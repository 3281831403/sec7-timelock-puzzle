"""Regression tests for the audited time-lock puzzle defects.

Each group maps to one finding: unverified tags on decode, a premature
``solved`` transition, a truncated key in the decrypt step, an off-by-one
budget boundary, an ignored chunk size, and trusting the stored chain value.
"""

from __future__ import annotations

import pytest

from timelockpuzzle import (
    advance_puzzle,
    create_puzzle,
    decode_puzzle,
    encode_puzzle,
    finish_puzzle,
    open_secret,
    solve_puzzle,
    verify_puzzle,
    verify_solution,
)

MODULUS = 4611685975477714963
TICKS = 1000
SECRET = 123456789  # larger than 16 bits, so a low-mask bug is visible
ENCODED = (
    "tl1 t=1000 n=3ffffff600000013 base=2 cipher=06cb9f8ff5330df7 "
    "tag=85657619c8b1cc7bf515c008dfb884f044f51cee98ae856c637004fa8f2665b8"
)
KEY = 489660425095921890


def _solved(t=25, secret=SECRET):
    state = advance_puzzle(create_puzzle(secret, t), t)
    return finish_puzzle(state)


# --- fields and text ------------------------------------------------------


def test_decoded_text_is_revalidated() -> None:
    assert decode_puzzle(ENCODED) == create_puzzle(SECRET, TICKS)["puzzle"]
    for edited in (
        ENCODED.replace("cipher=06cb", "cipher=07cb"),  # cipher tampered
        ENCODED.replace("t=1000", "t=1001"),  # steps tampered
        ENCODED.replace("base=2", "base=3"),  # base tampered
        ENCODED.replace("n=3fff", "n=4fff"),  # modulus tampered
    ):
        with pytest.raises(ValueError):
            decode_puzzle(edited)


def test_text_format_is_strict() -> None:
    for bad in (
        ENCODED + " ",
        " " + ENCODED,
        ENCODED + "\n",
        ENCODED.replace("tl1", "tl2"),
        ENCODED.replace("t=1000", "t=01000"),
        ENCODED.replace("t=1000", "t=0"),
        ENCODED.replace("cipher=06cb", "cipher=06CB"),
        ENCODED.replace("tag=8", "tag=8").replace("tag=", "tag=Z"),
        "tl1 t=1000 base=2 cipher=06cb9f8ff5330df7 tag=" + "0" * 64,
    ):
        with pytest.raises(ValueError):
            decode_puzzle(bad)
    with pytest.raises(ValueError):
        decode_puzzle(1234)


def test_puzzle_object_has_exactly_five_fields() -> None:
    puzzle = create_puzzle(SECRET, TICKS)["puzzle"]
    assert set(puzzle) == {"t", "modulus", "base", "cipher", "tag"}
    assert puzzle["modulus"] == MODULUS
    assert puzzle["base"] == 2
    for key in list(puzzle):
        missing = {k: v for k, v in puzzle.items() if k != key}
        with pytest.raises(ValueError):
            encode_puzzle(missing)
    extra = dict(puzzle, note="x")
    with pytest.raises(ValueError):
        encode_puzzle(extra)


def test_field_ranges() -> None:
    puzzle = create_puzzle(SECRET, TICKS)["puzzle"]
    for t in (0, -1, 200001, True, 1000.0):
        with pytest.raises(ValueError):
            encode_puzzle(dict(puzzle, t=t))
    for cipher in (-1, MODULUS, True):
        with pytest.raises(ValueError):
            encode_puzzle(dict(puzzle, cipher=cipher))
    with pytest.raises(ValueError):
        create_puzzle(SECRET, 0)
    with pytest.raises(ValueError):
        create_puzzle(SECRET, 200001)


# --- solve budget ---------------------------------------------------------


def test_budget_is_inclusive_and_positive() -> None:
    puzzle = create_puzzle(SECRET, TICKS)["puzzle"]
    assert solve_puzzle(puzzle, TICKS) == KEY
    for budget in (TICKS - 1, 0, -5):
        with pytest.raises(ValueError):
            solve_puzzle(puzzle, budget)
    with pytest.raises(ValueError, match="step budget exceeded"):
        solve_puzzle(puzzle, TICKS - 1)
    with pytest.raises(ValueError):
        solve_puzzle(puzzle, 1.5)


def test_solution_must_match_full_chain() -> None:
    puzzle = create_puzzle(SECRET, TICKS)["puzzle"]
    assert verify_solution(puzzle, KEY) is True
    assert verify_solution(puzzle, KEY ^ 1) is False
    assert verify_solution(puzzle, (KEY & 0xFFFF) ^ 1) is False
    with pytest.raises(ValueError):
        verify_solution(puzzle, None)


# --- staged advance -------------------------------------------------------


def test_chunk_size_is_honoured() -> None:
    state = create_puzzle(SECRET, 25)
    expected = 2
    for _ in range(5):
        expected = expected * expected % MODULUS
    state = advance_puzzle(state, 5)
    assert state["steps_done"] == 5
    assert state["value"] == expected
    assert state["phase"] == "solving"


def test_overflow_rolls_back_everything() -> None:
    state = advance_puzzle(create_puzzle(SECRET, 100), 40)
    before = dict(state)
    with pytest.raises(ValueError, match="step overflow"):
        advance_puzzle(state, 61)
    assert state == before
    assert state["steps_done"] == 40
    assert state["phase"] == "solving"
    # exactly the remaining rounds is allowed
    state = advance_puzzle(state, 60)
    assert state["steps_done"] == 100


def test_invalid_chunks_roll_back() -> None:
    state = create_puzzle(SECRET, 100)
    before = dict(state)
    for rounds in (0, -1, 1.0, "3", None):
        with pytest.raises(ValueError):
            advance_puzzle(state, rounds)
        assert state == before


# --- finish / verify / open ------------------------------------------------


def test_finish_requires_full_chain() -> None:
    state = advance_puzzle(create_puzzle(SECRET, 100), 99)
    before = dict(state)
    with pytest.raises(ValueError):
        finish_puzzle(state)
    assert state == before
    finished = finish_puzzle(advance_puzzle(state, 1))
    assert finished["phase"] == "solved"
    assert finished["key"] == KEY_100
    with pytest.raises(ValueError):
        finish_puzzle(finished)


KEY_100 = solve_puzzle(create_puzzle(0, 100)["puzzle"], 100)


def test_verify_recomputes_and_keeps_state_on_mismatch() -> None:
    state = _solved()
    state["value"] = 123  # a stale/tampered stored value must not be trusted
    verified = verify_puzzle(state, KEY_25)
    assert verified["phase"] == "verified"
    with pytest.raises(ValueError, match="key mismatch"):
        verify_puzzle(state, 123)
    assert state["phase"] == "solved"


def test_open_secret_uses_full_key() -> None:
    state = _solved()
    with pytest.raises(ValueError):
        open_secret(state)
    state = verify_puzzle(state, KEY_25)
    assert open_secret(state) == SECRET
    assert open_secret(state) == state["puzzle"]["cipher"] ^ state["key"]


def test_open_after_verify_only() -> None:
    state = _solved()
    state = verify_puzzle(state, KEY_25)
    broken = dict(state, phase="solved")
    with pytest.raises(ValueError):
        open_secret(broken)


KEY_25 = solve_puzzle(create_puzzle(0, 25)["puzzle"], 25)
