"""Public contract tests for the staged time-lock puzzle."""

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

SECRET = 123456789
TICKS = 1000
CIPHER = 489660425142734327
TAG = "85657619c8b1cc7bf515c008dfb884f044f51cee98ae856c637004fa8f2665b8"
KEY = 489660425095921890
ENCODED = (
    "tl1 t=1000 n=3ffffff600000013 base=2 cipher=06cb9f8ff5330df7 "
    "tag=" + TAG
)


def test_public_puzzle_answer_and_solution() -> None:
    state = create_puzzle(SECRET, TICKS)
    puzzle = state["puzzle"]
    assert puzzle["cipher"] == CIPHER
    assert puzzle["tag"] == TAG
    assert encode_puzzle(puzzle) == ENCODED
    key = solve_puzzle(puzzle, TICKS)
    assert key == KEY
    assert verify_solution(puzzle, key) is True
    assert verify_solution(puzzle, key ^ 1) is False


def test_public_puzzle_text_is_canonical() -> None:
    state = create_puzzle(SECRET, TICKS)
    puzzle = state["puzzle"]
    assert encode_puzzle(puzzle) == ENCODED
    assert decode_puzzle(ENCODED) == puzzle
    with pytest.raises(ValueError):
        decode_puzzle(ENCODED.replace("cipher=06cb", "cipher=07cb"))
    with pytest.raises(ValueError):
        decode_puzzle(ENCODED.replace("t=1000", "t=01000"))
    with pytest.raises(ValueError):
        decode_puzzle(ENCODED + " ")


def test_public_staged_flow_unmasks_secret() -> None:
    state = create_puzzle(SECRET, TICKS)
    state = advance_puzzle(state, 400)
    assert state["phase"] == "solving"
    assert state["steps_done"] == 400
    state = advance_puzzle(state, 600)
    state = finish_puzzle(state)
    assert state["phase"] == "solved"
    state = verify_puzzle(state, KEY)
    assert state["phase"] == "verified"
    assert open_secret(state) == SECRET


def test_public_stage_guards_keep_state() -> None:
    state = create_puzzle(SECRET, TICKS)
    with pytest.raises(ValueError):
        advance_puzzle(state, TICKS + 1)
    assert state["steps_done"] == 0
    assert state["phase"] == "sealed"
    with pytest.raises(ValueError):
        finish_puzzle(state)
    state = advance_puzzle(state, TICKS)
    finished = finish_puzzle(state)
    with pytest.raises(ValueError):
        finish_puzzle(finished)
    with pytest.raises(ValueError):
        open_secret(finished)


def test_public_budget_boundary_is_inclusive() -> None:
    puzzle = create_puzzle(SECRET, TICKS)["puzzle"]
    assert solve_puzzle(puzzle, TICKS) == KEY
    with pytest.raises(ValueError):
        solve_puzzle(puzzle, TICKS - 1)
    with pytest.raises(ValueError):
        solve_puzzle(puzzle, 0)
    small = create_puzzle(SECRET, 25)
    small = finish_puzzle(advance_puzzle(small, 25))
    small = verify_puzzle(small, solve_puzzle(small["puzzle"], 25))
    assert open_secret(small) == SECRET