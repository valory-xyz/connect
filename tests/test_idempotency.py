# -*- coding: utf-8 -*-
# ------------------------------------------------------------------------------
#
#   Copyright 2026 Valory AG
#
#   Licensed under the Apache License, Version 2.0 (the "License");
#   you may not use this file except in compliance with the License.
#   You may obtain a copy of the License at
#
#       http://www.apache.org/licenses/LICENSE-2.0
#
#   Unless required by applicable law or agreed to in writing, software
#   distributed under the License is distributed on an "AS IS" BASIS,
#   WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
#   See the License for the specific language governing permissions and
#   limitations under the License.
#
# ------------------------------------------------------------------------------
"""The one map the MCP boundary holds a caller's request ids in (B19, S7)."""

import threading
import typing as t

import pytest

from connect.idempotency import ReplayMap


def test_a_repeat_answers_what_the_first_call_answered() -> None:
    """B19: one map, and a repeat replays it whatever the second call asked."""
    replays = ReplayMap()

    first = replays.run("r1", lambda: {"ran": "once"})
    repeat = replays.run("r1", lambda: {"ran": "a second action"})

    assert repeat == first == {"ran": "once"}
    assert replays.answers() == {"r1": {"ran": "once"}}


def test_a_repeat_waits_for_the_attempt_running_its_id_rather_than_refusing() -> None:
    """B19: an id in flight is not a refusal; every repeat reads the one answer.

    The map claims the id before the action runs, so at-most-once holds at the
    boundary too: a second caller waits for the first and is handed what it
    answered, never a second action.
    """
    inside = threading.Event()
    release = threading.Event()
    replays = ReplayMap()
    answers: dict[str, t.Any] = {}

    def slow() -> dict:
        inside.set()
        # not inside an assert: `python -O` would strip the wait itself
        released = release.wait(timeout=5)
        assert released
        return {"ran": "once"}

    def first() -> None:
        answers["first"] = replays.run("r1", slow)

    def repeat() -> None:
        answers["repeat"] = replays.run("r1", lambda: {"ran": "a second action"})

    one = threading.Thread(target=first)
    one.start()
    running = inside.wait(timeout=5)  # the id is claimed and the action is running
    assert running
    two = threading.Thread(target=repeat)
    two.start()
    release.set()
    for thread in (one, two):
        thread.join(timeout=5)

    assert answers == {"first": {"ran": "once"}, "repeat": {"ran": "once"}}


def test_an_attempt_that_raised_leaves_the_id_free() -> None:
    """A failure is not an answer: the next call runs rather than inheriting it."""
    replays = ReplayMap()

    with pytest.raises(RuntimeError, match="rpc down"):
        replays.run("r3", lambda: (_ for _ in ()).throw(RuntimeError("rpc down")))

    assert replays.run("r3", lambda: {"ok": True}) == {"ok": True}
    assert replays.answers() == {"r3": {"ok": True}}


def test_a_call_with_no_request_id_stands_for_nothing() -> None:
    """Every such call runs, and none is remembered."""
    replays = ReplayMap()
    ran: list[str] = []

    for request_id in (None, ""):
        assert replays.run(request_id, lambda: ran.append("x")) is None

    assert len(ran) == 2
    assert replays.answers() == {}


def test_the_map_keeps_the_most_recent_ids() -> None:
    """Bounded: repeats cluster within seconds, long after is a new request."""
    replays = ReplayMap(max_results=2)

    for n in range(3):
        replays.run(f"r{n}", lambda n=n: {"n": n})  # type: ignore[misc]

    assert replays.answers() == {"r1": {"n": 1}, "r2": {"n": 2}}


def test_a_repeat_that_outlasts_its_wait_runs_the_action() -> None:
    """The waiter never hangs on an attempt that will not finish: it acts itself."""
    replays = ReplayMap(wait=0.01)
    replays._claim("r4")  # pylint: disable=protected-access

    assert replays.run("r4", lambda: {"ran": "by the waiter"}) == {
        "ran": "by the waiter"
    }
