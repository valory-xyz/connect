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


def test_a_stamped_id_reused_for_another_ask_is_refused() -> None:
    """The same ask replays; another raises `reused()`; a failed attempt frees the key."""
    replays = ReplayMap()

    def boom() -> dict:
        raise RuntimeError("nothing answered")

    with pytest.raises(RuntimeError):
        replays.run_stamped("k", "ask-0", boom, reused=lambda: ValueError("reused"))
    kept = replays.run_stamped("k", "ask-1", lambda: {"n": 1}, reused=ValueError)
    again = replays.run_stamped(
        "k", "ask-1", lambda: {"n": 2}, reused=ValueError, mark_replayed=True
    )
    assert (kept, again) == ({"n": 1}, {"n": 1, "replayed": True})
    with pytest.raises(ValueError, match="reused"):
        replays.run_stamped(
            "k", "ask-2", lambda: {"n": 3}, reused=lambda: ValueError("reused")
        )
    assert replays.answers() == {"k": {"n": 1}}  # the stamp is not an answer


def test_a_concurrent_repeat_for_another_ask_is_refused_while_the_first_runs() -> None:
    """The stamp is taken with the claim, not once the first attempt answers."""
    replays = ReplayMap()
    started, finish = threading.Event(), threading.Event()
    answers: list[t.Any] = []

    def slow() -> dict:
        started.set()
        finish.wait(5)
        return {"n": 1}

    first = threading.Thread(
        target=lambda: answers.append(
            replays.run_stamped("k", "ask-1", slow, reused=ValueError)
        )
    )
    first.start()
    assert started.wait(5)
    with pytest.raises(ValueError, match="reused"):
        replays.run_stamped(
            "k", "ask-2", lambda: {"n": 2}, reused=lambda: ValueError("reused")
        )
    finish.set()
    first.join(5)
    assert answers == [{"n": 1}]


def test_a_repeat_never_claims_without_its_stamp() -> None:
    """The first attempt failing just before a repeat's claim leaves no unstamped answer.

    Were the stamp checked apart from the claim, the failure would drop it
    in between: the repeat would answer with no stamp kept, and another ask
    under the key would read that answer back.
    """
    replays = ReplayMap()
    started, fail, failed = threading.Event(), threading.Event(), threading.Event()
    claim = replays._claim  # pylint: disable=protected-access
    calls: list[str] = []

    def slow_then_fails() -> dict:
        started.set()
        fail.wait(5)
        raise RuntimeError("the first attempt failed")

    def first_attempt() -> None:
        with pytest.raises(RuntimeError):
            replays.run_stamped("k", "ask-1", slow_then_fails, reused=ValueError)
        failed.set()

    def claim_after_the_failure(request_id: str, *args: t.Any) -> t.Any:
        calls.append(request_id)
        if len(calls) == 2:  # the repeat: the first attempt fails just now
            fail.set()
            assert failed.wait(5)
        return claim(request_id, *args)

    setattr(replays, "_claim", claim_after_the_failure)  # noqa: B010
    first = threading.Thread(target=first_attempt)
    first.start()
    assert started.wait(5)
    assert replays.run_stamped("k", "ask-1", lambda: {"n": 1}, reused=ValueError) == {
        "n": 1
    }
    first.join(5)
    with pytest.raises(ValueError, match="reused"):
        replays.run_stamped(
            "k", "ask-2", lambda: {"n": 2}, reused=lambda: ValueError("reused")
        )


def test_a_stamp_is_evicted_with_its_answer() -> None:
    """Once the answer is gone the key is new, for any ask."""
    replays = ReplayMap(max_results=1)
    replays.run_stamped("k", "ask-1", lambda: {"n": 1}, reused=ValueError)
    replays.run("other", lambda: {"n": 0})
    assert replays.run_stamped("k", "ask-2", lambda: {"n": 2}, reused=ValueError) == {
        "n": 2
    }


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
