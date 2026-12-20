"""Agent auto-execution of an attached runbook's investigative steps (Round 20 POC).

Pins ``runbook_runs.autorun_attached_run``: it completes Lookup and Check steps as the
system actor, STOPS at the first consequential step (Decision/Action/Record), and is a
no-op when ``runbooks.auto_execute`` is off. With ``auto_execute_decide`` on it also
answers Decision and Record steps with the AI and stops at an Action step. The run
engine's primitives are stubbed
(this test pins the autorun control flow, not the lookup/AI paths), so it never reaches
a store, a log source or the model gateway, and never touches ``decide()`` (#3).
"""

from __future__ import annotations

import asyncio
from types import SimpleNamespace

from app.engine import runbook_runs as R


def _lookup_result_step(status: str = "ok", *, step_status: str = "todo"):
    """A fake stored step whose newest evidence is a lookup result of ``status`` — what
    ``run_lookup_now`` / the ``on_attach`` background lookup leave on a step in reality."""
    return SimpleNamespace(
        status=step_status, revision=0, ai_draft=None,
        evidence=[SimpleNamespace(kind="lookup_result", lookup=SimpleNamespace(status=status))])


def _step(step_id: str, kind: str, *, lookup_run: str | None = None, tool: str = "log_search",
          approval_role: str | None = None):
    lookup = SimpleNamespace(run=lookup_run, tool=tool) if lookup_run is not None else None
    return SimpleNamespace(id=step_id, kind=kind, lookup=lookup, approval_role=approval_role)


class _FakeRuns:
    def __init__(self, run):
        self._run = run

    async def get(self, case_id):  # noqa: ANN001
        run = self._run
        return SimpleNamespace(run=lambda rid: run)


def _wire(monkeypatch, steps, *, auto=True, max_steps=40, decide=False):
    run = SimpleNamespace(run_id="run-1", status="active", snapshot=SimpleNamespace(), steps={})
    prefs = SimpleNamespace(runbooks=SimpleNamespace(
        auto_execute=auto, auto_execute_max_steps=max_steps, step_approvals=False,
        auto_execute_decide=decide))
    stack = SimpleNamespace(prefs=prefs, runs=_FakeRuns(run))
    calls: list[tuple] = []

    async def _wait(timeout: float = 30.0):
        return None

    async def _lookup_now(state, case, run_id, step_id, *, actor, context):
        calls.append(("lookup", step_id, actor))
        # Mirror the real run_lookup_now: a successful lookup stores its result on the
        # step, which the autorun completion then checks before marking the step Done.
        run.steps[step_id] = _lookup_result_step("ok")
        return None

    async def _update(state, case, run_id, step_id, body, *, actor, context, actor_type="human", allows=None):
        calls.append(("done", step_id, actor, actor_type))
        run.steps[step_id] = SimpleNamespace(status="done", revision=1, ai_draft=None)
        return None

    async def _draft(state, case, run_id, step_id, *, actor, context, dry_run, can_see_cost,
                     actor_type="human", allows=None):
        calls.append(("draft", step_id, actor, actor_type))
        run.steps[step_id] = SimpleNamespace(status="in_progress", revision=1, ai_draft={"text": "answer"})
        return None

    async def _confirm(state, case, run_id, step_id, text, *, actor, context, actor_type="human", allows=None):
        calls.append(("confirm", step_id, actor, actor_type))
        run.steps[step_id] = SimpleNamespace(status="done", revision=2, ai_draft={"text": text, "confirmed": True})
        return None

    monkeypatch.setattr(R, "_bind_stack", lambda state: stack)
    monkeypatch.setattr(R, "ordered_steps", lambda snap: steps)
    monkeypatch.setattr(R, "wait_for_background_lookups", _wait)
    monkeypatch.setattr(R, "run_lookup_now", _lookup_now)
    async def _decide(state, case, run_id, step_id, *, actor, context, actor_type="human", allows=None):
        calls.append(("decide", step_id, actor, actor_type))
        run.steps[step_id] = SimpleNamespace(status="done", revision=1, ai_draft=None)
        return None

    async def _note(state, case, run_id, step_id, *, actor, context, actor_type="human", allows=None):
        calls.append(("record", step_id, actor, actor_type))
        run.steps[step_id] = SimpleNamespace(status="done", revision=1, ai_draft=None)
        return None

    monkeypatch.setattr(R, "update_step", _update)
    monkeypatch.setattr(R, "draft_step", _draft)
    monkeypatch.setattr(R, "confirm_draft", _confirm)
    monkeypatch.setattr(R, "decide_step", _decide)
    monkeypatch.setattr(R, "generate_triage_note", _note)
    return run, calls


async def test_autorun_completes_investigative_steps_then_stops_at_action(monkeypatch):
    steps = [
        _step("l1", "lookup", lookup_run="on_demand"),
        _step("c1", "check"),
        _step("a1", "action"),   # consequential -> autorun must stop here
        _step("c2", "check"),    # never reached
    ]
    run, calls = _wire(monkeypatch, steps)
    done = await R.autorun_attached_run(object(), SimpleNamespace(case_id="case-1"), run, trigger="test")

    assert done == 2
    kinds = [c[0] for c in calls]
    assert kinds.count("lookup") == 1
    assert kinds.count("draft") == 1 and kinds.count("confirm") == 1
    # It stopped at the action step: the check after it was never drafted.
    assert all(not (c[0] == "draft" and c[1] == "c2") for c in calls)
    # Every write is attributed to the system agent, not a human.
    assert all(c[-1] == "system" for c in calls if c[0] in ("done", "draft", "confirm"))
    assert all(c[2] == R.RUNBOOK_SYSTEM_RUNNER for c in calls)


async def test_autorun_is_noop_when_disabled(monkeypatch):
    run, calls = _wire(monkeypatch, [_step("c1", "check")], auto=False)
    done = await R.autorun_attached_run(object(), SimpleNamespace(case_id="case-1"), run, trigger="test")
    assert done == 0
    assert calls == []


async def test_autorun_honours_step_budget(monkeypatch):
    steps = [_step("c1", "check"), _step("c2", "check"), _step("c3", "check")]
    run, calls = _wire(monkeypatch, steps, max_steps=2)
    done = await R.autorun_attached_run(object(), SimpleNamespace(case_id="case-1"), run, trigger="test")
    assert done == 2
    assert all(c[1] != "c3" for c in calls)


async def test_autorun_hands_off_to_human_on_step_failure(monkeypatch):
    """A failing step stops the run and leaves the rest for the analyst (no skip)."""
    steps = [_step("l1", "lookup", lookup_run="on_demand"), _step("c1", "check"), _step("c2", "check")]
    run, calls = _wire(monkeypatch, steps)

    async def _boom(state, case, run_id, step_id, *, actor, context, dry_run, can_see_cost,
                    actor_type="human", allows=None):
        calls.append(("draft", step_id, actor, actor_type))
        raise R.RunbookRunError(409, "runbook_conflict", "step changed")

    monkeypatch.setattr(R, "draft_step", _boom)
    done = await R.autorun_attached_run(object(), SimpleNamespace(case_id="case-1"), run, trigger="test")

    # The lookup completed; the first check failed and stopped the run; c2 never ran.
    assert done == 1
    assert ("lookup", "l1", R.RUNBOOK_SYSTEM_RUNNER) in calls
    assert any(c[0] == "draft" and c[1] == "c1" for c in calls)
    assert all(c[1] != "c2" for c in calls)
    # The run is untouched beyond what completed: left attached with open steps, exactly
    # as the current manual flow (the test's fake run still holds c1/c2 as To do).
    assert "c2" not in run.steps


async def test_autorun_decide_drives_decisions_and_note_then_stops_at_action(monkeypatch):
    """With auto_execute_decide on, the agent also answers Decision and Record steps
    with the AI, and still stops at an Action step for a person."""
    steps = [
        _step("c1", "check"),
        _step("d1", "decision"),
        _step("r1", "record"),
        _step("a1", "action"),   # real-world response -> stop here
        _step("r2", "record"),   # never reached
    ]
    run, calls = _wire(monkeypatch, steps, decide=True)
    done = await R.autorun_attached_run(object(), SimpleNamespace(case_id="case-1"), run, trigger="test")

    assert done == 3
    kinds = [c[0] for c in calls]
    assert "decide" in kinds and "record" in kinds
    assert all(c[1] != "r2" for c in calls)   # stopped at the action step
    assert all(c[-1] == "system" for c in calls)
    assert all(c[2] == R.RUNBOOK_SYSTEM_RUNNER for c in calls)


async def test_autorun_decide_off_stops_at_first_decision(monkeypatch):
    """Default: without auto_execute_decide, the agent stops at the first Decision."""
    steps = [_step("c1", "check"), _step("d1", "decision"), _step("c2", "check")]
    run, calls = _wire(monkeypatch, steps)   # decide defaults off
    done = await R.autorun_attached_run(object(), SimpleNamespace(case_id="case-1"), run, trigger="test")
    assert done == 1
    assert all(c[0] != "decide" for c in calls)
    assert all(c[1] != "c2" for c in calls)


async def test_autorun_hands_off_when_on_attach_lookup_stored_no_result(monkeypatch):
    """An ``on_attach`` lookup whose background run stored no result (nothing, or a wait
    that timed out) must NOT be marked Done with a false 'evidence attached'. The step is
    handed to a person and the run stops, exactly like any other autorun failure."""
    steps = [_step("l1", "lookup", lookup_run="on_attach"), _step("c1", "check")]
    run, calls = _wire(monkeypatch, steps)  # _wait is a no-op; nothing seeds run.steps["l1"]
    done = await R.autorun_attached_run(object(), SimpleNamespace(case_id="case-1"), run, trigger="test")
    assert done == 0
    assert all(c[0] != "done" for c in calls)      # never marked Done
    assert "l1" not in run.steps                     # left To do for a person
    assert all(c[1] != "c1" for c in calls)          # the run stopped; c1 never ran


async def test_autorun_hands_off_when_lookup_result_is_an_error(monkeypatch):
    """A lookup that stored an ``error`` result hands the step off rather than recording
    'evidence attached'."""
    steps = [_step("l1", "lookup", lookup_run="on_demand"), _step("c1", "check")]
    run, calls = _wire(monkeypatch, steps)

    async def _lookup_err(state, case, run_id, step_id, *, actor, context):
        calls.append(("lookup", step_id, actor))
        run.steps[step_id] = _lookup_result_step("error")
        return None

    monkeypatch.setattr(R, "run_lookup_now", _lookup_err)
    done = await R.autorun_attached_run(object(), SimpleNamespace(case_id="case-1"), run, trigger="test")
    assert done == 0
    assert any(c[0] == "lookup" and c[1] == "l1" for c in calls)
    assert all(c[0] != "done" for c in calls)


async def test_autorun_marks_empty_lookup_done_without_claiming_evidence(monkeypatch):
    """A lookup that ran cleanly but matched nothing (``empty``) is a success: the step is
    marked Done, but the note says no evidence was found rather than 'evidence attached'."""
    steps = [_step("l1", "lookup", lookup_run="on_demand")]
    run, calls = _wire(monkeypatch, steps)
    captured: dict = {}

    async def _lookup_empty(state, case, run_id, step_id, *, actor, context):
        calls.append(("lookup", step_id, actor))
        run.steps[step_id] = _lookup_result_step("empty")
        return None

    async def _update(state, case, run_id, step_id, body, *, actor, context, actor_type="human", allows=None):
        captured["note"] = body.note
        run.steps[step_id] = SimpleNamespace(status="done", revision=1, ai_draft=None)
        return None

    monkeypatch.setattr(R, "run_lookup_now", _lookup_empty)
    monkeypatch.setattr(R, "update_step", _update)
    done = await R.autorun_attached_run(object(), SimpleNamespace(case_id="case-1"), run, trigger="test")
    assert done == 1
    assert "no matching evidence" in captured["note"]
    assert "evidence attached" not in captured["note"]


async def test_autorun_marks_partial_lookup_done_with_a_partial_note(monkeypatch):
    """A ``partial`` lookup is usable, but the note must not claim full evidence."""
    steps = [_step("l1", "lookup", lookup_run="on_demand")]
    run, calls = _wire(monkeypatch, steps)
    captured: dict = {}

    async def _lookup_partial(state, case, run_id, step_id, *, actor, context):
        calls.append(("lookup", step_id, actor))
        run.steps[step_id] = _lookup_result_step("partial")
        return None

    async def _update(state, case, run_id, step_id, body, *, actor, context, actor_type="human", allows=None):
        captured["note"] = body.note
        run.steps[step_id] = SimpleNamespace(status="done", revision=1, ai_draft=None)
        return None

    monkeypatch.setattr(R, "run_lookup_now", _lookup_partial)
    monkeypatch.setattr(R, "update_step", _update)
    done = await R.autorun_attached_run(object(), SimpleNamespace(case_id="case-1"), run, trigger="test")
    assert done == 1
    assert "partial evidence attached" in captured["note"]
    assert "lookup executed; evidence attached." not in captured["note"]


async def test_wait_for_background_lookups_excludes_its_own_task():
    """``schedule_autorun`` tracks the autorun run in ``_BACKGROUND``; the wait must not
    wait on the caller's own task (the self-wait that stalled an autorun up to 30s)."""
    finished = {}

    async def _self():
        # This task is itself in _BACKGROUND. Without the exclusion it would wait on
        # itself for the whole timeout; with it, it returns at once.
        await R.wait_for_background_lookups(timeout=10.0)
        finished["ok"] = True

    task = asyncio.ensure_future(_self())
    R._BACKGROUND.add(task)
    task.add_done_callback(R._BACKGROUND.discard)
    # Returns well under the 10s timeout because it excludes itself.
    await asyncio.wait_for(task, timeout=1.0)
    assert finished.get("ok") is True


# --------------------------------------------------------------------------- #
# Round 20 (follow-up): a person-initiated auto-run carries the caller's grants
# (``allows``). A Lookup step whose data tool the caller may not read is handed
# to a person instead of the agent reading data the caller itself cannot (#1/#9).
# The background auto-execute path (``allows=None``) applies no extra gate.
# --------------------------------------------------------------------------- #
def _deny(resource: str, action: str):
    """A grant check that denies exactly ``resource:action`` and allows everything else."""
    return lambda r, a: not (r == resource and a == action)


async def test_autorun_hands_off_lookup_the_caller_may_not_read(monkeypatch):
    # An enrich lookup needs enrichment:read; a caller without it hands the step off.
    steps = [_step("l1", "lookup", lookup_run="on_demand", tool="enrich"), _step("c1", "check")]
    run, calls = _wire(monkeypatch, steps)
    done = await R.autorun_attached_run(
        object(), SimpleNamespace(case_id="case-1"), run, trigger="test",
        allows=_deny("enrichment", "read"))
    assert done == 0
    assert all(c[0] != "lookup" for c in calls)   # the lookup never ran
    assert "l1" not in run.steps                    # left To do for a person
    assert all(c[1] != "c1" for c in calls)         # the run stopped; c1 never ran


async def test_autorun_runs_lookup_the_caller_may_read(monkeypatch):
    # The same enrich lookup runs when the caller holds enrichment:read.
    steps = [_step("l1", "lookup", lookup_run="on_demand", tool="enrich")]
    run, calls = _wire(monkeypatch, steps)
    done = await R.autorun_attached_run(
        object(), SimpleNamespace(case_id="case-1"), run, trigger="test",
        allows=lambda r, a: True)
    assert done == 1
    assert any(c[0] == "lookup" and c[1] == "l1" for c in calls)


async def test_autorun_log_lookup_gated_on_sources_read(monkeypatch):
    # A log_search/log_stats lookup needs sources:read.
    steps = [_step("l1", "lookup", lookup_run="on_demand", tool="log_search")]
    run, calls = _wire(monkeypatch, steps)
    done = await R.autorun_attached_run(
        object(), SimpleNamespace(case_id="case-1"), run, trigger="test",
        allows=_deny("sources", "read"))
    assert done == 0
    assert all(c[0] != "lookup" for c in calls)


async def test_autorun_without_allows_applies_no_extra_gate(monkeypatch):
    # The background path (no caller grants) runs the enrich lookup as before.
    steps = [_step("l1", "lookup", lookup_run="on_demand", tool="enrich")]
    run, calls = _wire(monkeypatch, steps)
    done = await R.autorun_attached_run(object(), SimpleNamespace(case_id="case-1"), run, trigger="test")
    assert done == 1
    assert any(c[0] == "lookup" and c[1] == "l1" for c in calls)


async def test_autorun_threads_allows_into_ai_drafts(monkeypatch):
    # The caller's grant check reaches the AI draft so it redacts evidence the caller
    # may not see; here we assert the exact callable is threaded through.
    steps = [_step("c1", "check")]
    run, calls = _wire(monkeypatch, steps)
    seen: dict = {}
    allow = lambda r, a: True  # noqa: E731

    async def _draft(state, case, run_id, step_id, *, actor, context, dry_run, can_see_cost,
                     actor_type="human", allows=None):
        seen["allows"] = allows
        run.steps[step_id] = SimpleNamespace(status="in_progress", revision=1, ai_draft={"text": "a"})
        return None

    monkeypatch.setattr(R, "draft_step", _draft)
    await R.autorun_attached_run(
        object(), SimpleNamespace(case_id="case-1"), run, trigger="test", allows=allow)
    assert seen["allows"] is allow


async def test_start_person_autorun_returns_at_once_and_reports_running(monkeypatch):
    """The person-initiated route backgrounds the work; a second start is refused."""
    steps = [_step("l1", "lookup", lookup_run="on_demand")]
    run, _calls = _wire(monkeypatch, steps)
    started = asyncio.Event()
    release = asyncio.Event()

    async def _slow(*_a, **_k):
        started.set()
        await release.wait()
        return 0

    monkeypatch.setattr(R, "autorun_attached_run", _slow)
    case = SimpleNamespace(case_id="case-1")
    assert R.start_person_autorun(object(), case, run, allows=None) is True
    # ``_wire`` replaced ``wait_for_background_lookups`` with a no-op stub, so to see
    # the registry clear when the run finishes we wait on the autorun task itself.
    task = R._PERSON_AUTORUN[R._person_autorun_key("case-1", run.run_id)]
    await asyncio.wait_for(started.wait(), timeout=1.0)
    assert R.person_autorun_running("case-1") is True
    assert R.start_person_autorun(object(), case, run, allows=None) is False
    release.set()
    await asyncio.wait_for(asyncio.shield(task), timeout=1.0)
    assert R.person_autorun_running("case-1") is False


# --------------------------------------------------------------------------- #
# Follow-up review fix: the person-initiated route refuses a run it cannot run,
# instead of backgrounding a no-op that clears autorun_running and lets the
# Console announce a run that never happened.
# --------------------------------------------------------------------------- #
def test_autorun_refusal_allows_an_active_run_with_runbooks_on(monkeypatch):
    stack = SimpleNamespace(prefs=SimpleNamespace(runbooks=SimpleNamespace(enabled=True)))
    monkeypatch.setattr(R, "_bind_stack", lambda state: stack)
    assert R.autorun_refusal(object(), SimpleNamespace(status="active", run_id="r1")) is None


def test_autorun_refusal_blocks_a_run_that_is_not_active(monkeypatch):
    stack = SimpleNamespace(prefs=SimpleNamespace(runbooks=SimpleNamespace(enabled=True)))
    monkeypatch.setattr(R, "_bind_stack", lambda state: stack)
    for status in ("completed", "abandoned"):
        refusal = R.autorun_refusal(object(), SimpleNamespace(status=status, run_id="r1"))
        assert refusal is not None and refusal[0] == "runbook_run_not_active"


def test_autorun_refusal_blocks_when_runbooks_are_off(monkeypatch):
    stack = SimpleNamespace(prefs=SimpleNamespace(runbooks=SimpleNamespace(enabled=False)))
    monkeypatch.setattr(R, "_bind_stack", lambda state: stack)
    refusal = R.autorun_refusal(object(), SimpleNamespace(status="active", run_id="r1"))
    assert refusal is not None and refusal[0] == "runbooks_off"
