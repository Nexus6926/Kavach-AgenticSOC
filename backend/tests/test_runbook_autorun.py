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

from types import SimpleNamespace

from app.engine import runbook_runs as R


def _step(step_id: str, kind: str, *, lookup_run: str | None = None, approval_role: str | None = None):
    lookup = SimpleNamespace(run=lookup_run) if lookup_run is not None else None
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
