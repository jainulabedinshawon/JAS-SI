from __future__ import annotations

import threading
import unittest
from types import SimpleNamespace

from jas_si_agent.agent_host_health import AgentHostHealthState
from jas_si_agent.agent_task_worker_supervisor import run_worker_loop
from jas_si_agent.agent_task_verifier_supervisor import run_verifier_loop


class _WorkerSuccess:
    def __init__(self, stop: threading.Event):
        self.stop = stop

    def run_once(self):
        self.stop.set()
        return SimpleNamespace(state="idle")


class _WorkerFailure:
    def __init__(self, stop: threading.Event):
        self.stop = stop

    def run_once(self):
        self.stop.set()
        raise RuntimeError("synthetic database failure")


class _WorkerSuccessThenFailure:
    def __init__(self, stop: threading.Event):
        self.stop = stop
        self.calls = 0

    def run_once(self):
        self.calls += 1
        if self.calls == 1:
            return SimpleNamespace(state="idle")
        self.stop.set()
        raise RuntimeError("synthetic database failure after readiness")


class _VerifierSuccess:
    def __init__(self):
        self.stop = None

    def run_once(self):
        return SimpleNamespace(
            scanned=0, finalized=0, inconclusive=0, lost_finalization_race=0
        )


class _RecollectorSuccess:
    def __init__(self, stop: threading.Event):
        self.stop = stop

    def run_once(self):
        self.stop.set()
        return SimpleNamespace(scanned=0, finalized=0, inconclusive=0, lost_claim=0)


class _RecollectorFailure:
    def __init__(self, stop: threading.Event):
        self.stop = stop

    def run_once(self):
        self.stop.set()
        raise RuntimeError("synthetic evidence recollection failure")


class _RecollectorSuccessThenFailure:
    def __init__(self, stop: threading.Event):
        self.stop = stop
        self.calls = 0

    def run_once(self):
        self.calls += 1
        if self.calls == 1:
            return SimpleNamespace(scanned=0, finalized=0, inconclusive=0, lost_claim=0)
        self.stop.set()
        raise RuntimeError("synthetic evidence recollection failure after readiness")


class AgentTaskSupervisorReadinessTests(unittest.TestCase):
    def test_worker_loop_marks_ready_only_after_successful_iteration(self):
        stop = threading.Event()
        health = AgentHostHealthState()
        self.assertFalse(health.is_ready())

        run_worker_loop(
            _WorkerSuccess(stop),
            stop_event=stop,
            poll_interval_seconds=0.1,
            health_state=health,
        )

        self.assertTrue(health.is_ready())

    def test_worker_loop_failure_does_not_mark_ready(self):
        stop = threading.Event()
        health = AgentHostHealthState()
        run_worker_loop(
            _WorkerFailure(stop),
            stop_event=stop,
            poll_interval_seconds=0.1,
            health_state=health,
        )
        self.assertFalse(health.is_ready())

    def test_worker_loop_failure_revokes_previous_readiness(self):
        stop = threading.Event()
        health = AgentHostHealthState()
        run_worker_loop(
            _WorkerSuccessThenFailure(stop),
            stop_event=stop,
            poll_interval_seconds=0.1,
            health_state=health,
        )
        self.assertFalse(health.is_ready())

    def test_verifier_loop_marks_ready_after_verifier_and_recollector_succeed(self):
        stop = threading.Event()
        health = AgentHostHealthState()
        run_verifier_loop(
            _VerifierSuccess(),
            stop_event=stop,
            poll_interval_seconds=0.1,
            health_state=health,
            evidence_recollector=_RecollectorSuccess(stop),
        )
        self.assertTrue(health.is_ready())

    def test_recollector_failure_does_not_mark_ready_initially(self):
        stop = threading.Event()
        health = AgentHostHealthState()
        run_verifier_loop(
            _VerifierSuccess(),
            stop_event=stop,
            poll_interval_seconds=0.1,
            health_state=health,
            evidence_recollector=_RecollectorFailure(stop),
        )
        self.assertFalse(health.is_ready())

    def test_recollector_failure_revokes_previous_verifier_readiness(self):
        stop = threading.Event()
        health = AgentHostHealthState()
        run_verifier_loop(
            _VerifierSuccess(),
            stop_event=stop,
            poll_interval_seconds=0.1,
            health_state=health,
            evidence_recollector=_RecollectorSuccessThenFailure(stop),
        )
        self.assertFalse(health.is_ready())


if __name__ == "__main__":
    unittest.main()
