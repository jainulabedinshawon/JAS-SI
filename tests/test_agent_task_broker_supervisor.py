from __future__ import annotations

import os
import unittest
from unittest.mock import Mock, patch
from uuid import uuid4

from jas_si_agent import agent_task_verifier_supervisor as verifier_host
from jas_si_agent import agent_task_worker_supervisor as worker_host


class BrokerSupervisorModeTests(unittest.TestCase):
    def _worker_env(self, **extra):
        values = {
            "JAS_SI_AGENT_WORKER_DSN": "postgresql://worker.invalid/db?sslmode=verify-full",
            "JAS_SI_AGENT_WORKER_ID": str(uuid4()),
            "JAS_SI_AGENT_HEALTH_PORT": "8000",
        }
        values.update(extra)
        return values

    def _verifier_env(self, **extra):
        values = {
            "JAS_SI_AGENT_VERIFIER_DSN": "postgresql://verifier.invalid/db?sslmode=verify-full",
            "JAS_SI_AGENT_HEALTH_PORT": "8000",
            "JAS_SI_AGENT_VERIFIER_COLLECTOR_ID": "test-verifier",
        }
        values.update(extra)
        return values

    def _common_worker_patches(self):
        return (
            patch.object(worker_host, "verify_agent_host_database_access"),
            patch.object(worker_host, "AgentHostHealthServer"),
            patch.object(worker_host, "AgentHostHealthState"),
            patch.object(worker_host, "run_worker_loop"),
            patch("jas_si_agent.agent_task_worker_supervisor.signal.signal"),
        )

    def _common_verifier_patches(self):
        return (
            patch.object(verifier_host, "verify_agent_host_database_access"),
            patch.object(verifier_host, "AgentHostHealthServer"),
            patch.object(verifier_host, "AgentHostHealthState"),
            patch.object(verifier_host, "run_verifier_loop"),
            patch("jas_si_agent.agent_task_verifier_supervisor.signal.signal"),
        )

    def test_worker_broker_mode_uses_mtls_client_and_closes_it(self):
        client = Mock()
        worker = Mock()
        with patch.dict(os.environ, self._worker_env(
            JAS_SI_GITHUB_CAPABILITY_BROKER_ENABLED="true"
        ), clear=True):
            with patch.object(worker_host.GitHubCapabilityBrokerClient, "from_env", return_value=client) as from_env:
                with patch.object(worker_host, "build_broker_github_repository_worker", return_value=worker) as build:
                    with patch.object(worker_host, "build_github_repository_worker") as public_build:
                        with self._common_worker_patches()[0], self._common_worker_patches()[1], self._common_worker_patches()[2], self._common_worker_patches()[3], self._common_worker_patches()[4]:
                            worker_host.main()
        from_env.assert_called_once_with()
        self.assertIs(build.call_args.kwargs["broker_client"], client)
        public_build.assert_not_called()
        client.close.assert_called_once_with()

    def test_worker_defaults_to_public_only_without_loading_broker(self):
        worker = Mock()
        with patch.dict(os.environ, self._worker_env(), clear=True):
            with patch.object(worker_host.GitHubCapabilityBrokerClient, "from_env") as from_env:
                with patch.object(worker_host, "build_github_repository_worker", return_value=worker) as build:
                    with self._common_worker_patches()[0], self._common_worker_patches()[1], self._common_worker_patches()[2], self._common_worker_patches()[3], self._common_worker_patches()[4]:
                        worker_host.main()
        from_env.assert_not_called()
        self.assertEqual(build.call_args.kwargs["credential_provider"].__class__.__name__, "_PublicRepositoryOnlyProvider")

    def test_worker_rejects_unknown_broker_flag(self):
        with patch.dict(os.environ, self._worker_env(
            JAS_SI_GITHUB_CAPABILITY_BROKER_ENABLED="yes"
        ), clear=True):
            with patch.object(worker_host, "verify_agent_host_database_access"):
                with self.assertRaises(SystemExit):
                    worker_host.main()

    def test_verifier_broker_mode_uses_claim_bound_builder_and_closes_client(self):
        client = Mock()
        verifier = Mock()
        with patch.dict(os.environ, self._verifier_env(
            JAS_SI_GITHUB_CAPABILITY_BROKER_ENABLED="true"
        ), clear=True):
            with patch.object(verifier_host.GitHubCapabilityBrokerClient, "from_env", return_value=client) as from_env:
                with patch.object(verifier_host, "build_broker_github_repository_verifier", return_value=verifier) as build:
                    with patch.object(verifier_host, "build_github_repository_verifier") as public_build:
                        with self._common_verifier_patches()[0], self._common_verifier_patches()[1], self._common_verifier_patches()[2], self._common_verifier_patches()[3], self._common_verifier_patches()[4]:
                            verifier_host.main()
        from_env.assert_called_once_with()
        self.assertIs(build.call_args.kwargs["broker_client"], client)
        public_build.assert_not_called()
        client.close.assert_called_once_with()

    def test_verifier_defaults_to_public_only_without_loading_broker(self):
        verifier = Mock()
        with patch.dict(os.environ, self._verifier_env(), clear=True):
            with patch.object(verifier_host.GitHubCapabilityBrokerClient, "from_env") as from_env:
                with patch.object(verifier_host, "build_github_repository_verifier", return_value=verifier) as build:
                    with self._common_verifier_patches()[0], self._common_verifier_patches()[1], self._common_verifier_patches()[2], self._common_verifier_patches()[3], self._common_verifier_patches()[4]:
                        verifier_host.main()
        from_env.assert_not_called()
        self.assertEqual(build.call_args.kwargs["credential_provider"].__class__.__name__, "_PublicRepositoryOnlyProvider")

    def test_verifier_rejects_unknown_broker_flag(self):
        with patch.dict(os.environ, self._verifier_env(
            JAS_SI_GITHUB_CAPABILITY_BROKER_ENABLED="yes"
        ), clear=True):
            with patch.object(verifier_host, "verify_agent_host_database_access"):
                with self.assertRaises(SystemExit):
                    verifier_host.main()


if __name__ == "__main__":
    unittest.main()
