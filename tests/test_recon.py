import unittest

from dataclasses import fields, asdict
from unittest.mock import patch

from core.exceptions import CoreException

from modules.reconnaissance.models import ReconConfig
from modules.reconnaissance.recon import Reconnaissance
from modules.reconnaissance.exceptions import (
    ReconnaissanceValidationError
)


class ReconConfigTests(unittest.TestCase):

    def test_quick_config(self):
        config = ReconConfig.quick()

        self.assertEqual(
            sum(getattr(config, f.name) for f in fields(config)),
            4
        )

    def test_full_config(self):
        config = ReconConfig.full()

        self.assertTrue(
            all(getattr(config, f.name) for f in fields(config))
        )

    def test_empty_config(self):
        config = ReconConfig(**{
            f.name: False for f in fields(ReconConfig)
        })

        with self.assertRaises(ReconnaissanceValidationError):
            Reconnaissance(config)

    def test_invalid_config_type(self):
        with self.assertRaises(ReconnaissanceValidationError):
            Reconnaissance("quick")

    def test_invalid_boolean_options(self):
        for config in [
            ReconConfig(dns="yes"),
            ReconConfig(ping=1)
        ]:
            with self.subTest(config=config):
                with self.assertRaises(
                    ReconnaissanceValidationError
                ):
                    Reconnaissance(config)


class ReconnaissanceTests(unittest.TestCase):

    def setUp(self):
        self.recon = Reconnaissance()

    def test_hostname_normalization(self):
        hostname, url = self.recon.normalize_target(
            "example.com"
        )

        self.assertEqual(hostname, "example.com")
        self.assertEqual(url, "https://example.com")

    def test_url_normalization(self):
        hostname, url = self.recon.normalize_target(
            "https://example.com/about"
        )

        self.assertEqual(hostname, "example.com")
        self.assertEqual(url, "https://example.com/about")

    def test_invalid_targets(self):
        targets = [
            "",
            "   ",
            "invalid target",
            "ftp://example.com",
            "https://",
            "https://example.com:99999",
            "https://user:password@example.com",
            None,
            123
        ]

        for target in targets:
            with self.subTest(target=target):
                with self.assertRaises(
                    ReconnaissanceValidationError
                ):
                    self.recon.normalize_target(target)

    def test_quick_task_count(self):
        tasks = self.recon.build_tasks(
            "example.com",
            "https://example.com"
        )

        self.assertEqual(len(tasks), 4)

    def test_full_task_count(self):
        recon = Reconnaissance(ReconConfig.full())

        tasks = recon.build_tasks(
            "example.com",
            "https://example.com"
        )

        self.assertEqual(len(tasks), 7)

    def test_custom_task_selection(self):
        config = ReconConfig(
            dns=False,
            whois=False,
            ssl=False,
            http=False,
            port_scan=False,
            ping=True,
            traceroute=False
        )

        recon = Reconnaissance(config)

        tasks = recon.build_tasks(
            "localhost",
            "https://localhost"
        )

        self.assertEqual(list(tasks), ["Ping Utility"])

    def test_successful_task(self):
        result = self.recon.execute_task(
            "Test Module",
            lambda: {"status": "ok"}
        )

        self.assertTrue(result.success)
        self.assertIsNone(result.error)
        self.assertEqual(result.result, {"status": "ok"})
        self.assertGreaterEqual(result.total_time, 0)

    def test_failed_task(self):

        def failing_task():
            raise CoreException("Simulated failure")

        result = self.recon.execute_task(
            "Test Module",
            failing_task
        )

        self.assertFalse(result.success)
        self.assertIsNone(result.result)
        self.assertEqual(result.error, "Simulated failure")

    def test_unexpected_error_propagates(self):

        def broken_task():
            raise RuntimeError("Programming error")

        with self.assertRaises(RuntimeError):
            self.recon.execute_task(
                "Broken Module",
                broken_task
            )

    def test_partial_failure(self):

        def failing_task():
            raise CoreException("Simulated failure")

        tasks = {
            "DNS Lookup": lambda: ["127.0.0.1"],
            "WHOIS Lookup": failing_task,
            "HTTP Header Analyzer": lambda: {"status": 200}
        }

        with patch.object(
            self.recon,
            "build_tasks",
            return_value=tasks
        ), patch.object(
            self.recon,
            "resolve_hostname",
            return_value="127.0.0.1"
        ):
            result = self.recon.analyze("localhost")

        self.assertEqual(result.total_tasks, 3)
        self.assertEqual(result.successful_tasks, 2)
        self.assertEqual(result.failed_tasks, 1)

        self.assertEqual(
            [task.module for task in result.tasks],
            list(tasks)
        )

        self.assertFalse(result.tasks[1].success)

        # Verify nested dataclass conversion.
        data = asdict(result)

        self.assertEqual(len(data["tasks"]), 3)
        self.assertEqual(
            data["tasks"][1]["error"],
            "Simulated failure"
        )


if __name__ == "__main__":
    unittest.main()