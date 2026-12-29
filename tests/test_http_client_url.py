"""Unit tests for base_url validation in AgentClient and AgileClient."""
from __future__ import annotations

import unittest

from sov_qa.http_util import AgentClient, AgileClient


class HttpClientBaseUrlTests(unittest.TestCase):
    def test_rejects_swapped_token_without_echoing_secret(self) -> None:
        secret = "SUPER_SECRET_TOKEN_VALUE_123456"
        with self.assertRaises(ValueError) as ctx_agile:
            AgileClient("http://127.0.0.1:18780", secret)
        self.assertEqual(str(ctx_agile.exception), "invalid_agile_base_url")
        self.assertNotIn(secret, str(ctx_agile.exception))

        with self.assertRaises(ValueError) as ctx_agent:
            AgentClient("http://127.0.0.1:18790", secret)
        self.assertEqual(str(ctx_agent.exception), "invalid_agent_base_url")
        self.assertNotIn(secret, str(ctx_agent.exception))

    def test_rejects_non_http_schemes_and_empty(self) -> None:
        for bad in ("", "ftp://127.0.0.1:18780", "file:///etc/passwd", "127.0.0.1:18780"):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    AgileClient("tok", bad)
                with self.assertRaises(ValueError):
                    AgentClient("tok", bad)

    def test_accepts_http_and_https_and_strips_trailing_slash(self) -> None:
        self.assertEqual(AgileClient("tok", "http://127.0.0.1:18780/").base_url, "http://127.0.0.1:18780")
        self.assertEqual(AgentClient("tok", "https://agent.example.test/").base_url, "https://agent.example.test")
