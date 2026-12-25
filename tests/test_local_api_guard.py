"""Security regression tests for the legacy local API; only the health route is exercised."""
import asyncio
import os
import unittest
from unittest.mock import patch
import httpx
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scanners"))
from rek_api import app, start_api_server

TOKEN = "fictional-test-token-with-at-least-32-chars"

class LocalAPITests(unittest.TestCase):
    def get_health(self, peer="127.0.0.1", host="127.0.0.1", token=None, origin=None):
        async def call():
            transport = httpx.ASGITransport(app=app, client=(peer, 12345))
            headers = {"Host":host}
            if token:
                headers["Authorization"] = "Bearer " + token
            if origin:
                headers["Origin"] = origin
            async with httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1") as client:
                return (await client.get("/health", headers=headers)).status_code
        return asyncio.run(call())
    def test_token_required(self):
        with patch.dict(os.environ, {"REK_LOCAL_API_TOKEN":TOKEN}):
            self.assertEqual(self.get_health(),401)
            self.assertEqual(self.get_health(token="wrong"),401)
            self.assertEqual(self.get_health(token=TOKEN),200)
        with patch.dict(os.environ, {"REK_LOCAL_API_TOKEN":""}):
            self.assertEqual(self.get_health(token=TOKEN),401)
    def test_reject_network_and_browser_clients(self):
        with patch.dict(os.environ, {"REK_LOCAL_API_TOKEN":TOKEN}):
            self.assertEqual(self.get_health(peer="192.0.2.42",token=TOKEN),403)
            self.assertEqual(self.get_health(host="untrusted.invalid",token=TOKEN),403)
            self.assertEqual(self.get_health(origin="https://untrusted.invalid",token=TOKEN),403)
    def test_bind_and_missing_token_fail_closed(self):
        with patch.dict(os.environ, {"REK_LOCAL_API_TOKEN":""}):
            with self.assertRaises(ValueError):
                start_api_server(host="127.0.0.1")
        with patch.dict(os.environ, {"REK_LOCAL_API_TOKEN":TOKEN}):
            with self.assertRaises(ValueError):
                start_api_server(host="0.0.0.0")

if __name__ == "__main__":
    unittest.main()
