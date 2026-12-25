"""Verify the synthetic lab's positive and true-negative controls."""
import unittest

from labs.rek_lab import create_app


class LabControlTests(unittest.TestCase):
    def setUp(self):
        self.app = create_app()
        self.app.config.update(TESTING=True)
        self.client = self.app.test_client()

    def test_reflection_and_error_controls(self):
        self.assertIn(b"<xss>", self.client.get("/vuln/search?q=<xss>").data)
        self.assertIn(b"&lt;xss&gt;", self.client.get("/secure/search?q=<xss>").data)
        self.assertEqual(self.client.get("/vuln/search?q='").status_code, 500)
        self.assertEqual(self.client.get("/secure/search?q='").status_code, 200)

    def test_redirect_and_cors_controls(self):
        vuln = self.client.get("/vuln/redirect?next=https://outside.invalid/")
        secure = self.client.get("/secure/redirect?next=https://outside.invalid/")
        self.assertEqual(vuln.headers["Location"], "https://outside.invalid/")
        self.assertEqual(secure.headers["Location"], "/")
        origin = {"Origin": "https://outside.invalid"}
        self.assertEqual(self.client.get("/vuln/cors", headers=origin).headers.get("Access-Control-Allow-Origin"), "https://outside.invalid")
        self.assertIsNone(self.client.get("/secure/cors", headers=origin).headers.get("Access-Control-Allow-Origin"))

    def test_authorization_controls(self):
        vuln = self.client.get("/vuln/users/2", headers={"X-User-Id": "1"})
        secure = self.client.get("/secure/users/2", headers={"X-User-Id": "1"})
        self.assertEqual(vuln.status_code, 200)
        self.assertEqual(vuln.get_json()["username"], "bob")
        self.assertEqual(secure.status_code, 403)

    def test_secret_and_public_config_controls(self):
        self.assertIn(b"sk_live_synthetic_not_real", self.client.get("/static/app.js").data)
        self.assertNotIn(b"sk_live_", self.client.get("/secure/app.js").data)

    def test_browser_login_contexts_are_isolated(self):
        login = self.client.post("/login", data={"username": "alice", "password": "lab-password"})
        self.assertEqual(login.status_code, 302)
        account = self.client.get("/account")
        self.assertEqual(account.get_json()["username"], "alice")


if __name__ == "__main__":
    unittest.main()
