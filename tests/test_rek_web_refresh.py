"""Offline regressions for authenticated console page reloads."""
import unittest

from rek_agent import web


class ConsoleRefreshTests(unittest.TestCase):
    def setUp(self):
        self.defaults = dict(web._DEFAULTS)
        self.testing = web.app.config.get("TESTING")
        web._DEFAULTS["token"] = "test-console-refresh-token"
        web.app.config["TESTING"] = True
        self.client = web.app.test_client()
        self.base = "http://127.0.0.1:5050"

    def tearDown(self):
        web._DEFAULTS.clear()
        web._DEFAULTS.update(self.defaults)
        web.app.config["TESTING"] = self.testing

    def open_page(self):
        return self.client.get("/", base_url=self.base,
                               query_string={"token": web._DEFAULTS["token"]})

    def test_authenticated_page_reloads_without_url_token(self):
        self.assertEqual(self.client.get("/", base_url=self.base).status_code, 403)
        response = self.open_page()
        self.assertEqual(response.status_code, 200)
        cookie = response.headers["Set-Cookie"]
        for option in ("rek_console_page_5050=", "HttpOnly", "SameSite=Strict", "Path=/"):
            self.assertIn(option, cookie)
        self.assertNotIn("Expires=", cookie)
        self.assertNotIn("Secure", cookie)
        self.assertEqual(response.headers["Cache-Control"], "no-store")
        self.assertEqual(response.headers["Referrer-Policy"], "no-referrer")
        for method in ("get", "head"):
            self.assertEqual(getattr(self.client, method)("/", base_url=self.base).status_code, 200)
        html = self.client.get("/", base_url=self.base).get_data(as_text=True)
        self.assertIn('name="rek-console-token" content="test-console-refresh-token"', html)

    def test_page_cookie_does_not_authorize_api_requests(self):
        self.open_page()
        # An unknown route avoids calling any application operation. A valid
        # explicit token passes the guard and reaches Flask's 404 handling.
        for method in ("get", "post", "delete"):
            call = getattr(self.client, method)
            self.assertEqual(call("/api/auth-fixture", base_url=self.base).status_code, 403)
            self.assertEqual(call("/api/auth-fixture", base_url=self.base,
                                  headers={"X-REK-Token": web._DEFAULTS["token"]}).status_code, 404)

    def test_invalid_explicit_token_and_rotated_cookie_are_rejected(self):
        self.open_page()
        self.assertEqual(self.client.get("/?token=incorrect", base_url=self.base).status_code, 403)
        web._DEFAULTS["token"] = "replacement-console-token"
        self.assertEqual(self.client.get("/", base_url=self.base).status_code, 403)
        self.assertEqual(self.open_page().status_code, 200)
        self.assertEqual(self.client.get("/", base_url=self.base).status_code, 200)

    def test_cookie_keeps_host_peer_and_port_constraints(self):
        self.open_page()
        self.assertEqual(self.client.get("/", base_url="http://127.0.0.1:5051").status_code, 403)
        self.assertEqual(self.client.get("/", base_url="http://untrusted.invalid:5050").status_code, 403)
        self.assertEqual(self.client.get("/", base_url=self.base,
                                        environ_overrides={"REMOTE_ADDR": "192.0.2.1"}).status_code, 403)
        self.assertEqual(self.client.get("/", base_url=self.base,
                                        headers={"Origin": "https://untrusted.invalid"}).status_code, 403)

    def test_https_cookie_and_escaped_bootstrap(self):
        self.base = "https://localhost:5050"
        web._DEFAULTS["token"] = 'fixture"<>&'
        response = self.open_page()
        self.assertEqual(response.status_code, 200)
        self.assertIn("Secure", response.headers["Set-Cookie"])
        self.assertIn('content="fixture&quot;&lt;&gt;&amp;"', response.get_data(as_text=True))
        self.assertEqual(self.client.get("/", base_url=self.base).status_code, 200)


if __name__ == "__main__":
    unittest.main()
