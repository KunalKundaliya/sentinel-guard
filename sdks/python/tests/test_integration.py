import json
import subprocess
import sys
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

SDK_ROOT = Path(__file__).resolve().parents[1]
REPO_ROOT = SDK_ROOT.parent.parent
sys.path.insert(0, str(SDK_ROOT))

from shadowwatch import ShadowWatchClient, ShadowWatchError


class _FlakyHandler(BaseHTTPRequestHandler):
    attempts = 0

    def do_POST(self) -> None:
        if self.path == "/slow":
            time.sleep(0.8)
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b'{"success":true}')
            return

        _FlakyHandler.attempts += 1
        if _FlakyHandler.attempts < 3:
            self.send_response(503)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(b'{"success":false,"error":{"code":"UNAVAILABLE","message":"Busy"}}')
            return

        self.send_response(201)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(json.dumps({"success": True, "accepted": 1, "attempts": _FlakyHandler.attempts}).encode())

    def log_message(self, format: str, *args) -> None:
        return


class ShadowWatchPythonSdkIntegrationTest(unittest.TestCase):
    sw_proc = None
    mock_server = None

    @classmethod
    def setUpClass(cls) -> None:
        cls.sw_proc = subprocess.Popen(
            ["php", "-S", "127.0.0.1:8095", "-t", str(REPO_ROOT / "public"), str(REPO_ROOT / "public" / "index.php")],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        cls.mock_server = HTTPServer(("127.0.0.1", 8096), _FlakyHandler)
        threading.Thread(target=cls.mock_server.serve_forever, daemon=True).start()
        time.sleep(0.7)

    @classmethod
    def tearDownClass(cls) -> None:
        if cls.sw_proc:
            cls.sw_proc.terminate()
            cls.sw_proc.wait(timeout=5)
        if cls.mock_server:
            cls.mock_server.shutdown()
            cls.mock_server.server_close()

    def test_track_single_event_live(self) -> None:
        client = ShadowWatchClient(
            base_url="http://127.0.0.1:8095",
            app_id="storefront_prod",
            api_key="sw_live_demo_storefront_key_001",
            hmac_secret="sw_secret_demo_hmac_signing_key_9f8e7d6c5b4a",
            timeout=3.0,
        )
        res = client.track("user.login", "py_sdk_user", {"method": "sso"}, ip_address="192.0.2.61")
        self.assertTrue(res["success"])
        self.assertEqual(res["accepted"], 1)

    def test_track_batch_live(self) -> None:
        client = ShadowWatchClient(
            base_url="http://127.0.0.1:8095",
            app_id="storefront_prod",
            api_key="sw_live_demo_storefront_key_001",
            hmac_secret="sw_secret_demo_hmac_signing_key_9f8e7d6c5b4a",
        )
        res = client.track_batch([
            {"event_type": "password.change", "user_id": "py_sdk_user", "ip_address": "192.0.2.61"},
            {"event_type": "user.logout", "user_id": "py_sdk_user", "ip_address": "192.0.2.61"},
        ])
        self.assertTrue(res["success"])
        self.assertEqual(res["accepted"], 2)

    def test_invalid_api_key_raises_error(self) -> None:
        client = ShadowWatchClient("http://127.0.0.1:8095", "storefront_prod", "bad_key", "bad_sec", max_retries=0)
        with self.assertRaises(ShadowWatchError) as ctx:
            client.track("user.login", "u1", {})
        self.assertEqual(ctx.exception.status_code, 401)
        self.assertEqual(ctx.exception.error_code, "INVALID_API_KEY")

    def test_fail_silent_mode(self) -> None:
        client = ShadowWatchClient("http://127.0.0.1:8095", "storefront_prod", "bad_key", "bad_sec", max_retries=0, fail_silent=True)
        res = client.track("user.login", "u1", {})
        self.assertFalse(res["success"])

    def test_exponential_backoff_retry(self) -> None:
        _FlakyHandler.attempts = 0
        client = ShadowWatchClient("http://127.0.0.1:8096", "storefront_prod", "k", "s", max_retries=3, base_backoff=0.04)
        res = client.track("user.login", "u_retry", {})
        self.assertTrue(res["success"])
        self.assertEqual(res["attempts"], 3)

    def test_timeout_error(self) -> None:
        client = ShadowWatchClient("http://127.0.0.1:8096/slow", "storefront_prod", "k", "s", timeout=0.2, max_retries=0)
        with self.assertRaises(ShadowWatchError) as ctx:
            client.track("user.login", "u_timeout", {})
        self.assertEqual(ctx.exception.error_code, "TRANSPORT_ERROR")


if __name__ == "__main__":
    unittest.main(verbosity=2)
