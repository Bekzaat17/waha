import json
import os
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "gateway"))
storage = tempfile.TemporaryDirectory()
A, B = "https://a.example.test", "https://b.example.test"
KEYS = {A: "one" * 12, B: "two" * 12}
PHONE = "77000000000"
AUTH = {"X-Api-Key": "one" * 12}
HOOK = {"X-Webhook-Secret": "webhook" * 12}
with patch.dict(
    os.environ,
    WAHA_EXPECTED_PHONE=PHONE,
    WAHA_API_KEY="synthetic" * 5,
    GATEWAY_DATA=storage.name,
    GATEWAY_DOMAIN_KEYS=json.dumps(KEYS),
    GATEWAY_API_KEY="master" * 12,
    GATEWAY_WEBHOOK_SECRET="webhook" * 12,
    GATEWAY_LOGIN_TOKEN="secret" * 12,
):
    import main


class GatewayTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name)
        main.routes = main.Routes(self.path, KEYS)
        main.LID_DIR = self.path
        self.client = TestClient(main.app, base_url="https://gateway.test")
        self.addCleanup(self.client.close)
        self.assertEqual(self.register(A).status_code, 200)

    def register(self, domain, key="one" * 12):
        return self.client.post(
            "/register",
            json={"phone": "8 (700) 000-00-00", "domain": domain},
            headers={"X-Api-Key": key},
        )

    def send(self, headers=HOOK, session="default", **changes):
        msg = {
            "from": PHONE + "@c.us",
            "fromMe": False,
            "id": "m1",
            "timestamp": int(time.time()) - 5,
            "body": " СтОп ",
            **changes,
        }
        return self.client.post(
            "/webhook",
            headers=headers,
            json={
                "event": "message",
                "session": session,
                "me": {"id": PHONE + "@c.us"},
                "payload": msg,
            },
        )

    def test_isolation(self):
        self.assertEqual(self.register(A).status_code, 200)
        self.assertEqual(self.register(B).status_code, 403)
        self.assertEqual(self.register(B, "two" * 12).status_code, 409)
        self.assertEqual(self.register(A + "@bad.test").status_code, 403)
        self.assertEqual(self.client.get("/list", headers=AUTH).status_code, 403)
        self.assertEqual(
            self.client.delete("/remove/" + PHONE, headers=AUTH).status_code, 422
        )
        self.client.delete(
            "/remove/" + PHONE, params={"domain": B}, headers={"X-Api-Key": "two" * 12}
        )
        self.assertEqual(main.routes.all(), {PHONE: A})

    def test_filter(self):
        self.assertEqual(self.send(headers={}).status_code, 403)
        for extra in [
            {"body": "Привет"},
            {"fromMe": True},
            {"session": "other"},
            {"from": "status@broadcast"},
            {"from": PHONE + "@lid"},
            {"from": "77000000001@c.us"},
            {"from": "123456@g.us", "participant": PHONE + "@c.us"},
            {"_data": {"key": {"remoteJidAlt": "77000000001@s.whatsapp.net"}}},
            {"_data": 123},
            {"timestamp": "invalid"},
        ]:
            self.assertEqual(self.send(**extra).json()["status"], "ignored")
        self.assertEqual(main.routes.counts(), (1, 0))

    @patch("routes.requests.post")
    def test_restart_and_delivery(self, post):
        self.assertEqual(
            self.send(
                **{
                    "from": "123456@lid",
                    "_data": {
                        "key": {"remoteJidAlt": PHONE + "@s.whatsapp.net"},
                        "private": "not forwarded",
                    },
                }
            ).json()["status"],
            "ok",
        )
        self.assertEqual(self.send().json()["status"], "ignored")
        main.routes = main.Routes(self.path, KEYS)
        response = post.return_value.__enter__.return_value
        response.status_code = 302
        main.routes.deliver()
        self.assertEqual(main.routes.counts(), (1, 1))
        self.assertFalse(post.call_args.kwargs["allow_redirects"])
        self.assertEqual(
            post.call_args.kwargs["json"],
            {
                "event": "message",
                "payload": {"from": PHONE + "@c.us", "fromMe": False, "body": "stop"},
            },
        )
        self.assertEqual(
            self.send(id="m2", body="старт", timestamp=int(time.time())).json()[
                "status"
            ],
            "ok",
        )
        self.assertEqual(self.send().json()["status"], "ignored")
        response.status_code = 200
        response.raw.read.return_value = b'{"status":"ok"}'
        main.routes.deliver()
        self.assertEqual(post.call_args.kwargs["json"]["payload"]["body"], "start")
        self.assertEqual(main.routes.counts(), (1, 0))

    def test_opt_out_wins_tie_and_removal_cancels_pending(self):
        stamp = int(time.time())
        main.routes.enqueue(PHONE, "start", "1", stamp)
        self.assertTrue(main.routes.enqueue(PHONE, "stop", "2", stamp))
        self.assertFalse(main.routes.enqueue(PHONE, "start", "3", stamp))
        self.client.delete("/remove/" + PHONE, params={"domain": A}, headers=AUTH)
        self.assertFalse(main.routes.deliver())

    def test_import_once(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)
            (path / "routes.json").write_text(json.dumps({PHONE: A}))
            db = main.Routes(path, KEYS)
            self.assertEqual(db.all(), {PHONE: A})
            db.remove(PHONE, A)
            self.assertEqual(main.Routes(path, KEYS).all(), {})

    def test_qr_access(self):
        self.assertEqual(self.client.get("/login/qr.png").status_code, 403)
        self.assertEqual(self.client.get("/login?token=secret").status_code, 403)
        response = self.client.post(
            "/login", data={"token": "secret" * 12}, follow_redirects=False
        )
        self.assertEqual(response.headers["location"], "/login")
        self.assertIn("HttpOnly", response.headers["set-cookie"])
        self.assertIn("no-store", response.headers["cache-control"])

    def test_consent_survives_route_recreation(self):
        db = main.routes
        db.enqueue(PHONE, "stop", "m4", 1200)
        db.remove(PHONE, A)
        db.register(PHONE, A)
        self.assertFalse(db.enqueue(PHONE, "start", "old", 1199))
        self.assertEqual(db.reserve_send(A, PHONE, "1", "x"), "blocked")
        self.assertEqual(db.reserve_send(B, PHONE, "2", "x"), "blocked")

    @patch("main.WAHA_API_KEY", "test")
    @patch("main.waha_request")
    def test_no_repeat_after_timeout(self, http):
        import requests

        info = Mock()
        info.json.return_value = {"status": "WORKING", "me": {"id": PHONE + "@c.us"}}
        http.side_effect = [info, requests.Timeout(), info]
        data = dict(
            phone=PHONE,
            domain=A,
            operation="00000000-0000-4000-8000-000000000001",
            text="Тест",
        )
        self.assertEqual(
            self.client.post("/send", json=data, headers=AUTH).status_code, 502
        )
        self.assertEqual(
            self.client.post("/send", json=data, headers=AUTH).status_code, 409
        )
        self.assertEqual(
            [c.args[0] for c in http.call_args_list], ["GET", "POST", "GET"]
        )

    @patch("main.WAHA_API_KEY", "test")
    @patch("main.waha_request")
    def test_wrong_owner(self, http):
        http.return_value.json.return_value = {
            "status": "WORKING",
            "me": {"id": "77000000001@c.us"},
        }
        response = self.client.post(
            "/send",
            json=dict(
                phone=PHONE,
                domain=A,
                text="test",
                operation="00000000-0000-4000-8000-000000000002",
            ),
            headers=AUTH,
        )
        self.assertEqual(response.status_code, 503)
        self.assertEqual(http.call_args.args[0], "GET")

    def test_parallel_domains(self):
        from concurrent.futures import ThreadPoolExecutor
        from threading import Barrier

        db = main.routes
        other = "77000000001"
        db.register(other, B)
        db.enqueue(PHONE, "stop", "1", 1)
        db.enqueue(other, "stop", "2", 1)
        barrier = Barrier(2)
        with patch("routes.requests.post") as post:

            def send(*args, **kwargs):
                barrier.wait(3)
                return post.return_value

            post.side_effect = send
            with ThreadPoolExecutor(max_workers=2) as pool:
                self.assertEqual(
                    list(pool.map(lambda _: db.deliver(), range(2))), [True, True]
                )
            self.assertEqual(len(set(c.args[0] for c in post.call_args_list)), 2)
