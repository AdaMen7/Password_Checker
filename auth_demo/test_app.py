import sqlite3
import tempfile
import unittest
from pathlib import Path

from fastapi.testclient import TestClient

from auth_demo.app import create_app, token_digest


class AuthTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name) / "test.sqlite3"
        self.client = TestClient(create_app(self.path))
        self.addCleanup(self.client.close)
        self.data = {"username": "demo_user", "password": "violet canoe lantern pebble"}

    def register(self):
        self.assertEqual(self.client.post("/register", json=self.data).status_code, 201)

    def login(self):
        result = self.client.post("/login", json=self.data)
        self.assertEqual(result.status_code, 200)
        return result.json()["access_token"]

    def test_registration_stores_argon2id(self):
        self.register()
        with sqlite3.connect(self.path) as db:
            stored = db.execute("SELECT password_hash FROM users").fetchone()[0]
        self.assertTrue(stored.startswith("$argon2id$"))
        self.assertNotEqual(stored, self.data["password"])

    def test_weak_password_rejected(self):
        self.assertEqual(self.client.post("/register", json={
            "username": "demo_user", "password": "password"
        }).status_code, 400)

    def test_duplicate_username(self):
        self.register()
        self.assertEqual(self.client.post("/register", json=self.data).status_code, 409)

    def test_login_and_logout(self):
        self.register()
        token = self.login()
        headers = {"Authorization": "Bearer " + token}
        with sqlite3.connect(self.path) as db:
            stored = db.execute("SELECT token_hash FROM sessions").fetchone()[0]
        self.assertEqual(stored, token_digest(token))
        self.assertNotEqual(stored, token)
        self.assertEqual(self.client.get("/me", headers=headers).json(), {"username": "demo_user"})
        self.assertEqual(self.client.post("/logout", headers=headers).status_code, 204)
        self.assertEqual(self.client.get("/me", headers=headers).status_code, 401)

    def test_wrong_password_and_missing_token(self):
        self.register()
        data = dict(self.data, password="incorrect")
        self.assertEqual(self.client.post("/login", json=data).status_code, 401)
        self.assertEqual(self.client.get("/me").status_code, 401)

    def test_expired_token(self):
        self.register()
        token = self.login()
        with sqlite3.connect(self.path) as db:
            db.execute("UPDATE sessions SET expires_at = 0")
        headers = {"Authorization": "Bearer " + token}
        self.assertEqual(self.client.get("/me", headers=headers).status_code, 401)

    def test_invalid_body_does_not_echo_password(self):
        response = self.client.post("/register", json={"password": "sample secret"})
        self.assertEqual(response.status_code, 422)
        self.assertNotIn("sample secret", response.text)

    def test_throttle(self):
        for _ in range(10):
            self.assertEqual(self.client.post("/login", json=self.data).status_code, 401)
        self.assertEqual(self.client.post("/login", json=self.data).status_code, 429)


if __name__ == "__main__":
    unittest.main()
