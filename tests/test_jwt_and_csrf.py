import os
import time
import unittest
from types import SimpleNamespace
from unittest.mock import patch

import jwt as pyjwt
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi import HTTPException
from fastapi.testclient import TestClient

os.environ.setdefault("RENDER", "1")
os.environ.setdefault("AWS_REGION", "ap-south-1")
os.environ.setdefault("COGNITO_USER_POOL_ID", "ap-south-1_TestPool")
os.environ.setdefault("COGNITO_CLIENT_ID", "test-client-id")
os.environ.setdefault("COGNITO_CLIENT_SECRET", "test-client-secret")
os.environ.setdefault("COGNITO_DOMAIN", "https://example.auth.ap-south-1.amazoncognito.com")
os.environ.setdefault("COGNITO_CALLBACK_URL", "http://localhost:8000/auth/callback")
os.environ.setdefault("APP_SESSION_SECRET", "test-session-secret")

from app.auth.jwt import COGNITO_ISSUER, verify_cognito_access_token
from app.config import COGNITO_CLIENT_ID
from app.main import app
from app.services.session_store import challenge_store, session_store


class JwtAndCsrfTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        cls.public_key = cls.private_key.public_key()
        cls.other_private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)

    def setUp(self):
        session_store.clear()
        challenge_store.clear()
        self.client = TestClient(app, base_url="https://localhost")
        self.active_user = {
            "user_id": "user-csrf-1",
            "tenant_id": "tenant-csrf",
            "email": "csrf@example.com",
            "cognito_username": "cognito-csrf-1",
            "cognito_sub": "sub-csrf-1",
            "role": "ADMIN",
            "status": "ACTIVE",
        }
        self.claims = {
            "sub": "sub-csrf-1",
            "token_use": "access",
            "client_id": COGNITO_CLIENT_ID,
            "exp": int(time.time()) + 3600,
            "iat": int(time.time()),
        }

    def _sign_token(self, overrides: dict | None = None, *, remove: tuple[str, ...] = (), key=None) -> str:
        now = int(time.time())
        payload = {
            "sub": "sub-jwt-1",
            "iss": COGNITO_ISSUER,
            "token_use": "access",
            "client_id": COGNITO_CLIENT_ID,
            "iat": now,
            "exp": now + 3600,
        }
        if overrides:
            payload.update(overrides)
        for k in remove:
            payload.pop(k, None)
        return pyjwt.encode(payload, key or self.private_key, algorithm="RS256", headers={"kid": "test-kid"})

    def test_jwt_validation_checks_signature_issuer_expiry_token_use_and_client_id(self):
        signing_key = SimpleNamespace(key=self.public_key)

        with patch("app.auth.jwt.jwks_client.get_signing_key_from_jwt", return_value=signing_key):
            # Valid access token
            valid_tok = self._sign_token()
            decoded = verify_cognito_access_token(valid_tok)
            self.assertEqual(decoded["sub"], "sub-jwt-1")

            # Invalid signature
            bad_sig = self._sign_token(key=self.other_private_key)
            with self.assertRaises(HTTPException) as ctx:
                verify_cognito_access_token(bad_sig)
            self.assertEqual(ctx.exception.status_code, 401)

            # Wrong issuer
            bad_iss = self._sign_token({"iss": "https://evil.example.com"})
            with self.assertRaises(HTTPException) as ctx:
                verify_cognito_access_token(bad_iss)
            self.assertEqual(ctx.exception.status_code, 401)

            # Expired token
            expired = self._sign_token({"exp": int(time.time()) - 60, "iat": int(time.time()) - 3600})
            with self.assertRaises(HTTPException) as ctx:
                verify_cognito_access_token(expired)
            self.assertEqual(ctx.exception.status_code, 401)

            # Wrong token_use (ID token rejected)
            id_tok = self._sign_token({"token_use": "id"})
            with self.assertRaises(HTTPException) as ctx:
                verify_cognito_access_token(id_tok)
            self.assertEqual(ctx.exception.status_code, 401)

            # Wrong client_id
            bad_client = self._sign_token({"client_id": "other-client"})
            with self.assertRaises(HTTPException) as ctx:
                verify_cognito_access_token(bad_client)
            self.assertEqual(ctx.exception.status_code, 401)

            # Missing required claims
            for required_claim in ("sub", "iat", "exp", "token_use"):
                missing = self._sign_token(remove=(required_claim,))
                with self.assertRaises(HTTPException) as ctx:
                    verify_cognito_access_token(missing)
                self.assertEqual(ctx.exception.status_code, 401)

    def _login_bff(self) -> str:
        auth_result = {
            "AccessToken": "bff-access-token",
            "IdToken": "bff-id-token",
            "RefreshToken": "bff-refresh-token",
            "ExpiresIn": 3600,
        }
        with (
            patch("app.routes.auth.initiate_password_auth", return_value={"AuthenticationResult": auth_result}),
            patch("app.routes.auth.verify_cognito_access_token", return_value=self.claims),
            patch("app.routes.auth.get_user_by_cognito_sub", return_value=dict(self.active_user)),
            patch("app.routes.auth.get_cognito_user_mfa_status", return_value=False),
        ):
            resp = self.client.post(
                "/auth/login/password",
                json={"username": "csrf@example.com", "password": "StrongPassword!123"},
            )
        self.assertEqual(resp.status_code, 200)
        return resp.json()["csrf_token"]

    def test_csrf_missing_invalid_valid_empty_bearer_and_valid_bearer(self):
        csrf_token = self._login_bff()

        with (
            patch("app.auth.dependencies.verify_cognito_access_token", return_value=self.claims),
            patch("app.auth.dependencies.get_user_by_cognito_sub", return_value=dict(self.active_user)),
            patch("app.routes.auth.associate_software_token", return_value={"SecretCode": "JBSWY3DPEHPK3PXP"}),
        ):
            # 1. Missing X-CSRF-Token on cookie-authenticated POST -> 403
            missing = self.client.post("/auth/mfa/setup")
            self.assertEqual(missing.status_code, 403)
            self.assertEqual(missing.json()["detail"], "CSRF validation failed")

            # 2. Invalid X-CSRF-Token -> 403
            invalid = self.client.post("/auth/mfa/setup", headers={"X-CSRF-Token": "wrong-csrf-token"})
            self.assertEqual(invalid.status_code, 403)

            # 3. Empty or malformed Authorization headers must NEVER bypass CSRF or fall back to cookie
            for bad_auth in ("Bearer ", "Bearer", "Basic dXNlcjpwYXNz"):
                bypass_attempt = self.client.post("/auth/mfa/setup", headers={"Authorization": bad_auth})
                self.assertEqual(bypass_attempt.status_code, 403)

            # Even on GET, malformed Authorization header must NOT silently fall back to cookie
            bad_get = self.client.get("/users/me", headers={"Authorization": "Bearer "})
            self.assertEqual(bad_get.status_code, 401)

            # 4. Valid X-CSRF-Token -> 200
            valid_cookie = self.client.post("/auth/mfa/setup", headers={"X-CSRF-Token": csrf_token})
            self.assertEqual(valid_cookie.status_code, 200)

            # 5. Valid Bearer request succeeds without X-CSRF-Token
            valid_bearer = self.client.post("/auth/mfa/setup", headers={"Authorization": "Bearer valid-jwt"})
            self.assertEqual(valid_bearer.status_code, 200)

        # 6. Invalid Bearer token with active cookie must fail 401 (no fallback to cookie)
        with patch(
            "app.auth.dependencies.verify_cognito_access_token",
            side_effect=HTTPException(status_code=401, detail="Invalid or expired Cognito token"),
        ):
            bad_bearer = self.client.post("/auth/mfa/setup", headers={"Authorization": "Bearer tampered-jwt"})
            self.assertEqual(bad_bearer.status_code, 401)


if __name__ == "__main__":
    unittest.main()
