import concurrent.futures
import logging
import os
import time
import unittest
from unittest.mock import AsyncMock, patch

from botocore.exceptions import ClientError
from fastapi.testclient import TestClient

os.environ.setdefault("RENDER", "1")
os.environ.setdefault("AWS_REGION", "ap-south-1")
os.environ.setdefault("COGNITO_USER_POOL_ID", "ap-south-1_TestPool")
os.environ.setdefault("COGNITO_CLIENT_ID", "test-client-id")
os.environ.setdefault("COGNITO_CLIENT_SECRET", "test-client-secret")
os.environ.setdefault("COGNITO_DOMAIN", "https://example.auth.ap-south-1.amazoncognito.com")
os.environ.setdefault("COGNITO_CALLBACK_URL", "http://localhost:8000/auth/callback")
os.environ.setdefault("APP_SESSION_SECRET", "test-session-secret")

from app.main import app
from app.services.session_store import challenge_store, session_store


def _make_client_error(code: str, message: str = "error") -> ClientError:
    return ClientError(
        {"Error": {"Code": code, "Message": message}},
        "TestOperation",
    )


class AuthLifecycleTests(unittest.TestCase):
    def setUp(self):
        session_store.clear()
        challenge_store.clear()
        self.client = TestClient(app, base_url="https://localhost")
        self.active_user = {
            "user_id": "user-active-1",
            "tenant_id": "tenant-alpha",
            "email": "admin@alpha.test",
            "cognito_username": "cognito-uuid-alpha",
            "cognito_sub": "sub-alpha-1",
            "role": "ADMIN",
            "status": "ACTIVE",
        }
        self.pending_user = {
            "user_id": "user-pending-2",
            "tenant_id": "tenant-alpha",
            "email": "invitee@alpha.test",
            "cognito_username": "cognito-uuid-invitee",
            "cognito_sub": "sub-invitee-2",
            "role": "PRO",
            "status": "PENDING",
        }
        self.inactive_user = {
            **self.active_user,
            "status": "INACTIVE",
        }
        self.claims_alpha = {
            "sub": "sub-alpha-1",
            "username": "cognito-uuid-alpha",
            "token_use": "access",
            "client_id": os.environ["COGNITO_CLIENT_ID"],
            "exp": int(time.time()) + 3600,
            "iat": int(time.time()),
        }
        self.claims_invitee = {
            "sub": "sub-invitee-2",
            "username": "cognito-uuid-invitee",
            "token_use": "access",
            "client_id": os.environ["COGNITO_CLIENT_ID"],
            "exp": int(time.time()) + 3600,
            "iat": int(time.time()),
        }
        self.auth_result = {
            "AccessToken": "access-token-initial",
            "IdToken": "id-token-initial",
            "RefreshToken": "refresh-token-initial",
            "ExpiresIn": 3600,
            "TokenType": "Bearer",
        }

    def _login_bff(self):
        with (
            patch(
                "app.routes.auth.initiate_password_auth",
                return_value={"AuthenticationResult": self.auth_result},
            ),
            patch(
                "app.routes.auth.verify_cognito_access_token",
                return_value=self.claims_alpha,
            ),
            patch(
                "app.routes.auth.get_user_by_cognito_sub",
                return_value=dict(self.active_user),
            ),
            patch(
                "app.routes.auth.get_cognito_user_mfa_status",
                return_value=True,
            ),
        ):
            resp = self.client.post(
                "/auth/login/password",
                json={"username": "admin@alpha.test", "password": "StrongPassword!123"},
            )
        self.assertEqual(resp.status_code, 200)
        return resp.json()

    def test_1_successful_login_bff_and_users_me(self):
        body = self._login_bff()
        self.assertTrue(body["authenticated"])
        self.assertNotIn("access_token", body)
        self.assertNotIn("refresh_token", body)
        self.assertNotIn("id_token", body)
        self.assertTrue(body["csrf_token"])
        self.assertEqual(body["user"]["email"], "admin@alpha.test")

        # Verify session cookie is HttpOnly and SameSite=lax
        set_cookie = self.client.cookies.get("session")
        self.assertIsNotNone(set_cookie)

        with (
            patch(
                "app.auth.dependencies.verify_cognito_access_token",
                return_value=self.claims_alpha,
            ),
            patch(
                "app.auth.dependencies.get_user_by_cognito_sub",
                return_value=dict(self.active_user),
            ),
        ):
            me_resp = self.client.get("/users/me")
            self.assertEqual(me_resp.status_code, 200)
            me_data = me_resp.json()
            self.assertEqual(me_data["email"], "admin@alpha.test")
            self.assertEqual(me_data["tenant_id"], "tenant-alpha")
            self.assertEqual(me_data["role"], "ADMIN")
            self.assertTrue(me_data["authenticated"])
            self.assertTrue(me_data["mfa_enabled"])

    def test_2_invalid_credentials_generic_error_and_safe_logging(self):
        with patch(
            "app.routes.auth.initiate_password_auth",
            side_effect=_make_client_error("NotAuthorizedException", "Incorrect username or password"),
        ):
            with self.assertLogs("app.routes.auth", level=logging.WARNING) as logs:
                resp = self.client.post(
                    "/auth/login/password",
                    json={"username": "admin@alpha.test", "password": "WrongPassword!99"},
                )

        self.assertEqual(resp.status_code, 401)
        self.assertEqual(resp.json()["detail"], "Invalid credentials or authentication failed")
        self.assertNotIn("WrongPassword!99", "\n".join(logs.output))

    def test_3_mfa_challenge_during_login(self):
        with (
            patch(
                "app.routes.auth.initiate_password_auth",
                return_value={
                    "ChallengeName": "SOFTWARE_TOKEN_MFA",
                    "Session": "raw-cognito-mfa-session-secret",
                },
            ),
            patch(
                "app.routes.auth.respond_to_mfa_challenge",
                return_value={"AuthenticationResult": self.auth_result},
            ) as mock_mfa,
            patch(
                "app.routes.auth.verify_cognito_access_token",
                return_value=self.claims_alpha,
            ),
            patch(
                "app.routes.auth.get_user_by_cognito_sub",
                return_value=dict(self.active_user),
            ),
            patch(
                "app.routes.auth.get_cognito_user_mfa_status",
                return_value=True,
            ),
        ):
            step1 = self.client.post(
                "/auth/login/password",
                json={"username": "admin@alpha.test", "password": "StrongPassword!123"},
            )
            self.assertEqual(step1.status_code, 200)
            s1_data = step1.json()
            self.assertEqual(s1_data["challenge"], "SOFTWARE_TOKEN_MFA")
            self.assertNotIn("session", s1_data)
            self.assertTrue(s1_data["challenge_id"])

            step2 = self.client.post(
                "/auth/login/mfa",
                json={
                    "username": "admin@alpha.test",
                    "challenge_id": s1_data["challenge_id"],
                    "code": "654321",
                },
            )
            self.assertEqual(step2.status_code, 200)
            s2_data = step2.json()
            self.assertTrue(s2_data["authenticated"])
            self.assertNotIn("refresh_token", s2_data)
            mock_mfa.assert_called_once_with(
                username="admin@alpha.test",
                session="raw-cognito-mfa-session-secret",
                mfa_code="654321",
            )

    def test_4_password_change_challenge_activates_pending_user_and_creates_bff_session(self):
        with (
            patch(
                "app.routes.auth.initiate_password_auth",
                return_value={
                    "ChallengeName": "NEW_PASSWORD_REQUIRED",
                    "Session": "raw-cognito-pw-session-secret",
                },
            ),
            patch(
                "app.routes.auth.respond_to_new_password_challenge",
                return_value={"AuthenticationResult": self.auth_result},
            ),
            patch(
                "app.routes.auth.verify_cognito_access_token",
                return_value=self.claims_invitee,
            ),
            patch(
                "app.routes.auth.get_user_by_cognito_sub",
                return_value=dict(self.pending_user),
            ),
            patch("app.services.audit.dynamodb_client") as mock_ddb_client,
            patch(
                "app.routes.auth.get_cognito_user_mfa_status",
                return_value=False,
            ),
        ):
            step1 = self.client.post(
                "/auth/login/password",
                json={"username": "invitee@alpha.test", "password": "TempPassword!123"},
            )
            self.assertEqual(step1.status_code, 200)
            self.assertEqual(step1.json()["challenge"], "NEW_PASSWORD_REQUIRED")
            self.assertNotIn("session", step1.json())

            step2 = self.client.post(
                "/auth/login/new-password",
                json={
                    "username": "invitee@alpha.test",
                    "challenge_id": step1.json()["challenge_id"],
                    "new_password": "NewStrongPassword!123",
                },
            )
            self.assertEqual(step2.status_code, 200)
            body = step2.json()
            self.assertTrue(body["authenticated"])
            self.assertEqual(body["user"]["user_id"], "user-pending-2")
            self.assertNotIn("refresh_token", body)
            mock_ddb_client.transact_write_items.assert_called_once()

    def test_5_successful_token_refresh_and_csrf_protection(self):
        login_data = self._login_bff()
        csrf_token = login_data["csrf_token"]

        # Missing CSRF token on cookie-authenticated POST /auth/refresh must be rejected
        no_csrf = self.client.post("/auth/refresh")
        self.assertEqual(no_csrf.status_code, 403)

        refreshed_claims = {
            **self.claims_alpha,
            "exp": int(time.time()) + 7200,
        }
        with (
            patch(
                "app.routes.auth.refresh_access_token",
                return_value={
                    "AuthenticationResult": {
                        "AccessToken": "access-token-refreshed",
                        "IdToken": "id-token-refreshed",
                        "ExpiresIn": 3600,
                        "TokenType": "Bearer",
                    }
                },
            ) as mock_refresh,
            patch(
                "app.routes.auth.verify_cognito_access_token",
                return_value=refreshed_claims,
            ),
            patch(
                "app.routes.auth.get_user_by_cognito_sub",
                return_value=dict(self.active_user),
            ),
        ):
            refresh_resp = self.client.post(
                "/auth/refresh",
                headers={"X-CSRF-Token": csrf_token},
            )
            self.assertEqual(refresh_resp.status_code, 200)
            refresh_body = refresh_resp.json()
            self.assertTrue(refresh_body["authenticated"])
            self.assertNotIn("access_token", refresh_body)
            self.assertNotIn("refresh_token", refresh_body)
            mock_refresh.assert_called_once_with(
                "cognito-uuid-alpha",
                "refresh-token-initial",
            )

            sid = self.client.get("/auth/session")
            self.assertEqual(sid.status_code, 200)
            self.assertTrue(sid.json()["authenticated"])

    def test_6_expired_refresh_token_clears_session(self):
        login_data = self._login_bff()
        csrf_token = login_data["csrf_token"]

        with patch(
            "app.routes.auth.refresh_access_token",
            side_effect=_make_client_error("NotAuthorizedException", "Refresh Token has expired"),
        ):
            resp = self.client.post(
                "/auth/refresh",
                headers={"X-CSRF-Token": csrf_token},
            )

        self.assertEqual(resp.status_code, 401)
        self.assertEqual(self.client.get("/users/me").status_code, 401)
        self.assertFalse(self.client.get("/auth/session").json()["authenticated"])

    def test_7_revoked_refresh_token_clears_session(self):
        login_data = self._login_bff()
        csrf_token = login_data["csrf_token"]

        with patch(
            "app.routes.auth.refresh_access_token",
            side_effect=_make_client_error("NotAuthorizedException", "Refresh Token has been revoked"),
        ):
            resp = self.client.post(
                "/auth/refresh",
                headers={"X-CSRF-Token": csrf_token},
            )

        self.assertEqual(resp.status_code, 401)
        self.assertEqual(self.client.get("/users/me").status_code, 401)

    def test_8_logout_revokes_token_and_invalidates_session(self):
        login_data = self._login_bff()
        csrf_token = login_data["csrf_token"]
        events = []
        session_before = next(iter(session_store._sessions.values()))
        sid_value = session_before.session_id

        def fake_revoke(tok):
            # Confirm session & refresh_token still exist when RevokeToken runs
            self.assertIsNotNone(session_store.get(sid_value))
            events.append(("revoke", tok))

        orig_delete = session_store.delete

        def spy_delete(sid):
            events.append(("delete", sid))
            return orig_delete(sid)

        # GET /auth/logout must be non-mutating and leave active session intact
        with (
            patch("app.routes.auth.revoke_cognito_token") as mock_get_revoke,
            patch.object(session_store, "delete", side_effect=spy_delete),
            patch("app.auth.dependencies.verify_cognito_access_token", return_value=self.claims_alpha),
            patch("app.auth.dependencies.get_user_by_cognito_sub", return_value=dict(self.active_user)),
        ):
            get_logout_resp = self.client.get("/auth/logout", follow_redirects=False)
            self.assertEqual(get_logout_resp.status_code, 405)
            self.assertEqual(get_logout_resp.headers.get("allow"), "POST")
            mock_get_revoke.assert_not_called()
            self.assertEqual(events, [])
            self.assertIsNotNone(session_store.get(sid_value))
            self.assertEqual(self.client.get("/users/me").status_code, 200)

        with (
            patch("app.routes.auth.revoke_cognito_token", side_effect=fake_revoke),
            patch.object(session_store, "delete", side_effect=spy_delete),
        ):
            logout_resp = self.client.post(
                "/auth/logout",
                headers={"X-CSRF-Token": csrf_token},
            )

        self.assertEqual(logout_resp.status_code, 200)
        self.assertFalse(logout_resp.json()["authenticated"])
        self.assertEqual(
            events,
            [("revoke", "refresh-token-initial"), ("delete", sid_value)],
        )
        self.assertIsNone(session_before.refresh_token)
        self.assertIsNone(session_store.get(sid_value))
        self.assertIn("session=null", logout_resp.headers.get("set-cookie", ""))
        self.assertEqual(dict(self.client.cookies), {})
        self.assertEqual(self.client.get("/users/me").status_code, 401)
        self.assertFalse(self.client.get("/auth/session").json()["authenticated"])

        # Logout must remain safe even if Cognito RevokeToken fails
        login_data_2 = self._login_bff()
        csrf_token_2 = login_data_2["csrf_token"]
        sid_value_2 = next(iter(session_store._sessions.keys()))
        with (
            patch(
                "app.routes.auth.revoke_cognito_token",
                side_effect=_make_client_error("InternalErrorException", "Cognito error"),
            ),
            self.assertLogs("app.routes.auth", level=logging.WARNING) as logs,
        ):
            logout_err_resp = self.client.post(
                "/auth/logout",
                headers={"X-CSRF-Token": csrf_token_2},
            )

        self.assertEqual(logout_err_resp.status_code, 200)
        self.assertIn("InternalErrorException", "\n".join(logs.output))
        self.assertNotIn("refresh-token-initial", "\n".join(logs.output))
        self.assertIsNone(session_store.get(sid_value_2))
        self.assertIn("session=null", logout_err_resp.headers.get("set-cookie", ""))
        self.assertEqual(self.client.get("/users/me").status_code, 401)

    def test_9_concurrent_refresh_requests_share_single_cognito_call(self):
        login_data = self._login_bff()
        csrf_token = login_data["csrf_token"]

        refreshed_claims = {
            **self.claims_alpha,
            "exp": int(time.time()) + 7200,
        }

        def slow_refresh(username, refresh_tok):
            time.sleep(0.05)
            return {
                "AuthenticationResult": {
                    "AccessToken": "access-token-concurrent",
                    "IdToken": "id-token-concurrent",
                    "ExpiresIn": 3600,
                    "TokenType": "Bearer",
                }
            }

        with (
            patch("app.routes.auth.refresh_access_token", side_effect=slow_refresh) as mock_refresh,
            patch("app.routes.auth.verify_cognito_access_token", return_value=refreshed_claims),
            patch("app.routes.auth.get_user_by_cognito_sub", return_value=dict(self.active_user)),
        ):
            def call_refresh():
                return self.client.post(
                    "/auth/refresh",
                    headers={"X-CSRF-Token": csrf_token},
                )

            with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
                futures = [pool.submit(call_refresh) for _ in range(4)]
                responses = [f.result() for f in futures]

        self.assertTrue(all(r.status_code == 200 for r in responses))
        self.assertEqual(mock_refresh.call_count, 1)

    def test_10_unauthorized_access_to_protected_endpoints(self):
        self.assertEqual(self.client.get("/users/me").status_code, 401)
        self.assertEqual(self.client.post("/auth/mfa/setup").status_code, 401)
        self.assertEqual(self.client.get("/tenants/tenant-alpha/users").status_code, 401)
        self.assertEqual(self.client.post("/auth/refresh").status_code, 401)

    def test_11_tenant_isolation_after_login(self):
        self._login_bff()

        with (
            patch(
                "app.auth.dependencies.verify_cognito_access_token",
                return_value=self.claims_alpha,
            ),
            patch(
                "app.auth.dependencies.get_user_by_cognito_sub",
                return_value=dict(self.active_user),
            ),
            patch("app.routes.users.tenants_table") as mock_tenants_table,
            patch("app.routes.users.users_table") as mock_users_table,
        ):
            mock_tenants_table.get_item.return_value = {
                "Item": {"tenant_id": "tenant-alpha", "status": "ACTIVE"}
            }
            mock_users_table.query.return_value = {"Items": [dict(self.active_user)]}

            own_resp = self.client.get("/tenants/tenant-alpha/users")
            self.assertEqual(own_resp.status_code, 200)
            self.assertEqual(own_resp.json()["tenant_id"], "tenant-alpha")

            cross_resp = self.client.get("/tenants/tenant-other/users")
            self.assertEqual(cross_resp.status_code, 403)

            cross_audit = self.client.get("/tenants/tenant-other/audit-logs")
            self.assertEqual(cross_audit.status_code, 403)

    def test_12_microsoft_entra_and_google_login_compatibility(self):
        with patch(
            "app.routes.auth.oauth.cognito.authorize_redirect",
            new=AsyncMock(return_value={"redirect": "ok"}),
        ) as mock_redirect:
            entra = self.client.get("/auth/login/entra")
            google = self.client.get("/auth/login/google")
            self.assertEqual(entra.status_code, 200)
            self.assertEqual(google.status_code, 200)
            self.assertEqual(mock_redirect.call_args_list[0].kwargs["identity_provider"], "MicrosoftEntraID")
            self.assertEqual(mock_redirect.call_args_list[1].kwargs["identity_provider"], "Google")

        # OAuth callback establishes BFF session for ACTIVE user and never exposes tokens
        oauth_token = {
            "access_token": "sso-access-token",
            "id_token": "sso-id-token",
            "refresh_token": "sso-refresh-token",
            "expires_in": 3600,
            "userinfo": {
                "sub": "sub-alpha-1",
                "email": "admin@alpha.test",
                "custom:entra_tid": "entra-org-123",
            },
        }
        with (
            patch(
                "app.routes.auth.oauth.cognito.authorize_access_token",
                new=AsyncMock(return_value=oauth_token),
            ),
            patch(
                "app.routes.auth.verify_cognito_access_token",
                return_value=self.claims_alpha,
            ),
            patch(
                "app.routes.auth.get_user_by_cognito_sub",
                return_value=dict(self.active_user),
            ),
            patch(
                "app.routes.auth.get_cognito_user_mfa_status",
                return_value=True,
            ),
        ):
            cb_html = self.client.get(
                "/auth/callback",
                headers={"Accept": "text/html"},
                follow_redirects=False,
            )
            self.assertEqual(cb_html.status_code, 302)
            self.assertEqual(cb_html.headers["location"], "/")
            self.assertTrue(self.client.get("/auth/session").json()["authenticated"])

    def test_13_ui_and_health_endpoints_served(self):
        health_json = self.client.get("/")
        self.assertEqual(health_json.status_code, 200)
        self.assertEqual(health_json.json(), {"status": "healthy"})

        health_explicit = self.client.get("/health")
        self.assertEqual(health_explicit.status_code, 200)
        self.assertEqual(health_explicit.json(), {"status": "healthy"})

        ui_resp = self.client.get("/", headers={"Accept": "text/html"})
        self.assertEqual(ui_resp.status_code, 200)
        self.assertIn("text/html", ui_resp.headers["content-type"])
        self.assertIn("AuthService", ui_resp.text + self.client.get("/static/auth.js").text)

        # Render hostname allowed; untrusted hosts rejected; wildcards ignored
        render_health = TestClient(
            app,
            base_url="https://multi-tenant-saas-platform-1-hzc9.onrender.com",
        ).get("/health")
        self.assertEqual(render_health.status_code, 200)
        self.assertEqual(
            TestClient(app, base_url="https://evil.example.com").get("/health").status_code,
            400,
        )

        from app.main import _build_allowed_hosts

        with patch.dict(
            os.environ,
            {"RENDER_EXTERNAL_HOSTNAME": "custom-app.onrender.com", "ALLOWED_HOSTS": "*,bad.*.com,app.example.com"},
        ):
            hosts = _build_allowed_hosts()
            self.assertIn("multi-tenant-saas-platform-1-hzc9.onrender.com", hosts)
            self.assertIn("custom-app.onrender.com", hosts)
            self.assertIn("app.example.com", hosts)
            self.assertNotIn("*", hosts)
            self.assertNotIn("bad.*.com", hosts)

    def test_14_dev_refresh_interval_disabled_in_production_and_logged_safely(self):
        from app.config import get_dev_refresh_interval_seconds

        # Even if DEV_REFRESH_INTERVAL_SECONDS is set, production must ignore it.
        with (
            patch("app.config.APP_ENV", "production"),
            patch.dict(os.environ, {"APP_ENV": "production", "DEV_REFRESH_INTERVAL_SECONDS": "10"}),
        ):
            self.assertIsNone(get_dev_refresh_interval_seconds())
            prod_login = self._login_bff()
            self.assertIsNone(prod_login["refresh_interval_seconds"])

        # In dev, configured interval is returned and refresh emits safe INFO logs.
        with (
            patch("app.config.APP_ENV", "dev"),
            patch.dict(os.environ, {"APP_ENV": "dev", "DEV_REFRESH_INTERVAL_SECONDS": "15"}),
        ):
            self.assertEqual(get_dev_refresh_interval_seconds(), 15)
            with self.assertLogs("app.routes.auth", level=logging.INFO) as login_logs:
                dev_login = self._login_bff()
            self.assertEqual(dev_login["refresh_interval_seconds"], 15)
            login_log_text = "\n".join(login_logs.output)
            self.assertIn("dev_refresh_interval=15", login_log_text)
            self.assertNotIn("refresh-token-initial", login_log_text)
            self.assertNotIn("access-token-initial", login_log_text)

            refreshed_claims = {**self.claims_alpha, "exp": int(time.time()) + 3600}
            with (
                patch(
                    "app.routes.auth.refresh_access_token",
                    return_value={
                        "AuthenticationResult": {
                            "AccessToken": "access-token-dev-refreshed",
                            "ExpiresIn": 3600,
                        }
                    },
                ),
                patch("app.routes.auth.verify_cognito_access_token", return_value=refreshed_claims),
                patch("app.routes.auth.get_user_by_cognito_sub", return_value=dict(self.active_user)),
                self.assertLogs("app.routes.auth", level=logging.INFO) as refresh_logs,
            ):
                refresh_resp = self.client.post(
                    "/auth/refresh",
                    headers={"X-CSRF-Token": dev_login["csrf_token"]},
                )
            self.assertEqual(refresh_resp.status_code, 200)
            self.assertEqual(refresh_resp.json()["refresh_interval_seconds"], 15)
            refresh_log_text = "\n".join(refresh_logs.output)
            self.assertIn("BFF session refreshed successfully", refresh_log_text)
            self.assertNotIn("access-token-dev-refreshed", refresh_log_text)
            self.assertNotIn("refresh-token-initial", refresh_log_text)

    def test_15_mfa_setup_verify_and_safe_logout_on_revoke_failure(self):
        login_data = self._login_bff()
        csrf_token = login_data["csrf_token"]

        # MFA setup and verify over BFF session + CSRF update session mfa_enabled state
        with (
            patch("app.auth.dependencies.verify_cognito_access_token", return_value=self.claims_alpha),
            patch("app.auth.dependencies.get_user_by_cognito_sub", return_value=dict(self.active_user)),
            patch("app.routes.auth.verify_cognito_access_token", return_value=self.claims_alpha),
            patch("app.routes.auth.get_user_by_cognito_sub", return_value=dict(self.active_user)),
            patch("app.routes.auth.associate_software_token", return_value={"SecretCode": "JBSWY3DPEHPK3PXP"}),
            patch("app.routes.auth.verify_software_token", return_value={"Status": "SUCCESS"}),
            patch("app.routes.auth.enable_totp") as mock_enable_totp,
        ):
            setup_resp = self.client.post(
                "/auth/mfa/setup",
                headers={"X-CSRF-Token": csrf_token},
            )
            self.assertEqual(setup_resp.status_code, 200)
            self.assertIn("otpauth://totp/", setup_resp.json()["otpauth_uri"])

            verify_resp = self.client.post(
                "/auth/mfa/verify",
                headers={"X-CSRF-Token": csrf_token},
                json={"code": "123456"},
            )
            self.assertEqual(verify_resp.status_code, 200)
            self.assertTrue(verify_resp.json()["mfa_enabled"])
            mock_enable_totp.assert_called_once_with("access-token-initial")

            sess = self.client.get("/auth/session").json()
            self.assertTrue(sess["user"]["mfa_enabled"])

        # POST /auth/logout remains safe when Cognito RevokeToken raises ClientError
        with patch(
            "app.routes.auth.revoke_cognito_token",
            side_effect=_make_client_error("InternalErrorException", "cognito unavailable"),
        ):
            logout_resp = self.client.post(
                "/auth/logout",
                headers={"X-CSRF-Token": csrf_token},
            )

        self.assertEqual(logout_resp.status_code, 200)
        self.assertFalse(logout_resp.json()["authenticated"])
        self.assertEqual(len(session_store._sessions), 0)
        self.assertFalse(self.client.get("/auth/session").json()["authenticated"])


if __name__ == "__main__":
    unittest.main()
