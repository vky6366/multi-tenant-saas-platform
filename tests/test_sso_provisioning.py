import concurrent.futures
import io
import os
import threading
import time
import unittest
from contextlib import redirect_stdout
from unittest.mock import AsyncMock, patch

from authlib.integrations.base_client.errors import MismatchingStateError
from boto3.dynamodb.types import TypeDeserializer
from botocore.exceptions import ClientError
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

from app.main import app
from app.services.session_store import challenge_store, session_store

_deserializer = TypeDeserializer()


def _deserialize(item: dict) -> dict:
    return {k: _deserializer.deserialize(v) for k, v in item.items()}


def _make_client_error(
    code: str,
    message: str = "error",
    cancellation_reasons: list[dict] | None = None,
) -> ClientError:
    payload = {"Error": {"Code": code, "Message": message}}
    if cancellation_reasons is not None:
        payload["CancellationReasons"] = cancellation_reasons
    return ClientError(payload, "TestOperation")


class _InMemoryAtomicDynamo:
    """Thread-safe atomic simulator for User and AuditLogs TransactWriteItems."""

    def __init__(self, fail_audit: bool = False):
        self.lock = threading.Lock()
        self.users: dict[str, dict] = {}
        self.audits: dict[tuple[str, str], dict] = {}
        self.fail_audit = fail_audit

    def transact_write_items(self, TransactItems: list[dict]):
        with self.lock:
            staged_users = {}
            staged_audits = {}
            reasons = []

            for op in TransactItems:
                put = op["Put"]
                table = put["TableName"]
                item = _deserialize(put["Item"])
                if table == "User":
                    uid = item["user_id"]
                    if uid in self.users or uid in staged_users:
                        reasons.append({"Code": "ConditionalCheckFailed"})
                    else:
                        reasons.append({"Code": "None"})
                        staged_users[uid] = item
                elif table == "AuditLogs":
                    key = (item["tenant_id"], item["event_id"])
                    if self.fail_audit or key in self.audits or key in staged_audits:
                        reasons.append({"Code": "ConditionalCheckFailed"})
                    else:
                        reasons.append({"Code": "None"})
                        staged_audits[key] = item

            if any(r["Code"] != "None" for r in reasons):
                raise _make_client_error(
                    "TransactionCanceledException",
                    "Transaction cancelled",
                    reasons,
                )

            self.users.update(staged_users)
            self.audits.update(staged_audits)


class SsoCallbackAndProvisioningTests(unittest.TestCase):
    def setUp(self):
        session_store.clear()
        challenge_store.clear()
        self.client = TestClient(app, base_url="https://localhost")
        self.active_user = {
            "user_id": "user-sso-active",
            "tenant_id": "tenant-entra",
            "email": "sso.active@example.com",
            "cognito_username": "entra-user-1",
            "cognito_sub": "sub-sso-active",
            "role": "PRO",
            "status": "ACTIVE",
        }
        self.inactive_user = {
            **self.active_user,
            "user_id": "user-sso-inactive",
            "cognito_sub": "sub-sso-inactive",
            "status": "INACTIVE",
        }
        self.pending_user = {
            **self.active_user,
            "user_id": "user-sso-pending",
            "cognito_sub": "sub-sso-pending",
            "status": "PENDING",
        }
        self.base_claims = {
            "sub": "sub-first-time-1",
            "email": "verified.user@corp.test",
            "custom:entra_tid": "entra-tid-verified",
            "token_use": "access",
            "client_id": os.environ["COGNITO_CLIENT_ID"],
            "exp": int(time.time()) + 3600,
            "iat": int(time.time()),
        }

    def _create_temp_sso_client(self, claims: dict | None = None) -> tuple[TestClient, str]:
        c = TestClient(app, base_url="https://localhost")
        oauth_token = {"access_token": "secret-first-time-access-token"}
        with (
            patch("app.routes.auth.oauth.cognito.authorize_access_token", new=AsyncMock(return_value=oauth_token)),
            patch("app.routes.auth.verify_cognito_access_token", return_value=dict(claims or self.base_claims)),
            patch("app.routes.auth.get_user_by_cognito_sub", return_value=None),
        ):
            cb_resp = c.get("/auth/callback")
        self.assertEqual(cb_resp.status_code, 200)
        return c, cb_resp.json()["csrf_token"]

    def test_1_invalid_jwt_rejected_without_creating_session(self):
        oauth_token = {
            "access_token": "tampered-jwt",
            "id_token": "raw-id-token",
            "refresh_token": "raw-refresh-token",
            "userinfo": {"sub": "spoofed", "email": "spoofed@evil.test"},
        }
        buf = io.StringIO()
        with (
            patch("app.routes.auth.oauth.cognito.authorize_access_token", new=AsyncMock(return_value=oauth_token)),
            patch(
                "app.routes.auth.verify_cognito_access_token",
                side_effect=HTTPException(status_code=401, detail="Invalid or expired Cognito token"),
            ),
            redirect_stdout(buf),
        ):
            resp = self.client.get("/auth/callback")

        self.assertEqual(resp.status_code, 401)
        self.assertNotIn("tampered-jwt", buf.getvalue())
        self.assertEqual(len(session_store._sessions), 0)
        self.assertEqual(self.client.post("/sso/auto-provision").status_code, 401)

    def test_2_missing_required_claims_rejected_and_userinfo_ignored(self):
        for missing_field in ("email", "custom:entra_tid"):
            bad_claims = {k: v for k, v in self.base_claims.items() if k != missing_field}
            oauth_token = {
                "access_token": "valid-jwt-missing-claim",
                "userinfo": {
                    "sub": "userinfo-sub",
                    "email": "userinfo@evil.test",
                    "custom:entra_tid": "userinfo-tid",
                },
            }
            with (
                patch("app.routes.auth.oauth.cognito.authorize_access_token", new=AsyncMock(return_value=oauth_token)),
                patch("app.routes.auth.verify_cognito_access_token", return_value=bad_claims),
                patch("app.routes.auth.get_user_by_cognito_sub", return_value=None),
            ):
                resp = self.client.get("/auth/callback")

            self.assertEqual(resp.status_code, 403)
            self.assertEqual(self.client.post("/sso/auto-provision").status_code, 401)

    def test_3_inactive_and_pending_users_blocked_on_callback(self):
        for db_user in (self.inactive_user, self.pending_user):
            claims = {**self.base_claims, "sub": db_user["cognito_sub"]}
            oauth_token = {"access_token": "valid-jwt-blocked-user"}
            with (
                patch("app.routes.auth.oauth.cognito.authorize_access_token", new=AsyncMock(return_value=oauth_token)),
                patch("app.routes.auth.verify_cognito_access_token", return_value=claims),
                patch("app.routes.auth.get_user_by_cognito_sub", return_value=dict(db_user)),
            ):
                resp = self.client.get("/auth/callback")

            self.assertEqual(resp.status_code, 403)
            self.assertEqual(len(session_store._sessions), 0)
            self.assertEqual(self.client.post("/sso/auto-provision").status_code, 401)

    def test_4_existing_active_user_creates_bff_session_and_does_not_print_tokens(self):
        claims = {**self.base_claims, "sub": self.active_user["cognito_sub"]}
        oauth_token = {
            "access_token": "secret-active-access-token",
            "id_token": "secret-active-id-token",
            "refresh_token": "secret-active-refresh-token",
            "expires_in": 3600,
            "userinfo": {"sub": "ignored-sub", "email": "ignored@evil.test"},
        }
        buf = io.StringIO()
        with (
            patch("app.routes.auth.oauth.cognito.authorize_access_token", new=AsyncMock(return_value=oauth_token)),
            patch("app.routes.auth.verify_cognito_access_token", return_value=claims),
            patch("app.routes.auth.get_user_by_cognito_sub", return_value=dict(self.active_user)),
            patch("app.routes.auth.get_cognito_user_mfa_status", return_value=False),
            redirect_stdout(buf),
        ):
            resp = self.client.get("/auth/callback")

        self.assertEqual(resp.status_code, 200)
        body = resp.json()
        self.assertTrue(body["authenticated"])
        self.assertFalse(body["sso_provisioning_required"])
        self.assertEqual(body["user"]["sub"], self.active_user["cognito_sub"])
        self.assertEqual(body["user"]["email"], self.active_user["email"])
        self.assertNotIn("access_token", body)
        self.assertNotIn("refresh_token", body)
        self.assertNotIn("id_token", body)
        self.assertEqual(buf.getvalue(), "")
        self.assertEqual(len(session_store._sessions), 1)
        self.assertEqual(self.client.post("/sso/auto-provision").status_code, 403)

    def test_5_automatic_role_is_always_basic_and_creates_one_user_and_one_audit_atomically(self):
        client, csrf_token = self._create_temp_sso_client()

        # Temporary session must NOT work on general auth endpoints
        self.assertEqual(client.get("/users/me").status_code, 401)
        self.assertEqual(client.get("/auth/profile").status_code, 401)
        self.assertEqual(client.post("/sso/auto-provision").status_code, 403)

        ddb = _InMemoryAtomicDynamo()
        with (
            patch(
                "app.routes.sso.get_enterprise_mapping",
                return_value={
                    "entra_tenant_id": "entra-tid-verified",
                    "tenant_id": "tenant-entra",
                    "status": "ACTIVE",
                    "auto_provision": True,
                    "default_role": "ADMIN",  # Must be ignored in favor of BASIC
                },
            ),
            patch("app.routes.sso.tenants_table") as mock_tenants,
            patch("app.routes.sso.get_user_by_cognito_sub", return_value=None),
            patch("app.routes.sso.users_table") as mock_users,
            patch("app.services.audit.dynamodb_client") as mock_ddb_client,
        ):
            mock_tenants.get_item.return_value = {
                "Item": {"tenant_id": "tenant-entra", "status": "ACTIVE"}
            }
            mock_users.query.return_value = {"Items": []}
            mock_ddb_client.transact_write_items.side_effect = ddb.transact_write_items

            prov_resp = client.post(
                "/sso/auto-provision",
                headers={"X-CSRF-Token": csrf_token},
            )

        self.assertEqual(prov_resp.status_code, 200)
        prov_body = prov_resp.json()
        self.assertEqual(prov_body["role"], "BASIC")
        self.assertEqual(prov_body["tenant_id"], "tenant-entra")

        # Exactly 1 user record + 1 cognito_sub uniqueness lock item + 1 audit log
        real_users = [u for uid, u in ddb.users.items() if not uid.startswith("SUB#")]
        locks = [u for uid, u in ddb.users.items() if uid.startswith("SUB#")]
        self.assertEqual(len(real_users), 1)
        self.assertEqual(len(locks), 1)
        self.assertEqual(real_users[0]["role"], "BASIC")
        self.assertEqual(real_users[0]["cognito_sub"], "sub-first-time-1")
        self.assertEqual(locks[0]["user_id"], "SUB#sub-first-time-1")
        self.assertEqual(len(ddb.audits), 1)
        audit_item = next(iter(ddb.audits.values()))
        self.assertEqual(audit_item["action"], "SSO_USER_AUTO_PROVISIONED")
        self.assertEqual(audit_item["tenant_id"], "tenant-entra")

        # Temporary session cleared after success
        self.assertEqual(
            client.post("/sso/auto-provision", headers={"X-CSRF-Token": csrf_token}).status_code,
            401,
        )

    def test_6_duplicate_cognito_identity_and_cross_tenant_rejected(self):
        # Duplicate Cognito identity in same tenant -> 409
        client1, csrf1 = self._create_temp_sso_client()
        with (
            patch(
                "app.routes.sso.get_enterprise_mapping",
                return_value={
                    "entra_tenant_id": "entra-tid-verified",
                    "tenant_id": "tenant-entra",
                    "status": "ACTIVE",
                    "auto_provision": True,
                    "default_role": "BASIC",
                },
            ),
            patch("app.routes.sso.tenants_table") as mock_tenants,
            patch("app.routes.sso.get_user_by_cognito_sub", return_value=dict(self.active_user)),
            patch("app.services.audit.dynamodb_client") as mock_ddb_client,
        ):
            mock_tenants.get_item.return_value = {
                "Item": {"tenant_id": "tenant-entra", "status": "ACTIVE"}
            }
            dup_resp = client1.post("/sso/auto-provision", headers={"X-CSRF-Token": csrf1})

        self.assertEqual(dup_resp.status_code, 409)
        mock_ddb_client.transact_write_items.assert_not_called()
        self.assertEqual(
            client1.post("/sso/auto-provision", headers={"X-CSRF-Token": csrf1}).status_code,
            401,
        )

        # Cross-tenant Cognito identity -> 403
        client2, csrf2 = self._create_temp_sso_client()
        other_tenant_user = {**self.active_user, "tenant_id": "tenant-other"}
        with (
            patch(
                "app.routes.sso.get_enterprise_mapping",
                return_value={
                    "entra_tenant_id": "entra-tid-verified",
                    "tenant_id": "tenant-entra",
                    "status": "ACTIVE",
                    "auto_provision": True,
                    "default_role": "BASIC",
                },
            ),
            patch("app.routes.sso.tenants_table") as mock_tenants,
            patch("app.routes.sso.get_user_by_cognito_sub", return_value=other_tenant_user),
            patch("app.services.audit.dynamodb_client") as mock_ddb_client,
        ):
            mock_tenants.get_item.return_value = {
                "Item": {"tenant_id": "tenant-entra", "status": "ACTIVE"}
            }
            cross_resp = client2.post("/sso/auto-provision", headers={"X-CSRF-Token": csrf2})

        self.assertEqual(cross_resp.status_code, 403)
        mock_ddb_client.transact_write_items.assert_not_called()
        self.assertEqual(
            client2.post("/sso/auto-provision", headers={"X-CSRF-Token": csrf2}).status_code,
            401,
        )

    def test_7_concurrent_provisioning_cannot_create_duplicate_users(self):
        c1, csrf1 = self._create_temp_sso_client()
        c2, csrf2 = self._create_temp_sso_client()
        ddb = _InMemoryAtomicDynamo()

        barrier = threading.Barrier(2)

        def synchronized_transact(TransactItems):
            barrier.wait(timeout=2)
            return ddb.transact_write_items(TransactItems)

        with (
            patch(
                "app.routes.sso.get_enterprise_mapping",
                return_value={
                    "entra_tenant_id": "entra-tid-verified",
                    "tenant_id": "tenant-entra",
                    "status": "ACTIVE",
                    "auto_provision": True,
                    "default_role": "ADMIN",
                },
            ),
            patch("app.routes.sso.tenants_table") as mock_tenants,
            patch("app.routes.sso.get_user_by_cognito_sub", return_value=None),
            patch("app.routes.sso.users_table") as mock_users,
            patch("app.services.audit.dynamodb_client") as mock_ddb_client,
        ):
            mock_tenants.get_item.return_value = {
                "Item": {"tenant_id": "tenant-entra", "status": "ACTIVE"}
            }
            mock_users.query.return_value = {"Items": []}
            mock_ddb_client.transact_write_items.side_effect = synchronized_transact

            with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
                f1 = pool.submit(c1.post, "/sso/auto-provision", headers={"X-CSRF-Token": csrf1})
                f2 = pool.submit(c2.post, "/sso/auto-provision", headers={"X-CSRF-Token": csrf2})
                statuses = sorted([f1.result().status_code, f2.result().status_code])

        self.assertEqual(statuses, [200, 409])
        real_users = [u for uid, u in ddb.users.items() if not uid.startswith("SUB#")]
        self.assertEqual(len(real_users), 1)
        self.assertEqual(len(ddb.audits), 1)

    def test_8_audit_transaction_failure_leaves_no_user_and_clears_session(self):
        client, csrf_token = self._create_temp_sso_client()
        ddb = _InMemoryAtomicDynamo(fail_audit=True)

        with (
            patch(
                "app.routes.sso.get_enterprise_mapping",
                return_value={
                    "entra_tenant_id": "entra-tid-verified",
                    "tenant_id": "tenant-entra",
                    "status": "ACTIVE",
                    "auto_provision": True,
                    "default_role": "BASIC",
                },
            ),
            patch("app.routes.sso.tenants_table") as mock_tenants,
            patch("app.routes.sso.get_user_by_cognito_sub", return_value=None),
            patch("app.routes.sso.users_table") as mock_users,
            patch("app.services.audit.dynamodb_client") as mock_ddb_client,
        ):
            mock_tenants.get_item.return_value = {
                "Item": {"tenant_id": "tenant-entra", "status": "ACTIVE"}
            }
            mock_users.query.return_value = {"Items": []}
            mock_ddb_client.transact_write_items.side_effect = ddb.transact_write_items

            # Condition failed on audit item simulates audit failure rolling back user + lock
            resp = client.post("/sso/auto-provision", headers={"X-CSRF-Token": csrf_token})

        self.assertIn(resp.status_code, (409, 500))
        self.assertEqual(len(ddb.users), 0)
        self.assertEqual(len(ddb.audits), 0)
        self.assertEqual(
            client.post("/sso/auto-provision", headers={"X-CSRF-Token": csrf_token}).status_code,
            401,
        )

        # Also test non-conditional InternalServerError on audit transaction -> 500 and session cleared
        client2, csrf2 = self._create_temp_sso_client()
        with (
            patch(
                "app.routes.sso.get_enterprise_mapping",
                return_value={
                    "entra_tenant_id": "entra-tid-verified",
                    "tenant_id": "tenant-entra",
                    "status": "ACTIVE",
                    "auto_provision": True,
                    "default_role": "BASIC",
                },
            ),
            patch("app.routes.sso.tenants_table") as mock_tenants,
            patch("app.routes.sso.get_user_by_cognito_sub", return_value=None),
            patch("app.routes.sso.users_table") as mock_users,
            patch("app.services.audit.dynamodb_client") as mock_ddb_client,
        ):
            mock_tenants.get_item.return_value = {
                "Item": {"tenant_id": "tenant-entra", "status": "ACTIVE"}
            }
            mock_users.query.return_value = {"Items": []}
            mock_ddb_client.transact_write_items.side_effect = _make_client_error("InternalServerError")

            err_resp = client2.post("/sso/auto-provision", headers={"X-CSRF-Token": csrf2})

        self.assertEqual(err_resp.status_code, 500)
        self.assertEqual(
            client2.post("/sso/auto-provision", headers={"X-CSRF-Token": csrf2}).status_code,
            401,
        )

    def test_9_oauth_state_validation_preserved(self):
        with self.assertRaises(MismatchingStateError):
            self.client.get("/auth/callback?code=fake-code&state=invalid-state")


if __name__ == "__main__":
    unittest.main()
