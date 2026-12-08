import os
import time
import unittest
from unittest.mock import patch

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


class TenantIsolationAndActivationTests(unittest.TestCase):
    def setUp(self):
        session_store.clear()
        challenge_store.clear()
        self.client = TestClient(app, base_url="https://localhost")
        self.tenant_a_admin = {
            "user_id": "user-admin-a",
            "tenant_id": "tenant-a",
            "email": "admin@tenanta.test",
            "cognito_username": "cognito-admin-a",
            "cognito_sub": "sub-admin-a",
            "role": "ADMIN",
            "status": "ACTIVE",
        }
        self.platform_admin = {
            "user_id": "user-platform-1",
            "tenant_id": "tenant-a",
            "email": "platform@saas.test",
            "cognito_username": "cognito-platform-1",
            "cognito_sub": "sub-platform-1",
            "role": "ADMIN",
            "status": "ACTIVE",
        }
        self.claims_tenant_a_admin = {
            "sub": "sub-admin-a",
            "cognito:groups": [],
            "token_use": "access",
            "client_id": os.environ["COGNITO_CLIENT_ID"],
            "exp": int(time.time()) + 3600,
            "iat": int(time.time()),
        }
        self.claims_platform_admin = {
            "sub": "sub-platform-1",
            "cognito:groups": ["PlatformAdmins"],
            "token_use": "access",
            "client_id": os.environ["COGNITO_CLIENT_ID"],
            "exp": int(time.time()) + 3600,
            "iat": int(time.time()),
        }

    def _login_bff_as(self, user: dict, claims: dict) -> str:
        auth_result = {
            "AccessToken": f"token-for-{user['user_id']}",
            "IdToken": "id-token",
            "RefreshToken": "refresh-token",
            "ExpiresIn": 3600,
            "TokenType": "Bearer",
        }
        with (
            patch("app.routes.auth.initiate_password_auth", return_value={"AuthenticationResult": auth_result}),
            patch("app.routes.auth.verify_cognito_access_token", return_value=claims),
            patch("app.routes.auth.get_user_by_cognito_sub", return_value=dict(user)),
            patch("app.routes.auth.get_cognito_user_mfa_status", return_value=False),
        ):
            resp = self.client.post(
                "/auth/login/password",
                json={"username": user["email"], "password": "StrongPassword!123"},
            )
        self.assertEqual(resp.status_code, 200)
        return resp.json()["csrf_token"]

    def test_1_unauthenticated_tenant_creation_returns_401(self):
        resp = self.client.post(
            "/tenants/",
            json={"name": "Acme Corp", "plan": "PRO"},
        )
        self.assertEqual(resp.status_code, 401)

    def test_2_tenant_admin_creating_tenant_returns_403(self):
        with (
            patch("app.auth.dependencies.verify_cognito_access_token", return_value=self.claims_tenant_a_admin),
            patch("app.auth.dependencies.get_user_by_cognito_sub", return_value=dict(self.tenant_a_admin)),
            patch("app.routes.tenants.tenants_table") as mock_tenants,
        ):
            resp = self.client.post(
                "/tenants/",
                headers={"Authorization": "Bearer tenant-admin-jwt"},
                json={"name": "Acme Corp", "plan": "PRO"},
            )
        self.assertEqual(resp.status_code, 403)
        mock_tenants.put_item.assert_not_called()

    def test_3_platform_admin_creating_tenant_succeeds_and_validates_input(self):
        with (
            patch("app.auth.dependencies.verify_cognito_access_token", return_value=self.claims_platform_admin),
            patch("app.auth.dependencies.get_user_by_cognito_sub", return_value=dict(self.platform_admin)),
            patch("app.routes.tenants.tenants_table") as mock_tenants,
        ):
            resp = self.client.post(
                "/tenants/",
                headers={"Authorization": "Bearer platform-admin-jwt"},
                json={"name": "  Beta Inc  ", "plan": "pro"},
            )
            self.assertEqual(resp.status_code, 200)
            tenant = resp.json()["tenant"]
            self.assertEqual(tenant["name"], "Beta Inc")
            self.assertEqual(tenant["plan"], "PRO")
            self.assertEqual(tenant["status"], "ACTIVE")
            self.assertTrue(tenant["tenant_id"])
            mock_tenants.put_item.assert_called_once()

            # Invalid plan or client-supplied tenant_id must be rejected
            bad_plan = self.client.post(
                "/tenants/",
                headers={"Authorization": "Bearer platform-admin-jwt"},
                json={"name": "Beta Inc", "plan": "INVALID_PLAN"},
            )
            self.assertEqual(bad_plan.status_code, 422)

            extra_id = self.client.post(
                "/tenants/",
                headers={"Authorization": "Bearer platform-admin-jwt"},
                json={"tenant_id": "custom-id", "name": "Beta Inc", "plan": "PRO"},
            )
            self.assertEqual(extra_id.status_code, 422)

    def test_4_tenant_a_reading_tenant_a_succeeds(self):
        with (
            patch("app.auth.dependencies.verify_cognito_access_token", return_value=self.claims_tenant_a_admin),
            patch("app.auth.dependencies.get_user_by_cognito_sub", return_value=dict(self.tenant_a_admin)),
            patch("app.routes.tenants.tenants_table") as mock_tenants,
        ):
            mock_tenants.get_item.return_value = {
                "Item": {"tenant_id": "tenant-a", "name": "Tenant A", "plan": "PRO", "status": "ACTIVE"}
            }
            resp = self.client.get(
                "/tenants/tenant-a",
                headers={"Authorization": "Bearer tenant-admin-jwt"},
            )
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(resp.json()["tenant_id"], "tenant-a")

    def test_5_tenant_a_reading_tenant_b_returns_403(self):
        with (
            patch("app.auth.dependencies.verify_cognito_access_token", return_value=self.claims_tenant_a_admin),
            patch("app.auth.dependencies.get_user_by_cognito_sub", return_value=dict(self.tenant_a_admin)),
            patch("app.routes.tenants.tenants_table") as mock_tenants,
        ):
            resp = self.client.get(
                "/tenants/tenant-b",
                headers={"Authorization": "Bearer tenant-admin-jwt"},
            )
        self.assertEqual(resp.status_code, 403)
        mock_tenants.get_item.assert_not_called()

    def test_6_platform_admin_reading_tenant_b_succeeds(self):
        with (
            patch("app.auth.dependencies.verify_cognito_access_token", return_value=self.claims_platform_admin),
            patch("app.auth.dependencies.get_user_by_cognito_sub", return_value=dict(self.platform_admin)),
            patch("app.routes.tenants.tenants_table") as mock_tenants,
        ):
            mock_tenants.get_item.return_value = {
                "Item": {"tenant_id": "tenant-b", "name": "Tenant B", "plan": "BASIC", "status": "ACTIVE"}
            }
            resp = self.client.get(
                "/tenants/tenant-b",
                headers={"Authorization": "Bearer platform-admin-jwt"},
            )
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(resp.json()["tenant_id"], "tenant-b")

    def test_7_user_activation_failure_does_not_create_audit_event(self):
        target_user = {
            "user_id": "user-target-1",
            "tenant_id": "tenant-a",
            "email": "member@tenanta.test",
            "cognito_username": "cognito-target-1",
            "status": "INACTIVE",
        }
        other_tenant_user = {
            "user_id": "user-other-tenant",
            "tenant_id": "tenant-b",
            "email": "other@tenantb.test",
            "cognito_username": "cognito-other",
            "status": "INACTIVE",
        }

        with (
            patch("app.auth.dependencies.verify_cognito_access_token", return_value=self.claims_tenant_a_admin),
            patch("app.auth.dependencies.get_user_by_cognito_sub", return_value=dict(self.tenant_a_admin)),
            patch("app.routes.users.users_table") as mock_users_table,
            patch("app.routes.users.cognito_client") as mock_cognito,
            patch("app.services.audit.dynamodb_client") as mock_ddb_client,
            patch("app.routes.users.log_audit_event") as mock_legacy_audit,
        ):
            # Case A: DynamoDB transaction fails -> returns 500, no separate audit log written
            mock_users_table.get_item.return_value = {"Item": dict(target_user)}
            mock_ddb_client.transact_write_items.side_effect = _make_client_error("InternalServerError")

            fail_resp = self.client.patch(
                "/users/user-target-1/activate",
                headers={"Authorization": "Bearer tenant-admin-jwt"},
            )
            self.assertEqual(fail_resp.status_code, 500)
            mock_cognito.admin_enable_user.assert_called_once()
            mock_ddb_client.transact_write_items.assert_called_once()
            mock_legacy_audit.assert_not_called()

            # Case B: Successful activation uses atomic TransactWriteItems (User Update + AuditLogs Put)
            mock_ddb_client.transact_write_items.side_effect = None
            mock_ddb_client.transact_write_items.reset_mock()
            ok_resp = self.client.patch(
                "/users/user-target-1/activate",
                headers={"Authorization": "Bearer tenant-admin-jwt"},
            )
            self.assertEqual(ok_resp.status_code, 200)
            self.assertEqual(ok_resp.json()["status"], "ACTIVE")
            mock_ddb_client.transact_write_items.assert_called_once()
            tx_items = mock_ddb_client.transact_write_items.call_args.kwargs["TransactItems"]
            self.assertEqual(tx_items[0]["Update"]["TableName"], "User")
            self.assertEqual(tx_items[1]["Put"]["TableName"], "AuditLogs")
            self.assertEqual(tx_items[1]["Put"]["Item"]["action"], {"S": "USER_ACTIVATED"})
            mock_legacy_audit.assert_not_called()

            # Case C: Cross-tenant activation attempt -> 403
            mock_users_table.get_item.return_value = {"Item": dict(other_tenant_user)}
            cross_resp = self.client.patch(
                "/users/user-other-tenant/activate",
                headers={"Authorization": "Bearer tenant-admin-jwt"},
            )
            self.assertEqual(cross_resp.status_code, 403)

    def test_8_bff_and_bearer_auth_both_work_and_legacy_stale_session_rejected(self):
        # Legacy /auth/profile must reject unauthenticated requests
        self.assertEqual(self.client.get("/auth/profile").status_code, 401)

        # BFF session works for GET /tenants/{tenant_id}, POST /tenants/, and GET /auth/profile
        csrf_token = self._login_bff_as(self.platform_admin, self.claims_platform_admin)
        with (
            patch("app.auth.dependencies.verify_cognito_access_token", return_value=self.claims_platform_admin),
            patch("app.auth.dependencies.get_user_by_cognito_sub", return_value=dict(self.platform_admin)),
            patch("app.routes.tenants.tenants_table") as mock_tenants,
        ):
            mock_tenants.get_item.return_value = {
                "Item": {"tenant_id": "tenant-b", "name": "Tenant B", "plan": "PRO", "status": "ACTIVE"}
            }
            bff_get = self.client.get("/tenants/tenant-b")
            self.assertEqual(bff_get.status_code, 200)

            bff_post = self.client.post(
                "/tenants/",
                headers={"X-CSRF-Token": csrf_token},
                json={"name": "BFF Tenant", "plan": "ADVANCED"},
            )
            self.assertEqual(bff_post.status_code, 200)

            bff_profile = self.client.get("/auth/profile")
            self.assertEqual(bff_profile.status_code, 200)
            self.assertEqual(bff_profile.json()["user"]["user_id"], "user-platform-1")

        # After deleting the BFF session from session_store, /auth/profile must reject stale cookie
        session_store.clear()
        self.assertEqual(self.client.get("/auth/profile").status_code, 401)

        # Bearer authentication also works on /auth/profile
        with (
            patch("app.auth.dependencies.verify_cognito_access_token", return_value=self.claims_tenant_a_admin),
            patch("app.auth.dependencies.get_user_by_cognito_sub", return_value=dict(self.tenant_a_admin)),
        ):
            bearer_profile = self.client.get(
                "/auth/profile",
                headers={"Authorization": "Bearer valid-bearer-jwt"},
            )
            self.assertEqual(bearer_profile.status_code, 200)
            self.assertEqual(bearer_profile.json()["user"]["tenant_id"], "tenant-a")


if __name__ == "__main__":
    unittest.main()
