import os
import time
import unittest
from unittest.mock import patch

from fastapi import Depends, FastAPI
from fastapi.testclient import TestClient

os.environ.setdefault("RENDER", "1")
os.environ.setdefault("AWS_REGION", "ap-south-1")
os.environ.setdefault("COGNITO_USER_POOL_ID", "ap-south-1_TestPool")
os.environ.setdefault("COGNITO_CLIENT_ID", "test-client-id")
os.environ.setdefault("COGNITO_CLIENT_SECRET", "test-client-secret")
os.environ.setdefault("COGNITO_DOMAIN", "https://example.auth.ap-south-1.amazoncognito.com")
os.environ.setdefault("COGNITO_CALLBACK_URL", "http://localhost:8000/auth/callback")
os.environ.setdefault("APP_SESSION_SECRET", "test-session-secret")

from app.auth.dependencies import require_permission
from app.auth.permissions import ROLE_PERMISSIONS, get_permissions, has_permission
from app.main import app
from app.services.session_store import challenge_store, session_store


class RBACTests(unittest.TestCase):
    def setUp(self):
        session_store.clear()
        challenge_store.clear()
        self.client = TestClient(app, base_url="https://localhost")
        self.tenant_id = "tenant-rbac-1"

    def _user_for_role(self, role: str, user_id: str | None = None) -> tuple[dict, dict]:
        uid = user_id or f"user-{role.lower()}"
        sub = f"sub-{uid}"
        user = {
            "user_id": uid,
            "tenant_id": self.tenant_id,
            "email": f"{uid}@example.com",
            "cognito_username": f"cognito-{uid}",
            "cognito_sub": sub,
            "role": role,
            "status": "ACTIVE",
        }
        claims = {
            "sub": sub,
            "cognito:groups": [],
            "token_use": "access",
            "client_id": os.environ["COGNITO_CLIENT_ID"],
            "exp": int(time.time()) + 3600,
            "iat": int(time.time()),
        }
        return user, claims

    def test_1_basic_cannot_access_users_create(self):
        self.assertFalse(has_permission("BASIC", "users:create"))

        basic_user, basic_claims = self._user_for_role("BASIC")
        with (
            patch("app.auth.dependencies.verify_cognito_access_token", return_value=basic_claims),
            patch("app.auth.dependencies.get_user_by_cognito_sub", return_value=dict(basic_user)),
            patch("app.routes.users.tenants_table") as mock_tenants,
            patch("app.routes.users.create_cognito_user") as mock_cognito_create,
        ):
            resp = self.client.post(
                "/users",
                headers={"Authorization": "Bearer basic-token"},
                json={"email": "new@example.com", "role": "BASIC"},
            )

        self.assertEqual(resp.status_code, 403)
        mock_tenants.get_item.assert_not_called()
        mock_cognito_create.assert_not_called()

    def test_2_pro_cannot_access_reports_export(self):
        self.assertFalse(has_permission("PRO", "reports:export"))
        self.assertTrue(has_permission("PRO", "reports:read"))

        probe_app = FastAPI()

        @probe_app.get("/reports/export")
        async def export_reports(
            current_user: dict = Depends(require_permission("reports:export"))
        ):
            return {"exported": True, "user": current_user}

        probe_client = TestClient(probe_app)
        pro_user, pro_claims = self._user_for_role("PRO")
        with (
            patch("app.auth.dependencies.verify_cognito_access_token", return_value=pro_claims),
            patch("app.auth.dependencies.get_user_by_cognito_sub", return_value=dict(pro_user)),
        ):
            resp = probe_client.get(
                "/reports/export",
                headers={"Authorization": "Bearer pro-token"},
            )

        self.assertEqual(resp.status_code, 403)

    def test_3_advanced_can_access_reports_export(self):
        self.assertTrue(has_permission("ADVANCED", "reports:export"))

        probe_app = FastAPI()

        @probe_app.get("/reports/export")
        async def export_reports(
            current_user: dict = Depends(require_permission("reports:export"))
        ):
            return {"exported": True, "role": current_user["role"]}

        probe_client = TestClient(probe_app)
        adv_user, adv_claims = self._user_for_role("ADVANCED")
        with (
            patch("app.auth.dependencies.verify_cognito_access_token", return_value=adv_claims),
            patch("app.auth.dependencies.get_user_by_cognito_sub", return_value=dict(adv_user)),
        ):
            resp = probe_client.get(
                "/reports/export",
                headers={"Authorization": "Bearer advanced-token"},
            )

        self.assertEqual(resp.status_code, 200)
        self.assertEqual(resp.json(), {"exported": True, "role": "ADVANCED"})

    def test_4_admin_can_access_tenant_user_management_operations(self):
        for perm in ("users:read", "users:create", "users:update", "users:delete", "roles:assign"):
            self.assertTrue(has_permission("ADMIN", perm))

        admin_user, admin_claims = self._user_for_role("ADMIN")
        target_user = {
            "user_id": "user-target-99",
            "tenant_id": self.tenant_id,
            "email": "member@example.com",
            "cognito_username": "cognito-member-99",
            "cognito_sub": "sub-member-99",
            "role": "BASIC",
            "status": "ACTIVE",
        }

        with (
            patch("app.auth.dependencies.verify_cognito_access_token", return_value=admin_claims),
            patch("app.auth.dependencies.get_user_by_cognito_sub", return_value=dict(admin_user)),
            patch("app.routes.users.tenants_table") as mock_tenants,
            patch("app.routes.users.users_table") as mock_users,
            patch("app.routes.users.create_cognito_user", return_value={"username": "cognito-invited", "cognito_sub": "sub-invited"}),
            patch("app.routes.users.cognito_client"),
            patch("app.routes.users.log_audit_event"),
            patch("app.services.audit.dynamodb_client"),
        ):
            mock_tenants.get_item.return_value = {
                "Item": {"tenant_id": self.tenant_id, "status": "ACTIVE"}
            }
            mock_users.query.return_value = {"Items": []}

            list_resp = self.client.get(
                f"/tenants/{self.tenant_id}/users",
                headers={"Authorization": "Bearer admin-token"},
            )
            self.assertEqual(list_resp.status_code, 200)

            create_resp = self.client.post(
                "/users",
                headers={"Authorization": "Bearer admin-token"},
                json={"email": "invited@example.com", "role": "PRO"},
            )
            self.assertEqual(create_resp.status_code, 200)
            self.assertEqual(create_resp.json()["user"]["tenant_id"], self.tenant_id)

            mock_users.get_item.return_value = {"Item": dict(target_user)}
            deact_resp = self.client.patch(
                "/users/user-target-99/deactivate",
                headers={"Authorization": "Bearer admin-token"},
            )
            self.assertEqual(deact_resp.status_code, 200)
            self.assertEqual(deact_resp.json()["status"], "INACTIVE")

            act_resp = self.client.patch(
                "/users/user-target-99/activate",
                headers={"Authorization": "Bearer admin-token"},
            )
            self.assertEqual(act_resp.status_code, 200)
            self.assertEqual(act_resp.json()["status"], "ACTIVE")

    def test_5_unknown_roles_receive_no_permissions(self):
        all_known_perms = set().union(*ROLE_PERMISSIONS.values())
        for unknown_role in ("SUPERUSER", "OWNER", "PlatformAdmin", "", None):
            self.assertEqual(list(get_permissions(unknown_role)), [])
            for perm in all_known_perms:
                self.assertFalse(has_permission(unknown_role, perm))

        unknown_user, unknown_claims = self._user_for_role("SUPERUSER")
        with (
            patch("app.auth.dependencies.verify_cognito_access_token", return_value=unknown_claims),
            patch("app.auth.dependencies.get_user_by_cognito_sub", return_value=dict(unknown_user)),
        ):
            self.assertEqual(
                self.client.get(
                    "/auth/me",
                    headers={"Authorization": "Bearer unknown-role-token"},
                ).status_code,
                403,
            )
            self.assertEqual(
                self.client.post(
                    "/users",
                    headers={"Authorization": "Bearer unknown-role-token"},
                    json={"email": "x@example.com", "role": "BASIC"},
                ).status_code,
                403,
            )

    def test_6_user_cannot_change_own_role_through_request_data(self):
        basic_user, basic_claims = self._user_for_role("BASIC")
        with (
            patch("app.auth.dependencies.verify_cognito_access_token", return_value=basic_claims),
            patch("app.auth.dependencies.get_user_by_cognito_sub", return_value=dict(basic_user)),
            patch("app.routes.users.get_cognito_user_mfa_status", return_value=False),
        ):
            # Passing role/tenant overrides in query params or headers must be ignored
            me_resp = self.client.get(
                "/users/me?role=ADMIN&tenant_id=other-tenant",
                headers={
                    "Authorization": "Bearer basic-token",
                    "X-Role": "ADMIN",
                    "X-Tenant-Id": "other-tenant",
                },
            )
            self.assertEqual(me_resp.status_code, 200)
            self.assertEqual(me_resp.json()["role"], "BASIC")
            self.assertEqual(me_resp.json()["tenant_id"], self.tenant_id)

            # Attempting tenant:manage endpoint with forged role query/header -> 403
            admin_test_resp = self.client.get(
                "/auth/admin-test?role=ADMIN",
                headers={
                    "Authorization": "Bearer basic-token",
                    "X-Role": "ADMIN",
                },
            )
            self.assertEqual(admin_test_resp.status_code, 403)

            # Attempting to self-escalate via POST /users payload -> 403
            create_resp = self.client.post(
                "/users?role=ADMIN",
                headers={
                    "Authorization": "Bearer basic-token",
                    "X-Role": "ADMIN",
                },
                json={"email": "basic@example.com", "role": "ADMIN"},
            )
            self.assertEqual(create_resp.status_code, 403)

    def test_7_tenant_admin_cannot_access_platform_admin_endpoints(self):
        admin_user, admin_claims = self._user_for_role("ADMIN")
        with (
            patch("app.auth.dependencies.verify_cognito_access_token", return_value=admin_claims),
            patch("app.auth.dependencies.get_user_by_cognito_sub", return_value=dict(admin_user)),
            patch("app.routes.tenants.tenants_table") as mock_tenants,
            patch("app.services.audit.dynamodb_client") as mock_ddb_client,
        ):
            headers = {"Authorization": "Bearer tenant-admin-token"}

            tenant_create_resp = self.client.post(
                "/tenants/",
                headers=headers,
                json={"name": "Unauthorized Tenant", "plan": "PRO"},
            )
            self.assertEqual(tenant_create_resp.status_code, 403)
            mock_tenants.put_item.assert_not_called()

            flag_put_resp = self.client.put(
                "/features/new_dashboard",
                headers=headers,
                json={"scope_type": "GLOBAL", "enabled": True},
            )
            self.assertEqual(flag_put_resp.status_code, 403)
            mock_ddb_client.transact_write_items.assert_not_called()


if __name__ == "__main__":
    unittest.main()
