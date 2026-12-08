import base64
import json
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


def _encode_token(payload: dict) -> str:
    return base64.urlsafe_b64encode(json.dumps(payload).encode("utf-8")).decode("utf-8")


class AuditPaginationAndUserLifecycleTests(unittest.TestCase):
    def setUp(self):
        session_store.clear()
        challenge_store.clear()
        self.client = TestClient(app, base_url="https://localhost")
        self.tenant_id = "tenant-audit-1"
        self.admin_user = {
            "user_id": "user-admin-1",
            "tenant_id": self.tenant_id,
            "email": "admin@audit.test",
            "cognito_username": "cognito-admin-1",
            "cognito_sub": "sub-admin-1",
            "role": "ADMIN",
            "status": "ACTIVE",
        }
        self.claims_admin = {
            "sub": "sub-admin-1",
            "token_use": "access",
            "client_id": os.environ["COGNITO_CLIENT_ID"],
            "exp": int(time.time()) + 3600,
            "iat": int(time.time()),
        }

    def test_audit_logs_pagination_validation_and_error_handling(self):
        headers = {"Authorization": "Bearer admin-token"}

        with (
            patch("app.auth.dependencies.verify_cognito_access_token", return_value=self.claims_admin),
            patch("app.auth.dependencies.get_user_by_cognito_sub", return_value=dict(self.admin_user)),
            patch("app.routes.audit.tenants_table") as mock_tenants,
            patch("app.routes.audit.audit_logs_table") as mock_audits,
        ):
            mock_tenants.get_item.return_value = {"Item": {"tenant_id": self.tenant_id, "status": "ACTIVE"}}
            last_key = {"tenant_id": self.tenant_id, "event_id": "2026-12-05T10:00:00+00:00#evt-1"}
            mock_audits.query.return_value = {
                "Items": [{"tenant_id": self.tenant_id, "event_id": "evt-1", "action": "USER_INVITED"}],
                "LastEvaluatedKey": last_key,
            }

            # Page 1 returns encoded next_token
            page1 = self.client.get(f"/tenants/{self.tenant_id}/audit-logs?limit=1", headers=headers)
            self.assertEqual(page1.status_code, 200)
            next_tok = page1.json()["next_token"]
            self.assertIsNotNone(next_tok)

            # Page 2 uses valid next_token cleanly
            mock_audits.query.return_value = {"Items": []}
            page2 = self.client.get(
                f"/tenants/{self.tenant_id}/audit-logs?limit=1&next_token={next_tok}",
                headers=headers,
            )
            self.assertEqual(page2.status_code, 200)
            self.assertEqual(mock_audits.query.call_args.kwargs["ExclusiveStartKey"], last_key)

            # Malformed / tampered pagination tokens -> controlled 400
            for bad_tok in (
                "not-valid-base64!!!",
                _encode_token({"tenant_id": "other-tenant", "event_id": "evt-1"}),
                _encode_token({"tenant_id": self.tenant_id}),
                _encode_token({"tenant_id": self.tenant_id, "event_id": 123}),
                _encode_token({"tenant_id": self.tenant_id, "event_id": "   "}),
                _encode_token({"tenant_id": self.tenant_id, "event_id": "evt-1", "extra": "x"}),
            ):
                bad_resp = self.client.get(
                    f"/tenants/{self.tenant_id}/audit-logs?next_token={bad_tok}",
                    headers=headers,
                )
                self.assertEqual(bad_resp.status_code, 400)

            # DynamoDB ValidationException -> 400; InternalServerError -> 500
            valid_shape_tok = _encode_token({"tenant_id": self.tenant_id, "event_id": "evt-1"})
            mock_audits.query.side_effect = _make_client_error("ValidationException")
            val_err = self.client.get(
                f"/tenants/{self.tenant_id}/audit-logs?next_token={valid_shape_tok}",
                headers=headers,
            )
            self.assertEqual(val_err.status_code, 400)

            mock_audits.query.side_effect = _make_client_error("InternalServerError")
            srv_err = self.client.get(f"/tenants/{self.tenant_id}/audit-logs", headers=headers)
            self.assertEqual(srv_err.status_code, 500)

            # Cross-tenant -> 403
            cross = self.client.get("/tenants/tenant-other/audit-logs", headers=headers)
            self.assertEqual(cross.status_code, 403)

    def test_user_deactivation_and_creation_rollback_failure_handling(self):
        headers = {"Authorization": "Bearer admin-token"}
        target_user = {
            "user_id": "user-target-1",
            "tenant_id": self.tenant_id,
            "email": "target@audit.test",
            "cognito_username": "cognito-target-1",
            "status": "ACTIVE",
        }
        other_tenant_user = {**target_user, "user_id": "user-other", "tenant_id": "tenant-other"}
        user_missing_cognito = {
            "user_id": "user-no-cognito",
            "tenant_id": self.tenant_id,
            "email": "legacy@audit.test",
            "status": "ACTIVE",
        }

        with (
            patch("app.auth.dependencies.verify_cognito_access_token", return_value=self.claims_admin),
            patch("app.auth.dependencies.get_user_by_cognito_sub", return_value=dict(self.admin_user)),
            patch("app.routes.users.tenants_table") as mock_tenants,
            patch("app.routes.users.users_table") as mock_users,
            patch("app.routes.users.cognito_client") as mock_cognito,
            patch("app.services.audit.dynamodb_client") as mock_ddb_client,
            patch("app.routes.users.log_audit_event") as mock_audit,
            patch("app.routes.users.create_cognito_user", return_value={"username": "c-u1", "cognito_sub": "s-u1"}),
            patch("app.routes.users.delete_cognito_user") as mock_delete_cognito,
        ):
            # 1. Cross-tenant deactivate -> 403
            mock_users.get_item.return_value = {"Item": dict(other_tenant_user)}
            self.assertEqual(self.client.patch("/users/user-other/deactivate", headers=headers).status_code, 403)
            mock_ddb_client.transact_write_items.assert_not_called()

            # 2. Missing cognito_username -> 400 before any DB mutation
            mock_users.get_item.return_value = {"Item": dict(user_missing_cognito)}
            self.assertEqual(self.client.patch("/users/user-no-cognito/deactivate", headers=headers).status_code, 400)
            mock_ddb_client.transact_write_items.assert_not_called()

            # 3. DynamoDB transaction failure -> 500, Cognito untouched, no audit written
            mock_users.get_item.return_value = {"Item": dict(target_user)}
            mock_ddb_client.transact_write_items.side_effect = _make_client_error("InternalServerError")
            db_fail = self.client.patch("/users/user-target-1/deactivate", headers=headers)
            self.assertEqual(db_fail.status_code, 500)
            mock_cognito.admin_disable_user.assert_not_called()
            mock_audit.assert_not_called()

            # 4. DynamoDB atomic deactivation succeeds, then Cognito disable fails -> 502 + failure audit recorded
            mock_ddb_client.transact_write_items.side_effect = None
            mock_ddb_client.transact_write_items.reset_mock()
            mock_cognito.admin_disable_user.side_effect = _make_client_error("InternalErrorException")
            deact_fail = self.client.patch("/users/user-target-1/deactivate", headers=headers)
            self.assertEqual(deact_fail.status_code, 502)
            mock_ddb_client.transact_write_items.assert_called_once()
            tx_items = mock_ddb_client.transact_write_items.call_args.kwargs["TransactItems"]
            self.assertEqual(tx_items[0]["Update"]["ExpressionAttributeValues"][":status"], {"S": "INACTIVE"})
            self.assertEqual(tx_items[1]["Put"]["Item"]["action"], {"S": "USER_DEACTIVATED"})
            mock_audit.assert_called_once_with(
                tenant_id=self.tenant_id,
                actor={
                    "user_id": self.admin_user["user_id"],
                    "email": self.admin_user["email"],
                    "tenant_id": self.tenant_id,
                    "role": "ADMIN",
                },
                action="USER_COGNITO_DISABLE_FAILED",
                resource_type="USER",
                resource_id="user-target-1",
                result="FAILURE",
            )

            # 5. Successful deactivation (atomic DynamoDB + Cognito disable)
            mock_audit.reset_mock()
            mock_ddb_client.transact_write_items.reset_mock()
            mock_cognito.admin_disable_user.side_effect = None
            deact_ok = self.client.patch("/users/user-target-1/deactivate", headers=headers)
            self.assertEqual(deact_ok.status_code, 200)
            self.assertEqual(deact_ok.json()["status"], "INACTIVE")
            mock_ddb_client.transact_write_items.assert_called_once()
            mock_audit.assert_not_called()

            # 6. create_user DynamoDB put_item failure cleans up Cognito user and skips audit
            mock_tenants.get_item.return_value = {"Item": {"tenant_id": self.tenant_id, "status": "ACTIVE"}}
            mock_users.query.return_value = {"Items": []}
            mock_users.put_item.side_effect = _make_client_error("InternalServerError")
            create_fail = self.client.post(
                "/users",
                headers=headers,
                json={"email": "newuser@example.com", "role": "BASIC"},
            )
            self.assertEqual(create_fail.status_code, 500)
            mock_delete_cognito.assert_called_once_with("c-u1")
            mock_audit.assert_not_called()

    def test_cognito_sub_locks_excluded_and_activate_user_failure_paths(self):
        from app.database.dynamodb import (
            get_user_by_cognito_sub,
            get_user_by_cognito_username,
        )

        lock_item = {
            "user_id": "SUB#sub-1",
            "locked_user_id": "user-1",
            "item_type": "COGNITO_SUB_LOCK",
            "created_at": "2026-12-06T00:00:00+00:00",
        }
        real_user = {
            "user_id": "user-1",
            "tenant_id": self.tenant_id,
            "email": "u1@audit.test",
            "cognito_username": "cognito-u1",
            "cognito_sub": "sub-1",
            "role": "BASIC",
            "status": "ACTIVE",
        }

        # Lookup helpers ignore lock records and paginate scans
        with patch("app.database.dynamodb.users_table") as mock_ddb_users:
            mock_ddb_users.query.return_value = {"Items": [lock_item, real_user]}
            found_sub = get_user_by_cognito_sub("sub-1")
            self.assertEqual(found_sub["user_id"], "user-1")

            mock_ddb_users.scan.side_effect = [
                {"Items": [lock_item], "LastEvaluatedKey": {"user_id": "SUB#sub-1"}},
                {"Items": [real_user]},
            ]
            found_uname = get_user_by_cognito_username("cognito-u1")
            self.assertEqual(found_uname["user_id"], "user-1")
            self.assertEqual(mock_ddb_users.scan.call_count, 2)

        headers = {"Authorization": "Bearer admin-token"}
        with (
            patch("app.auth.dependencies.verify_cognito_access_token", return_value=self.claims_admin),
            patch("app.auth.dependencies.get_user_by_cognito_sub", return_value=dict(self.admin_user)),
            patch("app.routes.users.tenants_table") as mock_tenants,
            patch("app.routes.users.users_table") as mock_users,
            patch("app.routes.users.cognito_client") as mock_cognito,
            patch("app.services.audit.dynamodb_client") as mock_ddb_client,
        ):
            mock_tenants.get_item.return_value = {"Item": {"tenant_id": self.tenant_id, "status": "ACTIVE"}}

            # Paginated tenant user listing excludes COGNITO_SUB_LOCK items
            mock_users.query.side_effect = [
                {"Items": [lock_item], "LastEvaluatedKey": {"user_id": "SUB#sub-1"}},
                {"Items": [real_user]},
            ]
            listing = self.client.get(f"/tenants/{self.tenant_id}/users", headers=headers)
            self.assertEqual(listing.status_code, 200)
            self.assertEqual([u["user_id"] for u in listing.json()["users"]], ["user-1"])

            # Direct SUB# IDs and returned lock records return clean 404 (not KeyError 500)
            self.assertEqual(
                self.client.patch("/users/SUB%23sub-1/deactivate", headers=headers).status_code,
                404,
            )
            self.assertEqual(
                self.client.patch("/users/SUB%23sub-1/activate", headers=headers).status_code,
                404,
            )
            mock_users.get_item.return_value = {"Item": dict(lock_item)}
            self.assertEqual(
                self.client.patch("/users/any-lock-id/activate", headers=headers).status_code,
                404,
            )

            # Activate missing cognito_username -> 400; Cognito failure -> 502 without DB write
            mock_users.get_item.return_value = {
                "Item": {"user_id": "u-no-cog", "tenant_id": self.tenant_id, "email": "x@y.com", "status": "INACTIVE"}
            }
            self.assertEqual(
                self.client.patch("/users/u-no-cog/activate", headers=headers).status_code,
                400,
            )

            mock_users.get_item.return_value = {"Item": dict(real_user, status="INACTIVE")}
            mock_cognito.admin_enable_user.side_effect = _make_client_error("InternalErrorException")
            self.assertEqual(
                self.client.patch("/users/user-1/activate", headers=headers).status_code,
                502,
            )
            mock_ddb_client.transact_write_items.assert_not_called()


if __name__ == "__main__":
    unittest.main()
