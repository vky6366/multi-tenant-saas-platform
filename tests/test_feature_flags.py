import os
import time
import unittest
from datetime import datetime, timedelta, timezone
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
from app.services.feature_flags import evaluate_feature_flag, get_user_rollout_bucket
from app.services.session_store import challenge_store, session_store


def _make_client_error(
    code: str,
    message: str = "error",
    cancellation_reasons: list[dict] | None = None,
) -> ClientError:
    payload = {"Error": {"Code": code, "Message": message}}
    if cancellation_reasons is not None:
        payload["CancellationReasons"] = cancellation_reasons
    return ClientError(payload, "TestOperation")


class FeatureFlagTests(unittest.TestCase):
    def setUp(self):
        session_store.clear()
        challenge_store.clear()
        self.client = TestClient(app, base_url="https://localhost")
        self.platform_admin = {
            "user_id": "user-pa-1",
            "tenant_id": "tenant-1",
            "email": "pa@example.com",
            "cognito_sub": "sub-pa-1",
            "role": "ADMIN",
            "status": "ACTIVE",
        }
        self.claims_pa = {
            "sub": "sub-pa-1",
            "cognito:groups": ["PlatformAdmins"],
            "token_use": "access",
            "client_id": os.environ["COGNITO_CLIENT_ID"],
            "exp": int(time.time()) + 3600,
            "iat": int(time.time()),
        }
        self.tenant_user = {
            "user_id": "user-t1",
            "tenant_id": "tenant-1",
            "email": "u1@example.com",
            "cognito_sub": "sub-u1",
            "role": "BASIC",
            "status": "ACTIVE",
        }
        self.claims_u1 = {
            "sub": "sub-u1",
            "cognito:groups": [],
            "token_use": "access",
            "client_id": os.environ["COGNITO_CLIENT_ID"],
            "exp": int(time.time()) + 3600,
            "iat": int(time.time()),
        }

    def test_evaluate_feature_flag_priority_expiry_status_and_rollout(self):
        future = (datetime.now(timezone.utc) + timedelta(hours=1)).isoformat().replace("+00:00", "Z")
        past = (datetime.now(timezone.utc) - timedelta(hours=1)).isoformat()

        # Priority: TENANT > ENV > GLOBAL
        def scope_lookup(Key):
            mapping = {
                "TENANT#t1": {"enabled": False, "status": "ACTIVE"},
                "ENV#dev": {"enabled": True, "status": "ACTIVE"},
                "GLOBAL": {"enabled": True, "status": "ACTIVE"},
            }
            return {"Item": mapping.get(Key["scope_key"])}

        with patch("app.services.feature_flags.feature_flags_table") as tbl:
            tbl.get_item.side_effect = scope_lookup
            self.assertFalse(evaluate_feature_flag("flag_a", tenant_id="t1", user_id="u1", environment="dev"))
            self.assertTrue(evaluate_feature_flag("flag_a", tenant_id="t2", user_id="u1", environment="dev"))

            # Fail closed on non-ACTIVE, expired, naive expiry, non-bool enabled, invalid rollout
            for bad_item in (
                {"enabled": True, "status": "DEPRECATED"},
                {"enabled": True, "status": "PENDING_REMOVAL"},
                {"enabled": True, "status": "REMOVED"},
                {"enabled": True, "status": "ACTIVE", "expires_at": past},
                {"enabled": True, "status": "ACTIVE", "expires_at": "2030-01-01T00:00:00"},
                {"enabled": "true", "status": "ACTIVE"},
                {"enabled": True, "status": "ACTIVE", "rollout_percentage": 101},
                {"enabled": True, "status": "ACTIVE", "rollout_percentage": -1},
                {"enabled": True, "status": "ACTIVE", "rollout_percentage": 0},
                {"enabled": False, "status": "ACTIVE", "rollout_percentage": 100},
            ):
                tbl.get_item.side_effect = None
                tbl.get_item.return_value = {"Item": bad_item}
                self.assertFalse(evaluate_feature_flag("flag_a", tenant_id="t1", user_id="u1"))

            # Future expiry & rollout 100 -> True
            tbl.get_item.return_value = {
                "Item": {"enabled": True, "status": "ACTIVE", "expires_at": future, "rollout_percentage": 100}
            }
            self.assertTrue(evaluate_feature_flag("flag_a", tenant_id="t1", user_id="u1"))

            # Partial rollout determinism and missing user_id fail-closed
            bucket = get_user_rollout_bucket("flag_a", "t1", "u1")
            self.assertEqual(bucket, get_user_rollout_bucket("flag_a", "t1", "u1"))
            tbl.get_item.return_value = {
                "Item": {"enabled": True, "status": "ACTIVE", "rollout_percentage": bucket + 1}
            }
            self.assertTrue(evaluate_feature_flag("flag_a", tenant_id="t1", user_id="u1"))
            self.assertFalse(evaluate_feature_flag("flag_a", tenant_id="t1", user_id=None))

            tbl.get_item.return_value = {
                "Item": {"enabled": True, "status": "ACTIVE", "rollout_percentage": bucket}
            }
            self.assertFalse(evaluate_feature_flag("flag_a", tenant_id="t1", user_id="u1"))

            # DynamoDB failure -> fails closed
            tbl.get_item.side_effect = _make_client_error("InternalServerError")
            self.assertFalse(evaluate_feature_flag("flag_a", tenant_id="t1", user_id="u1"))

    def test_evaluate_feature_flag_uses_central_app_env_default(self):
        import importlib
        import app.config as cfg

        # When APP_ENV is unset, central config defaults to "production".
        env_without_app_env = {k: v for k, v in os.environ.items() if k != "APP_ENV"}
        with patch.dict(os.environ, env_without_app_env, clear=True):
            with patch("dotenv.load_dotenv"):
                importlib.reload(cfg)
                self.assertEqual(cfg.APP_ENV, "production")

                with patch("app.services.feature_flags.feature_flags_table") as tbl:
                    tbl.get_item.side_effect = lambda Key: {
                        "Item": {"enabled": True, "status": "ACTIVE"}
                        if Key["scope_key"] == "ENV#production"
                        else None
                    }
                    self.assertTrue(evaluate_feature_flag("flag_env_default"))
                    checked_scopes = [c.kwargs["Key"]["scope_key"] for c in tbl.get_item.call_args_list]
                    self.assertEqual(checked_scopes, ["ENV#production"])

        # In development ("dev"), central config resolves ENV#dev.
        with patch.dict(os.environ, {"APP_ENV": "dev"}):
            with patch("dotenv.load_dotenv"):
                importlib.reload(cfg)
                self.assertEqual(cfg.APP_ENV, "dev")

                with patch("app.services.feature_flags.feature_flags_table") as tbl:
                    tbl.get_item.side_effect = lambda Key: {
                        "Item": {"enabled": True, "status": "ACTIVE"}
                        if Key["scope_key"] == "ENV#dev"
                        else None
                    }
                    self.assertTrue(evaluate_feature_flag("flag_env_default"))
                    checked_scopes = [c.kwargs["Key"]["scope_key"] for c in tbl.get_item.call_args_list]
                    self.assertEqual(checked_scopes, ["ENV#dev"])

        # Restore config module state after reload test
        importlib.reload(cfg)

    def test_feature_flag_routes_lifecycle_and_removal_error_handling(self):
        with (
            patch("app.auth.dependencies.verify_cognito_access_token", return_value=self.claims_pa),
            patch("app.auth.dependencies.get_user_by_cognito_sub", return_value=dict(self.platform_admin)),
            patch("app.routes.features.feature_flags_table") as tbl,
            patch("app.services.audit.dynamodb_client") as mock_ddb,
        ):
            headers = {"Authorization": "Bearer pa-token"}

            # 1. Reactivating REMOVED flag returns 409
            tbl.get_item.return_value = {"Item": {"flag_key": "old_flag", "scope_key": "GLOBAL", "status": "REMOVED"}}
            reactivate = self.client.put(
                "/features/old_flag",
                headers=headers,
                json={"scope_type": "GLOBAL", "enabled": True},
            )
            self.assertEqual(reactivate.status_code, 409)
            mock_ddb.transact_write_items.assert_not_called()

            # 2. Removing a non-PENDING_REMOVAL flag returns 409
            tbl.get_item.return_value = {"Item": {"flag_key": "active_flag", "scope_key": "GLOBAL", "status": "ACTIVE"}}
            not_pending = self.client.post("/features/active_flag/remove?scope_type=GLOBAL", headers=headers)
            self.assertEqual(not_pending.status_code, 409)

            # 3. Genuine conditional conflict during removal returns 409
            tbl.get_item.return_value = {
                "Item": {"flag_key": "pending_flag", "scope_key": "GLOBAL", "status": "PENDING_REMOVAL"}
            }
            mock_ddb.transact_write_items.side_effect = _make_client_error(
                "TransactionCanceledException",
                "Conditional check failed",
                [{"Code": "ConditionalCheckFailed"}, {"Code": "None"}],
            )
            conflict = self.client.post("/features/pending_flag/remove?scope_type=GLOBAL", headers=headers)
            self.assertEqual(conflict.status_code, 409)

            # 4. Unrelated DynamoDB error during removal returns 500 (not hidden as 409)
            mock_ddb.transact_write_items.side_effect = _make_client_error("InternalServerError")
            err = self.client.post("/features/pending_flag/remove?scope_type=GLOBAL", headers=headers)
            self.assertEqual(err.status_code, 500)

            # 5. Successful soft removal returns 200
            mock_ddb.transact_write_items.side_effect = None
            ok = self.client.post("/features/pending_flag/remove?scope_type=GLOBAL", headers=headers)
            self.assertEqual(ok.status_code, 200)
            self.assertEqual(ok.json()["status"], "REMOVED")

            # 6. Inventory & stale flag endpoints
            past = (datetime.now(timezone.utc) - timedelta(days=1)).isoformat()
            tbl.scan.return_value = {
                "Items": [
                    {"flag_key": "f1", "scope_key": "GLOBAL", "status": "DEPRECATED"},
                    {"flag_key": "f2", "scope_key": "GLOBAL", "status": "ACTIVE", "expires_at": past},
                    {"flag_key": "f3", "scope_key": "GLOBAL", "status": "ACTIVE", "expires_at": "bad-date"},
                ]
            }
            stale = self.client.get("/features/admin/stale", headers=headers)
            self.assertEqual(stale.status_code, 200)
            self.assertEqual([i["reason"] for i in stale.json()["items"]], ["DEPRECATED", "EXPIRED", "INVALID_EXPIRY"])

            inv = self.client.get("/features/admin?status=DEPRECATED&scope_type=GLOBAL", headers=headers)
            self.assertEqual(inv.status_code, 200)
            self.assertEqual(inv.json()["count"], 3)

        # Normal tenant user cannot call admin feature endpoints, can evaluate flag
        with (
            patch("app.auth.dependencies.verify_cognito_access_token", return_value=self.claims_u1),
            patch("app.auth.dependencies.get_user_by_cognito_sub", return_value=dict(self.tenant_user)),
            patch("app.routes.features.evaluate_feature_flag", return_value=True),
        ):
            self.assertEqual(
                self.client.get("/features/admin", headers={"Authorization": "Bearer u1-token"}).status_code,
                403,
            )
            eval_resp = self.client.get("/features/new_ui", headers={"Authorization": "Bearer u1-token"})
            self.assertEqual(eval_resp.status_code, 200)
            self.assertTrue(eval_resp.json()["enabled"])


if __name__ == "__main__":
    unittest.main()
