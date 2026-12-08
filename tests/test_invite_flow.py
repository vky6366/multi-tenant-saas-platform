import base64
import hashlib
import hmac
import logging
import os
import unittest
from unittest.mock import patch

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
from app.services.audit import activate_invited_user_with_audit
from app.services.cognito import get_secret_hash


def _make_client_error(
    code: str,
    message: str = "error",
    cancellation_reasons: list[dict] | None = None,
) -> ClientError:
    payload = {"Error": {"Code": code, "Message": message}}
    if cancellation_reasons is not None:
        payload["CancellationReasons"] = cancellation_reasons
    return ClientError(payload, "TestOperation")


class InvitationFlowTests(unittest.TestCase):
    def setUp(self):
        self.client = TestClient(app, base_url="https://localhost")
        self.pending_user = {
            "user_id": "user-123",
            "tenant_id": "tenant-abc",
            "email": "alice@example.com",
            "cognito_username": "cognito-uuid-alice",
            "cognito_sub": "sub-alice-123",
            "role": "PRO",
            "status": "PENDING",
        }
        self.invited_active_user = {
            **self.pending_user,
            "status": "ACTIVE",
            "activated_at": "2026-12-04T14:00:00+00:00",
            "invitation_accepted_at": "2026-12-04T14:00:00+00:00",
        }
        self.ordinary_active_user = {
            **self.pending_user,
            "status": "ACTIVE",
        }
        self.inactive_user = {
            **self.pending_user,
            "status": "INACTIVE",
        }
        self.claims = {
            "sub": "sub-alice-123",
            "username": "cognito-uuid-alice",
            "token_use": "access",
            "client_id": os.environ["COGNITO_CLIENT_ID"],
        }
        self.auth_result = {
            "AccessToken": "secret-access-token-xyz",
            "IdToken": "secret-id-token-xyz",
            "RefreshToken": "secret-refresh-token-xyz",
            "ExpiresIn": 3600,
            "TokenType": "Bearer",
        }

    def test_secret_hash_computation(self):
        from app.config import COGNITO_CLIENT_ID, COGNITO_CLIENT_SECRET

        expected = base64.b64encode(
            hmac.new(
                COGNITO_CLIENT_SECRET.encode("utf-8"),
                ("alice@example.com" + COGNITO_CLIENT_ID).encode("utf-8"),
                hashlib.sha256,
            ).digest()
        ).decode("utf-8")
        self.assertEqual(get_secret_hash("alice@example.com"), expected)

    def test_transact_write_items_sets_invitation_accepted_at_and_audit_schema(self):
        activated_at = "2026-12-04T14:00:00+00:00"
        with patch("app.services.audit.dynamodb_client") as mock_ddb_client:
            audit_item = activate_invited_user_with_audit(
                user=dict(self.pending_user),
                cognito_sub="sub-alice-123",
                activated_at=activated_at,
            )

        mock_ddb_client.transact_write_items.assert_called_once()
        transact_items = mock_ddb_client.transact_write_items.call_args.kwargs["TransactItems"]
        self.assertEqual(len(transact_items), 2)

        user_update = transact_items[0]["Update"]
        self.assertEqual(user_update["TableName"], "User")
        self.assertEqual(user_update["Key"], {"user_id": {"S": "user-123"}})
        self.assertIn("invitation_accepted_at = :invitation_accepted_at", user_update["UpdateExpression"])
        self.assertEqual(
            user_update["ConditionExpression"],
            "#status = :pending AND cognito_sub = :sub",
        )
        self.assertEqual(
            user_update["ExpressionAttributeValues"],
            {
                ":active": {"S": "ACTIVE"},
                ":pending": {"S": "PENDING"},
                ":sub": {"S": "sub-alice-123"},
                ":activated_at": {"S": activated_at},
                ":invitation_accepted_at": {"S": activated_at},
            },
        )

        audit_put = transact_items[1]["Put"]
        self.assertEqual(audit_put["TableName"], "AuditLogs")
        self.assertEqual(
            audit_put["ConditionExpression"],
            "attribute_not_exists(#tenant_id) AND attribute_not_exists(#event_id)",
        )
        self.assertEqual(
            set(audit_item.keys()),
            {
                "tenant_id",
                "event_id",
                "actor_user_id",
                "actor_email",
                "action",
                "resource_type",
                "resource_id",
                "result",
                "timestamp",
            },
        )
        self.assertEqual(audit_item["tenant_id"], "tenant-abc")
        self.assertEqual(audit_item["actor_user_id"], "user-123")
        self.assertEqual(audit_item["actor_email"], "alice@example.com")
        self.assertEqual(audit_item["action"], "USER_INVITATION_ACCEPTED")
        self.assertEqual(audit_item["resource_type"], "USER")
        self.assertEqual(audit_item["resource_id"], "user-123")
        self.assertEqual(audit_item["result"], "SUCCESS")
        self.assertEqual(audit_item["timestamp"], activated_at)

    def test_successful_first_activation_with_email_alias(self):
        session_token = "cognito-session-" + ("x" * 20)
        with (
            patch(
                "app.routes.auth.initiate_password_auth",
                return_value={
                    "ChallengeName": "NEW_PASSWORD_REQUIRED",
                    "Session": session_token,
                },
            ),
            patch(
                "app.routes.auth.respond_to_new_password_challenge",
                return_value={"AuthenticationResult": self.auth_result},
            ),
            patch(
                "app.routes.auth.verify_cognito_access_token",
                return_value=self.claims,
            ),
            patch(
                "app.routes.auth.get_user_by_cognito_sub",
                return_value=dict(self.pending_user),
            ),
            patch("app.services.audit.dynamodb_client") as mock_ddb_client,
        ):
            login_resp = self.client.post(
                "/auth/invite/login",
                json={
                    "username": "alice@example.com",
                    "temporary_password": "TempPassword!123",
                },
            )
            self.assertEqual(login_resp.status_code, 200)
            self.assertEqual(login_resp.json()["challenge"], "NEW_PASSWORD_REQUIRED")
            self.assertEqual(login_resp.json()["session"], session_token)

            complete_resp = self.client.post(
                "/auth/invite/complete",
                json={
                    "username": "alice@example.com",
                    "session": session_token,
                    "new_password": "NewStrongPassword!123",
                },
            )
            self.assertEqual(complete_resp.status_code, 200)
            body = complete_resp.json()
            self.assertEqual(body["message"], "Invitation accepted. Account activated.")
            self.assertEqual(body["status"], "ACTIVE")
            self.assertEqual(body["user_id"], "user-123")
            self.assertEqual(body["access_token"], self.auth_result["AccessToken"])

            mock_ddb_client.transact_write_items.assert_called_once()

    def test_retry_after_successful_activation_is_idempotent_and_requires_valid_token(self):
        # Retrying /auth/invite/activate without or with invalid token must fail
        no_auth_resp = self.client.post("/auth/invite/activate")
        self.assertIn(no_auth_resp.status_code, (401, 403))

        with patch(
            "app.routes.auth.verify_cognito_access_token",
            side_effect=HTTPException(status_code=401, detail="Invalid or expired Cognito token"),
        ):
            bad_tok_resp = self.client.post(
                "/auth/invite/activate",
                headers={"Authorization": "Bearer invalid-token"},
            )
            self.assertEqual(bad_tok_resp.status_code, 401)

        # Valid Cognito access token retry for an invited user (has invitation_accepted_at) returns idempotent 200 without duplicate writes
        with (
            patch(
                "app.routes.auth.verify_cognito_access_token",
                return_value=self.claims,
            ),
            patch(
                "app.routes.auth.get_user_by_cognito_sub",
                return_value=dict(self.invited_active_user),
            ),
            patch("app.services.audit.dynamodb_client") as mock_ddb_client,
        ):
            retry_activate = self.client.post(
                "/auth/invite/activate",
                headers={"Authorization": f"Bearer {self.auth_result['AccessToken']}"},
            )
            self.assertEqual(retry_activate.status_code, 200)
            self.assertEqual(retry_activate.json()["message"], "Account already active.")
            self.assertEqual(retry_activate.json()["status"], "ACTIVE")
            mock_ddb_client.transact_write_items.assert_not_called()

    def test_ordinary_active_account_rejected(self):
        with (
            patch(
                "app.routes.auth.initiate_password_auth",
                return_value={"AuthenticationResult": self.auth_result},
            ),
            patch(
                "app.routes.auth.verify_cognito_access_token",
                return_value=self.claims,
            ),
            patch(
                "app.routes.auth.get_user_by_cognito_sub",
                return_value=dict(self.ordinary_active_user),
            ),
            patch("app.services.audit.dynamodb_client") as mock_ddb_client,
        ):
            login_resp = self.client.post(
                "/auth/invite/login",
                json={
                    "username": "alice@example.com",
                    "temporary_password": "NormalPassword!123",
                },
            )
            self.assertEqual(login_resp.status_code, 403)
            self.assertNotIn("access_token", login_resp.json())

            activate_resp = self.client.post(
                "/auth/invite/activate",
                headers={"Authorization": f"Bearer {self.auth_result['AccessToken']}"},
            )
            self.assertEqual(activate_resp.status_code, 403)
            mock_ddb_client.transact_write_items.assert_not_called()

    def test_inactive_account_rejected(self):
        session_token = "cognito-session-" + ("z" * 20)

        with (
            patch(
                "app.routes.auth.respond_to_new_password_challenge",
                return_value={"AuthenticationResult": self.auth_result},
            ),
            patch(
                "app.routes.auth.verify_cognito_access_token",
                return_value=self.claims,
            ),
            patch(
                "app.routes.auth.get_user_by_cognito_sub",
                return_value=dict(self.inactive_user),
            ),
            patch("app.services.audit.dynamodb_client") as mock_ddb_client,
        ):
            resp = self.client.post(
                "/auth/invite/complete",
                json={
                    "username": "alice@example.com",
                    "session": session_token,
                    "new_password": "NewStrongPassword!123",
                },
            )
            self.assertEqual(resp.status_code, 403)
            mock_ddb_client.transact_write_items.assert_not_called()

    def test_concurrent_activation_attempts(self):
        # Race loser sees TransactionCanceledException(ConditionalCheckFailed);
        # if concurrent winner set ACTIVE + invitation_accepted_at -> idempotent 200, no duplicate audit
        with (
            patch(
                "app.routes.auth.verify_cognito_access_token",
                return_value=self.claims,
            ),
            patch(
                "app.routes.auth.get_user_by_cognito_sub",
                side_effect=[dict(self.pending_user), dict(self.invited_active_user)],
            ),
            patch("app.services.audit.dynamodb_client") as mock_ddb_client,
        ):
            mock_ddb_client.transact_write_items.side_effect = _make_client_error(
                "TransactionCanceledException",
                "Transaction cancelled",
                [{"Code": "ConditionalCheckFailed"}, {"Code": "None"}],
            )
            resp = self.client.post(
                "/auth/invite/activate",
                headers={"Authorization": f"Bearer {self.auth_result['AccessToken']}"},
            )
            self.assertEqual(resp.status_code, 200)
            self.assertEqual(resp.json()["message"], "Account already active.")
            mock_ddb_client.transact_write_items.assert_called_once()

        # If user became INACTIVE concurrently -> 403
        with (
            patch(
                "app.routes.auth.verify_cognito_access_token",
                return_value=self.claims,
            ),
            patch(
                "app.routes.auth.get_user_by_cognito_sub",
                side_effect=[dict(self.pending_user), dict(self.inactive_user)],
            ),
            patch("app.services.audit.dynamodb_client") as mock_ddb_client,
        ):
            mock_ddb_client.transact_write_items.side_effect = _make_client_error(
                "TransactionCanceledException",
                "Transaction cancelled",
                [{"Code": "ConditionalCheckFailed"}, {"Code": "None"}],
            )
            resp = self.client.post(
                "/auth/invite/activate",
                headers={"Authorization": f"Bearer {self.auth_result['AccessToken']}"},
            )
            self.assertEqual(resp.status_code, 403)

    def test_failed_transaction_recovery(self):
        session_token = "cognito-session-" + ("y" * 20)
        new_password = "RecoveredPassword!123"

        # Step 1: Cognito accepts password, DynamoDB transaction fails
        with (
            patch(
                "app.routes.auth.respond_to_new_password_challenge",
                return_value={"AuthenticationResult": self.auth_result},
            ),
            patch(
                "app.routes.auth.verify_cognito_access_token",
                return_value=self.claims,
            ),
            patch(
                "app.routes.auth.get_user_by_cognito_sub",
                return_value=dict(self.pending_user),
            ),
            patch("app.services.audit.dynamodb_client") as mock_ddb_client,
        ):
            mock_ddb_client.transact_write_items.side_effect = _make_client_error(
                "InternalServerError", "DynamoDB unavailable"
            )
            with self.assertLogs("app.routes.auth", level=logging.ERROR) as logs:
                resp = self.client.post(
                    "/auth/invite/complete",
                    json={
                        "username": "cognito-uuid-alice",
                        "session": session_token,
                        "new_password": new_password,
                    },
                )

            self.assertEqual(resp.status_code, 503)
            log_text = "\n".join(logs.output)
            self.assertNotIn(new_password, log_text)
            self.assertNotIn(session_token, log_text)
            self.assertNotIn(self.auth_result["AccessToken"], log_text)

        # Step 2: Recovery while still PENDING succeeds atomically; subsequent retry is idempotent (no duplicate audit)
        with (
            patch(
                "app.routes.auth.initiate_password_auth",
                return_value={"AuthenticationResult": self.auth_result},
            ),
            patch(
                "app.routes.auth.verify_cognito_access_token",
                return_value=self.claims,
            ),
            patch(
                "app.routes.auth.get_user_by_cognito_sub",
                side_effect=[dict(self.pending_user), dict(self.invited_active_user)],
            ),
            patch("app.services.audit.dynamodb_client") as mock_ddb_client,
        ):
            retry_resp = self.client.post(
                "/auth/invite/login",
                json={
                    "username": "alice@example.com",
                    "temporary_password": new_password,
                },
            )
            self.assertEqual(retry_resp.status_code, 200)
            self.assertEqual(retry_resp.json()["message"], "Invitation accepted. Account activated.")
            self.assertEqual(retry_resp.json()["status"], "ACTIVE")
            self.assertEqual(mock_ddb_client.transact_write_items.call_count, 1)

            second_retry = self.client.post(
                "/auth/invite/login",
                json={
                    "username": "alice@example.com",
                    "temporary_password": new_password,
                },
            )
            self.assertEqual(second_retry.status_code, 200)
            self.assertEqual(second_retry.json()["message"], "Account already active.")
            self.assertEqual(mock_ddb_client.transact_write_items.call_count, 1)

    def test_optional_or_differently_formatted_username_claim_uses_sub(self):
        session_token = "cognito-session-" + ("u" * 20)
        claims_without_username = {
            "sub": "sub-alice-123",
            "token_use": "access",
            "client_id": os.environ["COGNITO_CLIENT_ID"],
        }
        claims_different_username = {
            "sub": "sub-alice-123",
            "username": "alice@example.com",
            "token_use": "access",
            "client_id": os.environ["COGNITO_CLIENT_ID"],
        }

        for test_claims in (claims_without_username, claims_different_username):
            with (
                patch(
                    "app.routes.auth.respond_to_new_password_challenge",
                    return_value={"AuthenticationResult": self.auth_result},
                ),
                patch(
                    "app.routes.auth.verify_cognito_access_token",
                    return_value=test_claims,
                ),
                patch(
                    "app.routes.auth.get_user_by_cognito_sub",
                    return_value=dict(self.pending_user),
                ),
                patch("app.services.audit.dynamodb_client") as mock_ddb_client,
            ):
                resp = self.client.post(
                    "/auth/invite/complete",
                    json={
                        "username": "alice@example.com",
                        "session": session_token,
                        "new_password": "NewStrongPassword!123",
                    },
                )
                self.assertEqual(resp.status_code, 200)
                self.assertEqual(resp.json()["user_id"], "user-123")
                mock_ddb_client.transact_write_items.assert_called_once()

    def test_identity_mismatch_rejected(self):
        session_token = "cognito-session-" + ("m" * 20)
        with (
            patch(
                "app.routes.auth.respond_to_new_password_challenge",
                return_value={"AuthenticationResult": self.auth_result},
            ),
            patch(
                "app.routes.auth.verify_cognito_access_token",
                return_value=self.claims,
            ),
            patch(
                "app.routes.auth.get_user_by_cognito_sub",
                return_value=dict(self.pending_user),
            ),
            patch("app.services.audit.dynamodb_client") as mock_ddb_client,
        ):
            resp = self.client.post(
                "/auth/invite/complete",
                json={
                    "username": "other-user@example.com",
                    "session": session_token,
                    "new_password": "NewStrongPassword!123",
                },
            )
            self.assertEqual(resp.status_code, 403)
            mock_ddb_client.transact_write_items.assert_not_called()

    def test_mfa_challenge_flow_after_new_password(self):
        session_1 = "cognito-session-step1-" + ("a" * 16)
        session_2 = "cognito-session-step2-" + ("b" * 16)

        with (
            patch(
                "app.routes.auth.respond_to_new_password_challenge",
                return_value={
                    "ChallengeName": "SOFTWARE_TOKEN_MFA",
                    "Session": session_2,
                },
            ),
            patch(
                "app.routes.auth.respond_to_mfa_challenge",
                return_value={"AuthenticationResult": self.auth_result},
            ) as mock_mfa_call,
            patch(
                "app.routes.auth.verify_cognito_access_token",
                return_value=self.claims,
            ),
            patch(
                "app.routes.auth.get_user_by_cognito_sub",
                return_value=dict(self.pending_user),
            ),
            patch("app.services.audit.dynamodb_client") as mock_ddb_client,
        ):
            resp_complete = self.client.post(
                "/auth/invite/complete",
                json={
                    "username": "alice@example.com",
                    "session": session_1,
                    "new_password": "NewStrongPassword!123",
                },
            )
            self.assertEqual(resp_complete.status_code, 200)
            self.assertEqual(resp_complete.json()["challenge"], "SOFTWARE_TOKEN_MFA")
            self.assertEqual(resp_complete.json()["session"], session_2)
            mock_ddb_client.transact_write_items.assert_not_called()

            resp_mfa = self.client.post(
                "/auth/invite/mfa",
                json={
                    "username": "alice@example.com",
                    "session": session_2,
                    "code": "123456",
                },
            )
            self.assertEqual(resp_mfa.status_code, 200)
            self.assertEqual(resp_mfa.json()["status"], "ACTIVE")
            self.assertEqual(resp_mfa.json()["access_token"], self.auth_result["AccessToken"])
            mock_mfa_call.assert_called_once_with(
                username="alice@example.com",
                session=session_2,
                mfa_code="123456",
            )
            mock_ddb_client.transact_write_items.assert_called_once()

    def test_password_validation_and_safe_error_logging(self):
        session_token = "cognito-session-" + ("s" * 20)

        for bad_pw in ["short", "        ", " Password123!", "Pass\nword123!"]:
            resp = self.client.post(
                "/auth/invite/complete",
                json={
                    "username": "alice@example.com",
                    "session": session_token,
                    "new_password": bad_pw,
                },
            )
            self.assertEqual(resp.status_code, 422)

        with patch(
            "app.routes.auth.initiate_password_auth",
            side_effect=_make_client_error("NotAuthorizedException", "Incorrect username or password"),
        ):
            with self.assertLogs("app.routes.auth", level=logging.WARNING) as logs:
                resp = self.client.post(
                    "/auth/invite/login",
                    json={
                        "username": "alice@example.com",
                        "temporary_password": "SecretTempPassword!99",
                    },
                )
            self.assertEqual(resp.status_code, 401)
            self.assertEqual(resp.json()["detail"], "Invalid credentials or authentication failed")
            self.assertNotIn("SecretTempPassword!99", "\n".join(logs.output))


if __name__ == "__main__":
    unittest.main()
