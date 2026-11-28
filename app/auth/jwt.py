import jwt
from jwt import PyJWKClient
from fastapi import HTTPException, status

from app.config import (
    AWS_REGION,
    COGNITO_USER_POOL_ID,
    COGNITO_CLIENT_ID
)

COGNITO_ISSUER = (
    f"https://cognito-idp.{AWS_REGION}.amazonaws.com/"
    f"{COGNITO_USER_POOL_ID}"
)

JWKS_URL = f"{COGNITO_ISSUER}/.well-known/jwks.json"

jwks_client = PyJWKClient(JWKS_URL)


def verify_cognito_access_token(token: str):

    try:
        # Retrieve the public signing key using the JWT's key ID
        signing_key = jwks_client.get_signing_key_from_jwt(token)

        # Verify signature and standard JWT claims
        claims = jwt.decode(
            token,
            signing_key.key,
            algorithms=["RS256"],
            issuer=COGNITO_ISSUER,
            options={
                "verify_aud": False,
                "require": [
                    "exp",
                    "iat",
                    "sub",
                    "iss",
                    "token_use"
                ]
            }
        )

        # Cognito access-token-specific validation
        if claims.get("token_use") != "access":
            raise HTTPException(
                status_code=401,
                detail="An access token is required"
            )

        if claims.get("client_id") != COGNITO_CLIENT_ID:
            raise HTTPException(
                status_code=401,
                detail="Invalid Cognito app client"
            )

        return claims

    except HTTPException:
        raise

    except jwt.PyJWTError:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired Cognito token"
        )