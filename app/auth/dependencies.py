from fastapi import Request, HTTPException, status
from app.database.dynamodb import get_user_by_cognito_sub


async def get_current_user(request: Request):
    # 1. Get authenticated identity from server-side session
    session_user = request.session.get("user")

    if not session_user:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Not authenticated"
        )

    cognito_sub = session_user.get("sub")

    if not cognito_sub:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid session"
        )

    # 2. Find the user in DynamoDB
    user = get_user_by_cognito_sub(cognito_sub)

    if not user:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="User is not associated with any tenant"
        )

    # 3. Check user status
    if user.get("status") != "ACTIVE":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="User account is inactive"
        )

    # 4. Return trusted user and tenant information
    return {
        "user_id": user["user_id"],
        "email": user["email"],
        "tenant_id": user["tenant_id"],
        "role": user["role"]
    }