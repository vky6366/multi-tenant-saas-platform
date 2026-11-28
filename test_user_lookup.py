from app.database.dynamodb import get_user_by_cognito_sub

cognito_sub = "11937d8a-f0c1-7036-ea51-7b849bf9f54b"

user = get_user_by_cognito_sub(cognito_sub)

if user:
    print("User found!")
    print("Email:", user["email"])
    print("Tenant:", user["tenant_id"])
    print("Role:", user["role"])
else:
    print("User not found or duplicate identity mapping.")