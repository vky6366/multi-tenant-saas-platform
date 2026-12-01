import os
import boto3

AWS_REGION = os.getenv("AWS_REGION", "ap-south-1")

# Local development uses the AWS CLI profile.
# Render uses environment-based AWS credentials.
if os.getenv("RENDER"):
    session = boto3.Session(region_name=AWS_REGION)
else:
    session = boto3.Session(
        profile_name="saas-dev",
        region_name=AWS_REGION
    )

dynamodb = session.resource("dynamodb")

tenants_table = dynamodb.Table("Tenants")
users_table = dynamodb.Table("User")