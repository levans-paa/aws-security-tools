#!/bin/bash

# AWS Security Assessment Tool Bootstrap Script
# This script helps set up the necessary AWS profiles and permissions

set -e

echo "🛡️  AWS Security Assessment Tool Bootstrap"
echo "=========================================="

# Function to check if a command exists
command_exists() {
    command -v "$1" >/dev/null 2>&1
}

# Check prerequisites
echo "🔍 Checking prerequisites..."

if ! command_exists aws; then
    echo "❌ AWS CLI is required but not installed."
    echo "Please install AWS CLI and try again."
    exit 1
fi

if ! command_exists jq; then
    echo "⚠️  jq is recommended for JSON processing."
    echo "You may want to install it for better output formatting."
fi

# Get current account ID
CURRENT_ACCOUNT=$(aws sts get-caller-identity --query Account --output text 2>/dev/null) || {
    echo "❌ Unable to get AWS account ID. Please configure AWS credentials first."
    echo "Run: aws configure"
    exit 1
}

echo "✅ Current account: $CURRENT_ACCOUNT"

# Ask for user input
echo ""
echo "🔧 Configuration"
echo "================"

read -p "Enter IAM user name for security assessment (default: security-assessment-user): " IAM_USER
IAM_USER=${IAM_USER:-security-assessment-user}

read -p "Enter role name for security assessment (default: SecurityAuditRole): " ROLE_NAME
ROLE_NAME=${ROLE_NAME:-SecurityAuditRole}

read -p "Enter external ID for cross-account access (default: security-assessment-external-id): " EXTERNAL_ID
EXTERNAL_ID=${EXTERNAL_ID:-security-assessment-external-id}

echo ""
echo "📋 Summary of changes to be made:"
echo "  - Create IAM user: $IAM_USER"
echo "  - Create role: $ROLE_NAME"
echo "  - External ID: $EXTERNAL_ID"
echo "  - Current account: $CURRENT_ACCOUNT"

read -p "Continue with setup? (y/N): " -n 1 -r
echo
if [[ ! $REPLY =~ ^[Yy]$ ]]; then
    echo "Setup cancelled."
    exit 0
fi

# Create temporary files
TEMP_DIR=$(mktemp -d)
USER_POLICY_FILE="$TEMP_DIR/user-policy.json"
TRUST_POLICY_FILE="$TEMP_DIR/trust-policy.json"
ROLE_POLICY_FILE="$TEMP_DIR/role-policy.json"

# Cleanup function
cleanup() {
    rm -rf "$TEMP_DIR"
}
trap cleanup EXIT

# Create user policy
cat > "$USER_POLICY_FILE" << EOF
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": "sts:AssumeRole",
      "Resource": "arn:aws:iam::*:role/$ROLE_NAME"
    }
  ]
}
EOF

# Create trust policy
cat > "$TRUST_POLICY_FILE" << EOF
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Principal": {
        "AWS": "arn:aws:iam::$CURRENT_ACCOUNT:root"
      },
      "Action": "sts:AssumeRole",
      "Condition": {
        "StringEquals": {
          "sts:ExternalId": "$EXTERNAL_ID"
        }
      }
    }
  ]
}
EOF

# Copy role policy from existing file
if [ -f "cost-analysis-role-policy.json" ]; then
    cp cost-analysis-role-policy.json "$ROLE_POLICY_FILE"
else
    # Create a basic role policy if the file doesn't exist
    cat > "$ROLE_POLICY_FILE" << EOF
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": [
        "ec2:Describe*",
        "iam:List*",
        "iam:Get*",
        "s3:ListAllMyBuckets",
        "s3:GetBucketLocation"
      ],
      "Resource": "*"
    }
  ]
}
EOF
fi

echo ""
echo "🔧 Creating IAM user and policies..."

# Create IAM user
echo "Creating IAM user: $IAM_USER"
if aws iam create-user --user-name "$IAM_USER" 2>/dev/null; then
    echo "✅ User created successfully"
else
    echo "⚠️  User may already exist, continuing..."
fi

# Attach user policy
echo "Attaching user policy..."
aws iam put-user-policy --user-name "$IAM_USER" --policy-name AssumeRolePolicy --policy-document file://"$USER_POLICY_FILE"
echo "✅ User policy attached"

# Create access keys
echo "Creating access keys..."
ACCESS_KEY_RESPONSE=$(aws iam create-access-key --user-name "$IAM_USER")
ACCESS_KEY_ID=$(echo "$ACCESS_KEY_RESPONSE" | jq -r '.AccessKey.AccessKeyId')
SECRET_ACCESS_KEY=$(echo "$ACCESS_KEY_RESPONSE" | jq -r '.AccessKey.SecretAccessKey')

echo ""
echo "🔑 Access Keys Generated"
echo "========================"
echo "Access Key ID: $ACCESS_KEY_ID"
echo "Secret Access Key: $SECRET_ACCESS_KEY"
echo ""
echo "⚠️  Save these credentials securely! They will not be shown again."

# Create role
echo ""
echo "🔧 Creating role in current account..."

if aws iam create-role --role-name "$ROLE_NAME" --assume-role-policy-document file://"$TRUST_POLICY_FILE" 2>/dev/null; then
    echo "✅ Role created successfully"
else
    echo "⚠️  Role may already exist, continuing..."
fi

# Attach role policy
echo "Attaching role policy..."
aws iam put-role-policy --role-name "$ROLE_NAME" --policy-name SecurityAuditPolicy --policy-document file://"$ROLE_POLICY_FILE"
echo "✅ Role policy attached"

# Create config.yaml
echo ""
echo "⚙️  Creating config.yaml..."

cat > config.yaml << EOF
accounts:
  - name: "current-account"
    role_arn: "arn:aws:iam::$CURRENT_ACCOUNT:role/$ROLE_NAME"
    external_id: "$EXTERNAL_ID"
    regions: ["us-east-1"]

assessment:
  cis_checks:
    - "1.2_root_mfa"
    - "1.4_access_key_rotation"
    - "2.2.1_ebs_encryption"
    - "2.9_vpc_flow_logs"
    - "4.1_security_groups"
  
  resource_inventory:
    enabled: true

output:
  format: "json"
  save_to_file: true
  file_prefix: "security-assessment"
  include_timestamp: true
EOF

echo "✅ config.yaml created"

# Instructions for next steps
echo ""
echo "✅ Setup Complete!"
echo "=================="
echo ""
echo "Next steps:"
echo "1. Configure your AWS CLI with the new credentials:"
echo "   aws configure --profile security-assessment"
echo "   (Use the access key ID and secret access key generated above)"
echo ""
echo "2. For multi-account setup, repeat these steps in each target account:"
echo "   - Run this script in each account"
echo "   - Update config.yaml with all account details"
echo ""
echo "3. Test your setup:"
echo "   python3 security-assessment.py"
echo "   python3 multi-account-assessment.py"
echo ""
echo "🔒 Security Notes:"
echo "  - Store your access keys securely"
echo "  - Use unique external IDs for each deployment"
echo "  - Regularly rotate your access keys"
echo "  - Monitor CloudTrail logs for role assumption activities"
echo ""
echo "For detailed instructions, see AWS_SETUP_GUIDE.md"