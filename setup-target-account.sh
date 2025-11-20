#!/bin/bash

# Target Account Setup Script
# This script sets up the SecurityAuditRole in a target account for cross-account access

set -e

echo "🏢 Target Account Setup"
echo "======================="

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

# Get user input
echo ""
echo "🔧 Configuration:"
echo "================="

read -p "Enter the account ID where the security assessment user resides: " SOURCE_ACCOUNT_ID
read -p "Enter role name for security assessment (default: SecurityAuditRole): " ROLE_NAME
ROLE_NAME=${ROLE_NAME:-SecurityAuditRole}
read -p "Enter external ID for cross-account access: " EXTERNAL_ID

echo ""
echo "📋 Summary of changes to be made:"
echo "  - Create role: $ROLE_NAME"
echo "  - Source account: $SOURCE_ACCOUNT_ID"
echo "  - External ID: $EXTERNAL_ID"

read -p "Continue with setup? (y/N): " -n 1 -r
echo
if [[ ! $REPLY =~ ^[Yy]$ ]]; then
    echo "Setup cancelled."
    exit 0
fi

# Create temporary files
TEMP_DIR=$(mktemp -d)
TRUST_POLICY_FILE="$TEMP_DIR/trust-policy.json"
ROLE_POLICY_FILE="$TEMP_DIR/role-policy.json"

# Cleanup function
cleanup() {
    rm -rf "$TEMP_DIR"
}
trap cleanup EXIT

# Create trust policy
cat > "$TRUST_POLICY_FILE" << EOF
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Principal": {
        "AWS": "arn:aws:iam::$SOURCE_ACCOUNT_ID:root"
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

# Create role
echo ""
echo "🔧 Creating role in target account..."

if aws iam create-role --role-name "$ROLE_NAME" --assume-role-policy-document file://"$TRUST_POLICY_FILE" 2>/dev/null; then
    echo "✅ Role created successfully"
else
    echo "⚠️  Role may already exist, continuing..."
fi

# Attach role policy
echo "Attaching role policy..."
aws iam put-role-policy --role-name "$ROLE_NAME" --policy-name SecurityAuditPolicy --policy-document file://"$ROLE_POLICY_FILE"
echo "✅ Role policy attached"

echo ""
echo "✅ Target Account Setup Complete!"
echo "================================="
echo ""
echo "Next steps:"
echo "1. Update your config.yaml with this account's details:"
echo "   - name: \"target-account-name\""
echo "     role_arn: \"arn:aws:iam::$(aws sts get-caller-identity --query Account --output text):role/$ROLE_NAME\""
echo "     external_id: \"$EXTERNAL_ID\""
echo "     regions: [\"us-east-1\"]"
echo ""
echo "2. Run the multi-account assessment:"
echo "   python3 multi-account-assessment.py"