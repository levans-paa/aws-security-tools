#!/bin/bash

# Simple AWS Credentials Configuration Script
# This script helps configure AWS credentials for the security assessment tool

set -e

echo "🔐 AWS Credentials Configuration"
echo "==============================="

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
echo "🔧 Enter your AWS credentials:"
echo "============================="

read -p "AWS Access Key ID: " AWS_ACCESS_KEY_ID
read -p "AWS Secret Access Key: " AWS_SECRET_ACCESS_KEY
read -p "Default region (default: us-east-1): " AWS_DEFAULT_REGION
AWS_DEFAULT_REGION=${AWS_DEFAULT_REGION:-us-east-1}
read -p "Default output format (default: json): " AWS_DEFAULT_OUTPUT
AWS_DEFAULT_OUTPUT=${AWS_DEFAULT_OUTPUT:-json}

# Configure AWS CLI
echo ""
echo "⚙️  Configuring AWS CLI..."

aws configure set aws_access_key_id "$AWS_ACCESS_KEY_ID"
aws configure set aws_secret_access_key "$AWS_SECRET_ACCESS_KEY"
aws configure set default_region "$AWS_DEFAULT_REGION"
aws configure set default_output "$AWS_DEFAULT_OUTPUT"

echo "✅ AWS CLI configured successfully!"

# Test the configuration
echo ""
echo "🔍 Testing configuration..."

if aws sts get-caller-identity >/dev/null 2>&1; then
    echo "✅ AWS credentials are working correctly!"
    IDENTITY=$(aws sts get-caller-identity --query Arn --output text)
    echo "   Identity: $IDENTITY"
else
    echo "❌ AWS credentials are not working."
    echo "   Please check your credentials and try again."
    exit 1
fi

echo ""
echo "🚀 You're ready to use the AWS Security Assessment Tool!"
echo "   Run: ./security-assessment.py"