#!/bin/bash
set -e

echo "🛡️  AWS Security Assessment Tools - Quick Setup"
echo "=============================================="

# Check if Python 3 is installed
if ! command -v python3 &> /dev/null; then
    echo "❌ Python 3 is required but not installed."
    echo "Please install Python 3 and try again."
    exit 1
fi

# Check if pip is installed
if ! command -v pip3 &> /dev/null; then
    echo "❌ pip3 is required but not installed."
    echo "Please install pip3 and try again."
    exit 1
fi

# Create virtual environment if it doesn't exist
if [ ! -d "venv" ]; then
    echo "📦 Creating virtual environment..."
    python3 -m venv venv
fi

# Activate virtual environment
echo "📦 Activating virtual environment..."
source venv/bin/activate

# Install dependencies
echo "📦 Installing Python dependencies..."
pip install -r requirements.txt

# Check if AWS CLI is installed
if ! command -v aws &> /dev/null; then
    echo "⚠️  AWS CLI not found. Installing..."
    if [[ "$OSTYPE" == "darwin"* ]]; then
        # macOS
        if command -v brew &> /dev/null; then
            brew install awscli
        else
            echo "Please install AWS CLI manually: https://aws.amazon.com/cli/"
            exit 1
        fi
    elif [[ "$OSTYPE" == "linux-gnu"* ]]; then
        # Linux
        curl "https://awscli.amazonaws.com/awscli-exe-linux-x86_64.zip" -o "awscliv2.zip"
        unzip awscliv2.zip
        sudo ./aws/install
        rm -rf aws awscliv2.zip
    else
        echo "Please install AWS CLI manually: https://aws.amazon.com/cli/"
        exit 1
    fi
fi

# Create config file if it doesn't exist
if [ ! -f "config.yaml" ]; then
    echo "⚙️  Creating configuration file..."
    cp config.example.yaml config.yaml
    echo "✅ Created config.yaml from example"
fi

# Check AWS credentials
echo "🔑 Checking AWS credentials..."
if aws sts get-caller-identity &> /dev/null; then
    echo "✅ AWS credentials configured"
    ACCOUNT_ID=$(aws sts get-caller-identity --query Account --output text)
    echo "   Current account: $ACCOUNT_ID"
else
    echo "⚠️  AWS credentials not configured"
    echo "   Run: aws configure"
    echo "   Or set environment variables: AWS_ACCESS_KEY_ID, AWS_SECRET_ACCESS_KEY"
fi

# Make scripts executable
chmod +x security-assessment.py
chmod +x enhanced_report.py
chmod +x multi-account-assessment.py

echo ""
echo "🚀 Setup complete! Quick start commands:"
echo ""
echo "   # Activate virtual environment first:"
echo "   source venv/bin/activate"
echo ""
echo "   # Then run your scripts:"
echo "   ./security-assessment.py                    # Single account scan"
echo "   ./multi-account-assessment.py --output summary  # Multi-account scan"
echo "   ./enhanced_report.py                       # Generate enhanced report"
echo ""
echo "📖 Edit config.yaml to add your account details"
echo "🔒 Review IAM permissions in cost-analysis-role-policy.json"
