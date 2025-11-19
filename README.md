# 🛡️ AWS Security Assessment Tools

> A comprehensive security assessment toolkit for AWS accounts featuring CIS benchmark compliance, threat intelligence, and resource inventory analysis.

---

## ✨ Features

🔍 **CIS Benchmark Compliance** - Automated checks against AWS CIS benchmarks  
🏢 **Multi-Account Support** - Assess multiple AWS accounts with cross-account role assumption  
🚨 **Threat Intelligence** - GuardDuty integration and suspicious activity detection  
📊 **Resource Inventory** - Identify untagged, orphaned, and cost-optimization opportunities  
⚙️ **Configurable Assessments** - YAML-based configuration for flexible scanning  
📄 **Multiple Output Formats** - JSON, summary, and timestamped reports

## 🚀 Quick Start

### 1️⃣ Install Dependencies
```bash
pip install -r requirements.txt
```

### 2️⃣ Configure AWS Credentials
```bash
aws configure
# or use AWS profiles, IAM roles, etc.
```

### 3️⃣ Setup Configuration
```bash
cp config.example.yaml config.yaml
# Edit config.yaml with your account details
```

### 4️⃣ Run Assessment
```bash
# 🔍 Single account assessment
python3 security-assessment.py

# 🏢 Multi-account assessment
python3 multi-account-assessment.py --output summary
```

## ⚙️ Configuration

### 🏗️ Account Setup

The `config.yaml` file supports multiple authentication methods:

```yaml
accounts:
  # 🔄 Cross-account role assumption
  - name: "production"
    role_arn: "arn:aws:iam::123456789012:role/SecurityAuditRole"
    external_id: "your-external-id"
    regions: ["us-east-1", "us-west-2"]
  
  # 👤 AWS profile
  - name: "staging"
    profile: "staging-profile"
    regions: ["us-east-1"]
  
  # 🔑 Default credentials
  - name: "current-account"
    regions: ["us-east-1"]
```

### 🔐 IAM Permissions

Create a read-only role with these permissions:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": [
        "ce:*",
        "config:*",
        "ec2:Describe*",
        "iam:List*",
        "iam:Get*",
        "s3:List*",
        "s3:Get*",
        "guardduty:List*",
        "guardduty:Get*",
        "cloudtrail:Describe*",
        "cloudtrail:LookupEvents",
        "securityhub:GetFindings",
        "inspector2:List*"
      ],
      "Resource": "*"
    }
  ]
}
```

## 💻 Usage Examples

### 🔍 Single Account Assessment
```bash
# Basic assessment
python3 security-assessment.py

# With specific AWS profile
python3 security-assessment.py my-profile
```

### 🏢 Multi-Account Assessment
```bash
# Assess all configured accounts
python3 multi-account-assessment.py --output summary

# Assess specific accounts
python3 multi-account-assessment.py --accounts production staging

# Full JSON output
python3 multi-account-assessment.py --output json

# Custom config file
python3 multi-account-assessment.py --config my-config.yaml
```

## ✅ CIS Benchmark Checks

Currently implemented CIS checks:

- **1.2** - MFA enabled for root account
- **1.4** - Access keys rotated within 90 days
- **2.2.1** - EBS volumes encrypted
- **2.9** - VPC Flow Logs enabled
- **4.1** - Security groups without unrestricted access

## 📊 Sample Output

### 📋 Summary Format
```
PRODUCTION:
  us-east-1: CIS 2✅/3❌ | Savings: $15.30/mo
  us-west-2: CIS 4✅/1❌ | Savings: $7.20/mo

STAGING:
  us-east-1: CIS 5✅/0❌ | Savings: $0.00/mo
```

### 📄 JSON Format
```json
{
  "assessment_timestamp": "2025-11-19T00:45:00",
  "accounts": {
    "production": {
      "regions": {
        "us-east-1": {
          "cis_benchmarks": {
            "1.2_root_mfa": {"status": "FAIL"},
            "2.2.1_ebs_encryption": {"status": "PASS"}
          },
          "inventory": {
            "untagged_instances": 3,
            "potential_monthly_savings": 15.30
          }
        }
      }
    }
  }
}
```

## 📁 Files

- `security-assessment.py` - Single account comprehensive assessment
- `multi-account-assessment.py` - Multi-account assessment framework
- `config.yaml` - Configuration file (create from example)
- `config.example.yaml` - Example configuration
- `cost-analysis-role-policy.json` - IAM policy for assessment role
- `cost-analysis-trust-policy.json` - Trust policy for cross-account access

## 🤝 Contributing

1. Fork the repository
2. Create a feature branch
3. Make your changes
4. Add tests if applicable
5. Submit a pull request

## 📜 License

MIT License - see LICENSE file for details.

## 🔒 Security

This tool requires read-only access to AWS resources. Never grant write permissions to assessment roles. Review all IAM policies before deployment.

## 🆘 Support

For issues and feature requests, please use the GitHub issue tracker.
