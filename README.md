# 🛡️ AWS Security Assessment Tools

> A comprehensive security assessment toolkit for AWS accounts featuring CIS benchmark compliance, threat intelligence, and resource inventory analysis.

---

## 🚀 Super Quick Start

### One-Command Setup
```bash
# Clone and setup everything
git clone <repo-url>
cd aws-security-tools
./setup.sh
```

### Interactive Launcher
```bash
# Easy menu-driven interface
./run.py
```

### Make Commands (Even Easier!)
```bash
make setup    # Install and configure
make scan     # Quick single account scan
make multi    # Multi-account assessment
make report   # Generate HTML report
make aws-setup # Bootstrap AWS user and role setup
make aws-credentials # Configure AWS credentials
make target-setup # Setup role in target account
```

## ✨ Features

🔍 **CIS Benchmark Compliance** - Automated checks against AWS CIS benchmarks  
🏢 **Multi-Account Support** - Assess multiple AWS accounts with cross-account role assumption  
🚨 **Threat Intelligence** - GuardDuty integration and suspicious activity detection  
📊 **Resource Inventory** - Identify untagged, orphaned, and cost-optimization opportunities  
⚙️ **Configurable Assessments** - YAML-based configuration for flexible scanning  
📄 **Enhanced Reporting** - Executive summaries, risk scoring, and prioritized remediation roadmaps  
📊 **Interactive Dashboard** - Charts and graphs for risk trends and compliance tracking  
🎯 **Actionable Intelligence** - Step-by-step remediation guides with business impact analysis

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

### 2️⃣ Alternative: Use Setup Scripts
```bash
# Configure AWS credentials with interactive script
make aws-credentials

# Bootstrap complete AWS setup (creates user, roles, etc.)
make aws-setup

# Setup role in target account for cross-account access
make target-setup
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

# 📊 Generate enhanced HTML report
python3 enhanced_report.py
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

Create a read-only role with these permissions for comprehensive security and cost analysis:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": [
        "ce:*",
        "cur:*",
        "budgets:*",
        "support:*",
        "compute-optimizer:*",
        "savingsplans:*",
        "pricing:*",
        "wellarchitected:*",
        "config:*",
        "ec2:Describe*",
        "rds:Describe*",
        "s3:List*",
        "s3:Get*",
        "elasticloadbalancing:Describe*",
        "cloudwatch:*",
        "lambda:List*",
        "lambda:Get*",
        "iam:List*",
        "iam:Get*",
        "organizations:*",
        "tag:*",
        "resource-groups:*"
      ],
      "Resource": "*"
    }
  ]
}
```

**Enhanced Cost Analysis Permissions:**
- **Cost Explorer**: Full access to cost and usage data
- **Budgets**: View budget configurations and alerts
- **Savings Plans**: Analyze savings opportunities
- **Pricing**: Access AWS pricing information
- **Compute Optimizer**: Get rightsizing recommendations
- **Trusted Advisor**: Cost optimization insights
- **Well-Architected**: Cost pillar assessments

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

### 📊 Enhanced Report Generation
```bash
# Generate enhanced report from existing assessment data
python3 enhanced_report.py

# Generate HTML report with interactive dashboard
python3 -c "
from enhanced_report import EnhancedSecurityReport
import json

# Load existing assessment data
with open('security-assessment_YYYYMMDD_HHMMSS.json', 'r') as f:
    data = json.load(f)

reporter = EnhancedSecurityReport()
enhanced_report = reporter.generate_enhanced_report(data)
html_file = reporter.generate_html_report(enhanced_report)
print(f'HTML report: {html_file}')
"
```

## 🚀 Enhanced Report Generation

### 📊 Automatic Report Generation
Enhanced reports are automatically generated when running assessments:

```bash
# Multi-account assessment automatically generates:
# 1. Raw JSON assessment data (root directory)
# 2. Enhanced JSON report with risk scoring (reports/ directory)
# 3. Interactive HTML dashboard (reports/ directory)
# 4. Auto-opens HTML report in browser

python3 multi-account-assessment.py --output summary
```

Output:
```
Results saved to: security-assessment_20251119_074422.json
Enhanced report saved to: reports/enhanced_security_report_20251119_074422.json
HTML report saved to: reports/security_report_20251119_074422.html
🌐 Opened report in browser
Risk Score: 5.8/10
Compliance: 68%
```

### 🎯 Manual Report Generation
Generate reports from existing assessment data:

```bash
# From existing JSON assessment file (auto-opens in browser)
python3 enhanced_report.py

# Or use make command
make report
```

### 📁 Report Organization
```
aws-security-tools/
├── security-assessment_*.json          # Raw assessment data
└── reports/
    ├── enhanced_security_report_*.json # Enhanced reports with risk scoring
    └── security_report_*.html          # Interactive HTML dashboards
```

### 📈 Report Features
- **Executive Dashboard**: Interactive charts showing risk trends and compliance metrics
- **Risk Scoring**: Weighted severity scoring (0-10 scale)
- **Compliance Tracking**: Percentage of checks passing
- **Prioritized Findings**: Sorted by risk score and business impact
- **Actionable Remediation**: Step-by-step implementation guides
- **Interactive Filtering**: Filter findings by severity level
- **Time-based Roadmap**: Immediate, short-term, and long-term actions
- **AWS Documentation Links**: Direct links to relevant AWS guides
- **Auto-Open**: Reports automatically open in your default browser

## ✅ CIS Benchmark Checks

Currently implemented CIS checks:

- **1.2** - MFA enabled for root account
- **1.4** - Access keys rotated within 90 days
- **2.2.1** - EBS volumes encrypted
- **2.9** - VPC Flow Logs enabled
- **4.1** - Security groups without unrestricted access

## 📊 Report Types

The tool generates three types of reports:

### 📋 Summary Report (Console Output)
Quick overview with pass/fail counts and cost savings:
```
PRODUCTION:
  us-east-1: CIS 2✅/3❌ | Savings: $15.30/mo
  us-west-2: CIS 4✅/1❌ | Savings: $7.20/mo
```

### 📄 Enhanced JSON Report
Comprehensive report with risk scoring and remediation guidance:
- Executive summary with overall risk score
- Detailed findings with business impact analysis
- Prioritized remediation roadmap
- Step-by-step remediation instructions

### 🌐 Interactive HTML Dashboard
Professional web-based report featuring:
- **Executive Dashboard** - Risk metrics and compliance overview with interactive charts
- **Visual Analytics** - Risk score trends and findings distribution graphs
- **Interactive Findings** - Filterable by severity with detailed remediation steps
- **Visual Roadmap** - Time-based action planning (immediate/short-term/long-term)
- **Responsive Design** - Works on desktop and mobile devices

## 📊 Sample Output

### 📋 Summary Format
```
PRODUCTION:
  us-east-1: CIS 2✅/3❌ | Savings: $15.30/mo
  us-west-2: CIS 4✅/1❌ | Savings: $7.20/mo

STAGING:
  us-east-1: CIS 5✅/0❌ | Savings: $0.00/mo
```

### 📄 Enhanced Report Format
```json
{
  "executive_summary": {
    "overall_risk_score": 5.8,
    "compliance_percentage": 0.0,
    "critical_findings": 0,
    "high_findings": 1,
    "high_priority_actions": 1
  },
  "findings": [
    {
      "id": "1.2_root_mfa",
      "title": "Enable MFA for Root Account",
      "severity": "HIGH",
      "risk_score": 9.0,
      "remediation_effort": "LOW",
      "business_impact": "Prevents account takeover and unauthorized access",
      "remediation_steps": [
        "Sign in to AWS Management Console as root user",
        "Navigate to IAM > Security credentials",
        "Assign MFA device (hardware token recommended)"
      ]
    }
  ],
  "remediation_roadmap": {
    "immediate_action_required": {
      "timeframe": "0-7 days",
      "count": 1
    }
  }
}
```

### 📄 Raw JSON Format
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
- `enhanced_report.py` - Enhanced reporting with risk scoring and remediation guidance
- `config.yaml` - Configuration file (create from example)
- `config.example.yaml` - Example configuration
- `cost-analysis-role-policy.json` - IAM policy for assessment role
- `cost-analysis-trust-policy.json` - Trust policy for cross-account access
- `bootstrap-aws-setup.sh` - Bootstrap AWS user and role setup
- `configure-aws-credentials.sh` - Configure AWS credentials
- `setup-target-account.sh` - Setup role in target account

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

## 🛠️ Setup Scripts

This repository includes several helper scripts to simplify AWS setup:

### `bootstrap-aws-setup.sh`
Automates the complete setup process:
- Creates an IAM user with appropriate permissions
- Generates static access keys for that user
- Creates the SecurityAuditRole with required permissions
- Sets up trust policy with external ID for cross-account access
- Creates a basic config.yaml file

Run with: `make aws-setup` or `./bootstrap-aws-setup.sh`

### `configure-aws-credentials.sh`
Simplifies AWS CLI credential configuration:
- Prompts for access key ID and secret access key
- Sets default region and output format
- Tests the configuration

Run with: `make aws-credentials` or `./configure-aws-credentials.sh`

### `setup-target-account.sh`
Sets up SecurityAuditRole in target accounts for cross-account access:
- Creates role with appropriate trust policy
- Attaches required permissions policy
- Provides instructions for updating config.yaml

Run with: `make target-setup` or `./setup-target-account.sh`
