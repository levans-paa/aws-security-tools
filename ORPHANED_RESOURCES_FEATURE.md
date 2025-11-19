# Orphaned Resources Cost Optimization Feature

## Overview
Comprehensive cost optimization module that identifies and calculates savings for unused AWS resources across multiple categories.

## Resources Analyzed

### 1. **Unattached EBS Volumes**
- Detects volumes in 'available' state
- Calculates cost based on volume type (gp3: $0.08/GB, gp2: $0.10/GB, io1/io2: $0.125/GB)
- Recommendation: Delete or create snapshots if data needed

### 2. **Unassociated Elastic IPs**
- Finds EIPs not attached to instances or network interfaces
- Cost: $3.65/month per unused EIP ($0.005/hour)
- Recommendation: Release unassociated Elastic IPs

### 3. **Unused Security Groups**
- Identifies security groups not referenced by instances or ENIs
- No direct cost but reduces attack surface
- Excludes default security groups
- Recommendation: Delete to reduce complexity

### 4. **Large CloudWatch Log Groups**
- Finds log groups > 1GB in size
- Cost: $0.50/GB/month for log storage
- Assumes 70% optimization potential through retention policies
- Recommendation: Set retention policies and export to S3

### 5. **Unused Load Balancers**
- Detects ALBs/NLBs with no healthy targets
- Cost: ~$16/month per unused load balancer
- Recommendation: Delete load balancers with no healthy targets

### 6. **Old RDS Snapshots**
- Finds manual snapshots older than 90 days
- Cost: $0.095/GB/month for snapshot storage
- Recommendation: Delete old snapshots if not needed

### 7. **Unused NAT Gateways**
- Identifies NAT gateways not referenced in route tables
- Cost: $32.85/month per unused NAT gateway ($0.045/hour)
- Recommendation: Delete unreferenced NAT gateways

## Integration Points

### Multi-Account Assessment
- Automatically runs during `multi-account-assessment.py`
- Integrates with existing resource inventory checks
- Preserves backward compatibility with legacy checks

### Enhanced Reporting
- Orphaned resources appear as findings in enhanced reports
- Risk scoring based on monthly savings potential
- Severity: HIGH if >$50/month, MEDIUM otherwise
- Includes resource counts and specific recommendations

### HTML Dashboard
- New "Cost Analysis" tab shows orphaned resources savings
- Visual breakdown by resource type
- Monthly savings calculations
- Resource counts for each category

## Usage

### Standalone Analysis
```bash
python3 orphaned_resources.py
```

### Integrated Assessment
```bash
# Multi-account assessment (includes orphaned resources)
python3 multi-account-assessment.py --output summary

# Generate enhanced report with cost analysis
make report
```

## Test Results
In test account (us-east-1):
- **1 unused load balancer**: $16.00/month savings
- **1 old RDS snapshot**: $1.90/month savings  
- **1 unused security group**: Security benefit
- **Total potential savings**: $17.90/month

## Technical Implementation

### OrphanedResourcesAnalyzer Class
- Session-based AWS client management
- Region-specific analysis
- Error handling for missing permissions
- Structured JSON output format

### Cost Calculations
- Based on current AWS pricing (as of Nov 2025)
- Conservative estimates for optimization potential
- Monthly cost projections from hourly rates

### Report Integration
- Extends existing `enhance_findings()` method
- Adds orphaned resources to findings list
- Updates HTML template for cost visualization
- Maintains existing report structure

## Future Enhancements
- CloudFormation stack drift detection
- Unused Lambda functions analysis
- Idle RDS instances identification
- S3 bucket lifecycle optimization
- Reserved Instance utilization analysis
