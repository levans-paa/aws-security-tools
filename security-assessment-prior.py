#!/usr/bin/env python3
import boto3
import json
from datetime import datetime, timedelta

def cost_analysis(session):
    """Comprehensive cost analysis using Cost Explorer and Compute Optimizer"""
    try:
        ce_client = session.client('ce')
        
        # Get cost and usage for last 30 days
        end_date = datetime.now().strftime('%Y-%m-%d')
        start_date = (datetime.now() - timedelta(days=30)).strftime('%Y-%m-%d')
        
        cost_response = ce_client.get_cost_and_usage(
            TimePeriod={'Start': start_date, 'End': end_date},
            Granularity='MONTHLY',
            Metrics=['BlendedCost'],
            GroupBy=[{'Type': 'DIMENSION', 'Key': 'SERVICE'}]
        )
        
        # Parse cost data
        monthly_costs = {}
        total_cost = 0
        for result in cost_response['ResultsByTime']:
            for group in result['Groups']:
                service = group['Keys'][0]
                cost = float(group['Metrics']['BlendedCost']['Amount'])
                monthly_costs[service] = cost
                total_cost += cost
        
        # Get rightsizing recommendations
        rightsizing_recs = []
        try:
            rightsizing_response = ce_client.get_rightsizing_recommendation(
                Service='AmazonEC2'
            )
            for rec in rightsizing_response.get('RightsizingRecommendations', []):
                if rec.get('ModifyRecommendationDetail'):
                    savings = float(rec['ModifyRecommendationDetail']['EstimatedMonthlySavings'])
                    rightsizing_recs.append({
                        'instance_id': rec['CurrentInstance']['ResourceId'],
                        'current_type': rec['CurrentInstance']['InstanceType'],
                        'recommended_type': rec['ModifyRecommendationDetail']['TargetInstances'][0]['InstanceType'],
                        'monthly_savings': savings
                    })
        except Exception as e:
            print(f"Rightsizing recommendations not available: {e}")
        
        # Calculate total potential savings
        rightsizing_savings = sum(rec['monthly_savings'] for rec in rightsizing_recs)
        
        return {
            'monthly_cost_breakdown': monthly_costs,
            'total_monthly_cost': total_cost,
            'rightsizing_recommendations': rightsizing_recs,
            'potential_monthly_savings': {
                'rightsizing': rightsizing_savings,
                'total': rightsizing_savings
            },
            'top_cost_services': sorted(monthly_costs.items(), key=lambda x: x[1], reverse=True)[:5]
        }
        
    except Exception as e:
        return {
            'error': f'Cost analysis failed: {str(e)}',
            'monthly_cost_breakdown': {},
            'total_monthly_cost': 0,
            'potential_monthly_savings': {'total': 0}
        }

def security_assessment(profile=None):
    """Run comprehensive AWS security assessment with CIS benchmarks, threat intelligence, and resource inventory"""
    
    session = boto3.Session(profile_name=profile) if profile else boto3.Session()
    
    # Initialize clients
    securityhub = session.client('securityhub')
    config = session.client('config')
    support = session.client('support', region_name='us-east-1')
    inspector = session.client('inspector2')
    iam = session.client('iam')
    s3 = session.client('s3')
    ec2 = session.client('ec2')
    cloudtrail = session.client('cloudtrail')
    guardduty = session.client('guardduty')
    
    results = {
        'timestamp': datetime.now().isoformat(),
        'security_hub': {},
        'config_rules': {},
        'trusted_advisor': {},
        'inspector': {},
        'cis_benchmarks': {},
        'threat_intelligence': {},
        'resource_inventory': {}
    }
    
    # Existing checks (abbreviated for space)
    try:
        findings = securityhub.get_findings(
            Filters={'SeverityLabel': [{'Value': 'HIGH', 'Comparison': 'EQUALS'}]}
        )
        results['security_hub'] = {'high_severity_findings': len(findings['Findings'])}
    except Exception as e:
        results['security_hub']['error'] = str(e)
    
    try:
        compliance = config.get_compliance_summary_by_config_rule()
        results['config_rules'] = compliance['ComplianceSummary']
    except Exception as e:
        results['config_rules']['error'] = str(e)
    
    try:
        findings = inspector.list_findings(
            filterCriteria={'severity': [{'comparison': 'EQUALS', 'value': 'HIGH'}]}
        )
        results['inspector'] = {'high_severity_count': len(findings.get('findings', []))}
    except Exception as e:
        results['inspector']['error'] = str(e)
    
    # Enhanced CIS Benchmarks
    cis_results = {}
    
    # CIS 1.2 - MFA enabled for root account
    try:
        summary = iam.get_account_summary()
        mfa_devices = iam.list_mfa_devices()['MFADevices']
        root_mfa = any(device['UserName'] == 'root' for device in mfa_devices)
        
        cis_results['1.2_root_mfa'] = {
            'status': 'PASS' if root_mfa else 'FAIL',
            'description': 'MFA should be enabled for root account'
        }
    except Exception as e:
        cis_results['1.2_root_mfa'] = {'error': str(e)}
    
    # CIS 1.5-1.11 - Password policy
    try:
        policy = iam.get_account_password_policy()['PasswordPolicy']
        
        password_checks = {
            '1.5_password_length': policy.get('MinimumPasswordLength', 0) >= 14,
            '1.6_password_lowercase': policy.get('RequireLowercaseCharacters', False),
            '1.7_password_uppercase': policy.get('RequireUppercaseCharacters', False),
            '1.8_password_numbers': policy.get('RequireNumbers', False),
            '1.9_password_symbols': policy.get('RequireSymbols', False),
            '1.10_password_reuse': policy.get('PasswordReusePrevention', 0) >= 24,
            '1.11_password_expiry': policy.get('MaxPasswordAge', 999) <= 90
        }
        
        for check, passed in password_checks.items():
            cis_results[check] = {
                'status': 'PASS' if passed else 'FAIL',
                'description': f'Password policy requirement: {check.split("_")[1]}'
            }
    except Exception as e:
        cis_results['1.5_password_policy'] = {'error': str(e)}
    
    # CIS 2.2.1 - EBS encryption
    try:
        volumes = ec2.describe_volumes()['Volumes']
        unencrypted = [v['VolumeId'] for v in volumes if not v.get('Encrypted', False)]
        
        cis_results['2.2.1_ebs_encryption'] = {
            'status': 'FAIL' if unencrypted else 'PASS',
            'unencrypted_volumes': len(unencrypted),
            'description': 'EBS volumes should be encrypted'
        }
    except Exception as e:
        cis_results['2.2.1_ebs_encryption'] = {'error': str(e)}
    
    # CIS 2.9 - VPC Flow Logs
    try:
        vpcs = ec2.describe_vpcs()['Vpcs']
        flow_logs = ec2.describe_flow_logs()['FlowLogs']
        vpc_with_logs = {fl['ResourceId'] for fl in flow_logs if fl['ResourceType'] == 'VPC'}
        vpcs_without_logs = [vpc['VpcId'] for vpc in vpcs if vpc['VpcId'] not in vpc_with_logs]
        
        cis_results['2.9_vpc_flow_logs'] = {
            'status': 'FAIL' if vpcs_without_logs else 'PASS',
            'vpcs_without_logs': len(vpcs_without_logs),
            'description': 'VPC Flow Logs should be enabled'
        }
    except Exception as e:
        cis_results['2.9_vpc_flow_logs'] = {'error': str(e)}
    
    # Existing CIS checks (abbreviated)
    try:
        users = iam.list_users()['Users']
        old_keys = []
        for user in users:
            keys = iam.list_access_keys(UserName=user['UserName'])['AccessKeyMetadata']
            for key in keys:
                if key['Status'] == 'Active':
                    age = (datetime.now(key['CreateDate'].tzinfo) - key['CreateDate']).days
                    if age > 90:
                        old_keys.append({'user': user['UserName'], 'key_age': age})
        
        cis_results['1.4_access_key_rotation'] = {
            'status': 'FAIL' if old_keys else 'PASS',
            'old_keys_count': len(old_keys)
        }
    except Exception as e:
        cis_results['1.4_access_key_rotation'] = {'error': str(e)}
    
    results['cis_benchmarks'] = cis_results
    
    # Threat Intelligence
    threat_results = {}
    
    # GuardDuty findings
    try:
        detectors = guardduty.list_detectors()['DetectorIds']
        if detectors:
            detector_id = detectors[0]
            findings = guardduty.list_findings(DetectorId=detector_id)['FindingIds']
            
            if findings:
                finding_details = guardduty.get_findings(
                    DetectorId=detector_id,
                    FindingIds=findings[:10]
                )['Findings']
                
                high_severity = [f for f in finding_details if f['Severity'] >= 7.0]
                threat_results['guardduty'] = {
                    'total_findings': len(findings),
                    'high_severity_findings': len(high_severity),
                    'recent_threats': [f['Type'] for f in high_severity[:5]]
                }
            else:
                threat_results['guardduty'] = {'total_findings': 0}
        else:
            threat_results['guardduty'] = {'error': 'GuardDuty not enabled'}
    except Exception as e:
        threat_results['guardduty'] = {'error': str(e)}
    
    # Suspicious CloudTrail activity
    try:
        end_time = datetime.now()
        start_time = end_time - timedelta(days=7)
        
        events = cloudtrail.lookup_events(
            LookupAttributes=[
                {'AttributeKey': 'EventName', 'AttributeValue': 'ConsoleLogin'}
            ],
            StartTime=start_time,
            EndTime=end_time
        )['Events']
        
        failed_logins = [e for e in events if 'Failed' in str(e.get('CloudTrailEvent', ''))]
        
        threat_results['suspicious_activity'] = {
            'failed_console_logins': len(failed_logins),
            'total_console_logins': len(events),
            'description': 'Failed login attempts in last 7 days'
        }
    except Exception as e:
        threat_results['suspicious_activity'] = {'error': str(e)}
    
    results['threat_intelligence'] = threat_results
    
    # Resource Inventory
    inventory_results = {}
    
    # Untagged resources
    try:
        instances = ec2.describe_instances()['Reservations']
        untagged_instances = []
        
        for reservation in instances:
            for instance in reservation['Instances']:
                if not instance.get('Tags') and instance['State']['Name'] != 'terminated':
                    untagged_instances.append(instance['InstanceId'])
        
        volumes = ec2.describe_volumes()['Volumes']
        untagged_volumes = [v['VolumeId'] for v in volumes if not v.get('Tags')]
        
        inventory_results['untagged_resources'] = {
            'instances': len(untagged_instances),
            'volumes': len(untagged_volumes),
            'description': 'Resources without proper tagging'
        }
    except Exception as e:
        inventory_results['untagged_resources'] = {'error': str(e)}
    
    # Orphaned resources
    try:
        # Unused Elastic IPs
        addresses = ec2.describe_addresses()['Addresses']
        unused_eips = [addr['PublicIp'] for addr in addresses if 'InstanceId' not in addr]
        
        # Unattached volumes
        volumes = ec2.describe_volumes()['Volumes']
        unattached_volumes = [v['VolumeId'] for v in volumes if v['State'] == 'available']
        
        # Unused security groups
        sgs = ec2.describe_security_groups()['SecurityGroups']
        instances = ec2.describe_instances()['Reservations']
        used_sgs = set()
        
        for reservation in instances:
            for instance in reservation['Instances']:
                if instance['State']['Name'] != 'terminated':
                    for sg in instance['SecurityGroups']:
                        used_sgs.add(sg['GroupId'])
        
        unused_sgs = [sg['GroupId'] for sg in sgs if sg['GroupId'] not in used_sgs and sg['GroupName'] != 'default']
        
        inventory_results['orphaned_resources'] = {
            'unused_eips': len(unused_eips),
            'unattached_volumes': len(unattached_volumes),
            'unused_security_groups': len(unused_sgs),
            'potential_monthly_savings': len(unused_eips) * 3.65 + len(unattached_volumes) * 0.10  # Rough estimate
        }
    except Exception as e:
        inventory_results['orphaned_resources'] = {'error': str(e)}
    
    # License compliance (basic check)
    try:
        instances = ec2.describe_instances()['Reservations']
        windows_instances = []
        
        for reservation in instances:
            for instance in reservation['Instances']:
                if instance['State']['Name'] == 'running':
                    if 'windows' in instance.get('Platform', '').lower():
                        windows_instances.append(instance['InstanceId'])
        
        inventory_results['license_compliance'] = {
            'windows_instances': len(windows_instances),
            'description': 'Windows instances requiring license tracking'
        }
    except Exception as e:
        inventory_results['license_compliance'] = {'error': str(e)}
    
    results['resource_inventory'] = inventory_results
    
    # Cost Analysis
    print("Running cost analysis...")
    cost_results = cost_analysis(session)
    results['cost_analysis'] = cost_results
    
    # Enhanced Summary
    cis_passed = sum(1 for check in cis_results.values() if isinstance(check, dict) and check.get('status') == 'PASS')
    cis_failed = sum(1 for check in cis_results.values() if isinstance(check, dict) and check.get('status') == 'FAIL')
    
    # Calculate total cost optimization potential
    inventory_savings = inventory_results.get('orphaned_resources', {}).get('potential_monthly_savings', 0)
    cost_savings = cost_results.get('potential_monthly_savings', {}).get('total', 0)
    total_savings = inventory_savings + cost_savings
    
    results['summary'] = {
        'cis_compliance': {
            'total_checks': len(cis_results),
            'passed': cis_passed,
            'failed': cis_failed,
            'compliance_percentage': round((cis_passed / len(cis_results)) * 100, 1) if cis_results else 0
        },
        'threat_level': 'HIGH' if threat_results.get('guardduty', {}).get('high_severity_findings', 0) > 0 else 'LOW',
        'cost_optimization_potential': total_savings,
        'monthly_cost': cost_results.get('total_monthly_cost', 0)
    }
    
    return results

if __name__ == "__main__":
    import sys
    import os
    import yaml
    from datetime import datetime
    
    # Get profile from: command line arg > AWS_PROFILE env var > config.yaml > None
    profile = None
    
    if len(sys.argv) > 1:
        profile = sys.argv[1]
    elif os.getenv('AWS_PROFILE'):
        profile = os.getenv('AWS_PROFILE')
    else:
        # Try to read from config.yaml
        try:
            if os.path.exists('config.yaml'):
                with open('config.yaml', 'r') as f:
                    config = yaml.safe_load(f)
                    if config.get('accounts') and len(config['accounts']) > 0:
                        profile = config['accounts'][0].get('profile')
        except Exception:
            pass  # Fall back to default profile
    
    assessment = security_assessment(profile)
    
    # Save to file
    timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
    filename = f'security-assessment_{timestamp}.json'
    
    with open(filename, 'w') as f:
        json.dump(assessment, f, indent=2, default=str)
    
    print(f"Assessment saved to: {filename}")
    print(json.dumps(assessment, indent=2, default=str))
