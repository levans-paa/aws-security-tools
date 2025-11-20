#!/usr/bin/env python3
"""
Fixed version of security-assessment.py with:
- Pagination support
- Multi-region support
- Better error handling
- Correct API calls
- Service availability checks
- Profile validation
"""
import boto3
import json
import os
import yaml
from datetime import datetime, timedelta, timezone
from botocore.exceptions import ClientError, BotoCoreError


def paginate_api_call(client_method, **kwargs):
    """Helper function to handle pagination for AWS API calls"""
    results = []
    
    try:
        # Try to get paginator
        if hasattr(client_method, '__self__'):
            client = client_method.__self__
            operation_name = client_method.__name__
            try:
                paginator = client.get_paginator(operation_name)
                page_iterator = paginator.paginate(**kwargs)
                for page in page_iterator:
                    # Handle different response structures
                    if 'Findings' in page:
                        results.extend(page['Findings'] if isinstance(page['Findings'], list) else [page['Findings']])
                    elif 'FindingIds' in page:
                        # GuardDuty list_findings returns FindingIds
                        results.extend(page['FindingIds'] if isinstance(page['FindingIds'], list) else [page['FindingIds']])
                    elif 'Users' in page:
                        results.extend(page['Users'] if isinstance(page['Users'], list) else [page['Users']])
                    elif 'Volumes' in page:
                        results.extend(page['Volumes'] if isinstance(page['Volumes'], list) else [page['Volumes']])
                    elif 'Reservations' in page:
                        results.extend(page['Reservations'] if isinstance(page['Reservations'], list) else [page['Reservations']])
                    elif 'Groups' in page:
                        results.extend(page['Groups'] if isinstance(page['Groups'], list) else [page['Groups']])
                    elif 'SecurityGroups' in page:
                        results.extend(page['SecurityGroups'] if isinstance(page['SecurityGroups'], list) else [page['SecurityGroups']])
                    elif 'Addresses' in page:
                        results.extend(page['Addresses'] if isinstance(page['Addresses'], list) else [page['Addresses']])
                    elif 'Vpcs' in page:
                        results.extend(page['Vpcs'] if isinstance(page['Vpcs'], list) else [page['Vpcs']])
                    elif 'FlowLogs' in page:
                        results.extend(page['FlowLogs'] if isinstance(page['FlowLogs'], list) else [page['FlowLogs']])
                    elif 'Events' in page:
                        results.extend(page['Events'] if isinstance(page['Events'], list) else [page['Events']])
                    else:
                        # If no standard structure, return the page itself
                        results.append(page)
                return results
            except Exception:
                # Pagination not supported, fall through to direct call
                pass
        
        # Non-paginated call or pagination failed
        response = client_method(**kwargs)
        if isinstance(response, dict):
            # Extract list from common response keys
            for key in ['Findings', 'FindingIds', 'Users', 'Volumes', 'Reservations', 'Groups', 
                       'SecurityGroups', 'Addresses', 'Vpcs', 'FlowLogs', 'Events']:
                if key in response:
                    value = response[key]
                    return value if isinstance(value, list) else [value]
            return response
        return response if isinstance(response, list) else [response]
    except Exception as e:
        raise e


def validate_profile(profile=None):
    """Validate AWS profile exists and is accessible"""
    try:
        session = boto3.Session(profile_name=profile) if profile else boto3.Session()
        sts = session.client('sts')
        sts.get_caller_identity()
        return session, None
    except ClientError as e:
        error_code = e.response.get('Error', {}).get('Code', '')
        if error_code == 'InvalidClientTokenId':
            return None, f"Invalid credentials for profile '{profile}'"
        elif error_code == 'ExpiredToken':
            return None, f"Token expired for profile '{profile}'. Run 'aws sso login'"
        else:
            return None, f"Error accessing profile '{profile}': {str(e)}"
    except Exception as e:
        return None, f"Error validating profile '{profile}': {str(e)}"


def check_service_enabled(client, service_name, check_method, *args, **kwargs):
    """Check if an AWS service is enabled/available"""
    try:
        check_method(*args, **kwargs)
        return True, None
    except ClientError as e:
        error_code = e.response.get('Error', {}).get('Code', '')
        if error_code in ['InvalidInputException', 'AccessDeniedException', 'ResourceNotFoundException']:
            return False, f"{service_name} not enabled or not available"
        return False, str(e)
    except Exception as e:
        return False, str(e)


def cost_analysis(session, region='us-east-1'):
    """Comprehensive cost analysis using Cost Explorer and Compute Optimizer"""
    try:
        ce_client = session.client('ce', region_name=region)
        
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
        
        # Get rightsizing recommendations (fixed API call)
        rightsizing_recs = []
        try:
            # Correct API: get_rightsizing_recommendation doesn't take Service parameter
            # Use paginator for large accounts
            paginator = ce_client.get_paginator('get_rightsizing_recommendation')
            for page in paginator.paginate():
                for rec in page.get('RightsizingRecommendations', []):
                    if rec.get('ModifyRecommendationDetail'):
                        target_instances = rec['ModifyRecommendationDetail'].get('TargetInstances', [])
                        if target_instances:
                            savings = float(rec['ModifyRecommendationDetail'].get('EstimatedMonthlySavings', {}).get('Amount', 0))
                            rightsizing_recs.append({
                                'instance_id': rec['CurrentInstance']['ResourceId'],
                                'current_type': rec['CurrentInstance']['InstanceType'],
                                'recommended_type': target_instances[0]['InstanceType'],
                                'monthly_savings': savings
                            })
        except ClientError as e:
            error_code = e.response.get('Error', {}).get('Code', '')
            if error_code != 'AccessDeniedException':
                print(f"Rightsizing recommendations not available: {e}")
        except Exception as e:
            print(f"Rightsizing recommendations error: {e}")
        
        # Calculate total potential savings
        rightsizing_savings = sum(rec.get('monthly_savings', 0) for rec in rightsizing_recs)
        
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


def check_cis_1_1_root_access_keys(iam):
    """CIS 1.1 - Ensure no root access keys exist"""
    try:
        summary = iam.get_account_summary()
        access_keys = summary['SummaryMap'].get('AccountAccessKeysPresent', 0)
        return {
            'status': 'PASS' if access_keys == 0 else 'FAIL',
            'root_access_keys_count': access_keys,
            'description': 'Root account should not have access keys'
        }
    except Exception as e:
        return {'error': str(e)}


def check_cis_1_2_root_mfa(iam):
    """CIS 1.2 - MFA enabled for root account"""
    try:
        mfa_devices = iam.list_mfa_devices()['MFADevices']
        root_mfa = any(device['UserName'] == '<root_account>' or device.get('UserName') == 'root' for device in mfa_devices)
        
        # Also check account summary
        summary = iam.get_account_summary()
        root_mfa_enabled = summary['SummaryMap'].get('AccountMFAEnabled', 0) == 1
        
        return {
            'status': 'PASS' if (root_mfa or root_mfa_enabled) else 'FAIL',
            'description': 'MFA should be enabled for root account'
        }
    except Exception as e:
        return {'error': str(e)}


def check_cis_1_4_access_key_rotation(iam):
    """CIS 1.4 - Access keys rotated every 90 days"""
    try:
        users = paginate_api_call(iam.list_users)
        old_keys = []
        
        for user in users:
            try:
                keys = iam.list_access_keys(UserName=user['UserName'])['AccessKeyMetadata']
                for key in keys:
                    if key['Status'] == 'Active':
                        create_date = key['CreateDate']
                        # Fix timezone handling
                        if create_date.tzinfo is None:
                            create_date = create_date.replace(tzinfo=timezone.utc)
                        now = datetime.now(timezone.utc)
                        age = (now - create_date).days
                        if age > 90:
                            old_keys.append({
                                'user': user['UserName'],
                                'key_id': key['AccessKeyId'],
                                'key_age': age
                            })
            except ClientError:
                continue  # Skip users we can't access
        
        return {
            'status': 'FAIL' if old_keys else 'PASS',
            'old_keys_count': len(old_keys),
            'old_keys': old_keys[:10]  # Limit to first 10
        }
    except Exception as e:
        return {'error': str(e)}


def check_cis_1_5_password_policy(iam):
    """CIS 1.5-1.11 - Password policy"""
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
        
        results = {}
        for check, passed in password_checks.items():
            results[check] = {
                'status': 'PASS' if passed else 'FAIL',
                'description': f'Password policy requirement: {check.split("_")[1]}'
            }
        return results
    except ClientError as e:
        if e.response.get('Error', {}).get('Code') == 'NoSuchEntity':
            return {'error': 'Password policy not set'}
        return {'error': str(e)}


def check_cis_2_2_1_ebs_encryption(ec2, region):
    """CIS 2.2.1 - EBS encryption"""
    try:
        volumes = paginate_api_call(ec2.describe_volumes)
        unencrypted = [v['VolumeId'] for v in volumes if not v.get('Encrypted', False)]
        
        return {
            'status': 'FAIL' if unencrypted else 'PASS',
            'unencrypted_volumes': len(unencrypted),
            'unencrypted_volume_ids': unencrypted[:10],  # Limit output
            'description': 'EBS volumes should be encrypted',
            'region': region
        }
    except Exception as e:
        return {'error': str(e), 'region': region}


def check_cis_2_9_vpc_flow_logs(ec2, region):
    """CIS 2.9 - VPC Flow Logs"""
    try:
        vpcs = paginate_api_call(ec2.describe_vpcs)
        flow_logs = paginate_api_call(ec2.describe_flow_logs)
        
        vpc_with_logs = {fl['ResourceId'] for fl in flow_logs if fl['ResourceType'] == 'VPC'}
        vpcs_without_logs = [vpc['VpcId'] for vpc in vpcs if vpc['VpcId'] not in vpc_with_logs]
        
        return {
            'status': 'FAIL' if vpcs_without_logs else 'PASS',
            'vpcs_without_logs': len(vpcs_without_logs),
            'vpc_ids_without_logs': vpcs_without_logs[:10],
            'description': 'VPC Flow Logs should be enabled',
            'region': region
        }
    except Exception as e:
        return {'error': str(e), 'region': region}


def check_cis_4_1_security_groups(ec2, region):
    """CIS 4.1 - Security groups should not allow unrestricted access"""
    try:
        sgs = paginate_api_call(ec2.describe_security_groups)
        unrestricted_sgs = []
        
        for sg in sgs:
            # Check ingress rules
            for rule in sg.get('IpPermissions', []):
                # Check for 0.0.0.0/0 or ::/0
                for ip_range in rule.get('IpRanges', []):
                    if ip_range.get('CidrIp') == '0.0.0.0/0':
                        if rule.get('FromPort') in [22, 3389] or rule.get('IpProtocol') == '-1':
                            unrestricted_sgs.append({
                                'security_group_id': sg['GroupId'],
                                'port': rule.get('FromPort'),
                                'protocol': rule.get('IpProtocol')
                            })
                            break
                for ipv6_range in rule.get('Ipv6Ranges', []):
                    if ipv6_range.get('CidrIpv6') == '::/0':
                        if rule.get('FromPort') in [22, 3389] or rule.get('IpProtocol') == '-1':
                            unrestricted_sgs.append({
                                'security_group_id': sg['GroupId'],
                                'port': rule.get('FromPort'),
                                'protocol': rule.get('IpProtocol')
                            })
                            break
        
        return {
            'status': 'FAIL' if unrestricted_sgs else 'PASS',
            'unrestricted_security_groups': len(unrestricted_sgs),
            'unrestricted_sg_details': unrestricted_sgs[:10],
            'description': 'Security groups should not allow unrestricted access',
            'region': region
        }
    except Exception as e:
        return {'error': str(e), 'region': region}


def check_security_hub(securityhub, region):
    """Check Security Hub findings"""
    try:
        # Check if Security Hub is enabled
        enabled, error = check_service_enabled(securityhub, 'Security Hub', securityhub.describe_hub)
        if not enabled:
            return {'enabled': False, 'error': error, 'region': region}
        
        # Get findings with pagination
        findings = paginate_api_call(
            securityhub.get_findings,
            Filters={'SeverityLabel': [{'Value': 'HIGH', 'Comparison': 'EQUALS'}]}
        )
        
        return {
            'enabled': True,
            'high_severity_findings': len(findings),
            'region': region
        }
    except Exception as e:
        return {'error': str(e), 'region': region}


def check_config_rules(config_client, region):
    """Check Config Rules compliance"""
    try:
        # Check if Config is enabled
        config_recorders = config_client.describe_configuration_recorders()['ConfigurationRecorders']
        if not config_recorders:
            return {'enabled': False, 'error': 'Config not enabled', 'region': region}
        
        compliance = config_client.get_compliance_summary_by_config_rule()
        return {
            'enabled': True,
            'compliance_summary': compliance['ComplianceSummary'],
            'region': region
        }
    except Exception as e:
        return {'error': str(e), 'region': region}


def check_inspector(inspector_client, region):
    """Check Inspector findings"""
    try:
        # Check if Inspector is enabled
        try:
            inspector_client.list_findings(filterCriteria={'severity': [{'comparison': 'EQUALS', 'value': 'HIGH'}]})
        except ClientError as e:
            if e.response.get('Error', {}).get('Code') == 'AccessDeniedException':
                return {'enabled': False, 'error': 'Inspector not enabled or no access', 'region': region}
        
        findings = paginate_api_call(
            inspector_client.list_findings,
            filterCriteria={'severity': [{'comparison': 'EQUALS', 'value': 'HIGH'}]}
        )
        
        return {
            'enabled': True,
            'high_severity_count': len(findings),
            'region': region
        }
    except Exception as e:
        return {'error': str(e), 'region': region}


def check_guardduty(guardduty_client, region):
    """Check GuardDuty findings - handles all detectors"""
    try:
        detectors = guardduty_client.list_detectors()['DetectorIds']
        if not detectors:
            return {'enabled': False, 'error': 'GuardDuty not enabled', 'region': region}
        
        all_findings = []
        high_severity_findings = []
        
        for detector_id in detectors:
            try:
                # list_findings returns FindingIds, not Findings
                finding_ids = paginate_api_call(
                    guardduty_client.list_findings,
                    DetectorId=detector_id
                )
                # Ensure finding_ids is a list
                if not isinstance(finding_ids, list):
                    finding_ids = []
                
                all_findings.extend(finding_ids)
                
                # Get details for high severity findings (limit to avoid too many API calls)
                if finding_ids:
                    # Get details in batches of 50 (API limit)
                    for i in range(0, min(len(finding_ids), 50), 50):
                        batch_ids = finding_ids[i:i+50]
                        try:
                            finding_details = guardduty_client.get_findings(
                                DetectorId=detector_id,
                                FindingIds=batch_ids
                            )['Findings']
                            
                            high_severity = [f for f in finding_details if f.get('Severity', 0) >= 7.0]
                            high_severity_findings.extend(high_severity)
                        except Exception:
                            continue  # Skip batch if it fails
            except Exception as e:
                continue  # Skip detectors with errors
        
        return {
            'enabled': True,
            'total_findings': len(all_findings),
            'high_severity_findings': len(high_severity_findings),
            'recent_threats': [f.get('Type', 'Unknown') for f in high_severity_findings[:5]],
            'region': region
        }
    except Exception as e:
        return {'error': str(e), 'region': region}


def check_cloudtrail(cloudtrail_client, region):
    """Check CloudTrail for suspicious activity"""
    try:
        end_time = datetime.now()
        start_time = end_time - timedelta(days=7)
        
        events = paginate_api_call(
            cloudtrail_client.lookup_events,
            LookupAttributes=[
                {'AttributeKey': 'EventName', 'AttributeValue': 'ConsoleLogin'}
            ],
            StartTime=start_time,
            EndTime=end_time
        )
        
        failed_logins = []
        for event in events:
            cloudtrail_event = json.loads(event.get('CloudTrailEvent', '{}'))
            if 'errorMessage' in cloudtrail_event or 'errorCode' in cloudtrail_event:
                failed_logins.append({
                    'username': cloudtrail_event.get('userIdentity', {}).get('userName', 'Unknown'),
                    'time': event.get('EventTime'),
                    'source_ip': cloudtrail_event.get('sourceIPAddress', 'Unknown')
                })
        
        return {
            'failed_console_logins': len(failed_logins),
            'total_console_logins': len(events),
            'failed_login_details': failed_logins[:10],
            'description': 'Failed login attempts in last 7 days',
            'region': region
        }
    except Exception as e:
        return {'error': str(e), 'region': region}


def check_resource_inventory(ec2, region):
    """Comprehensive resource inventory"""
    inventory_results = {}
    
    # Untagged resources
    try:
        instances = paginate_api_call(ec2.describe_instances)
        untagged_instances = []
        
        for reservation in instances:
            for instance in reservation.get('Instances', []):
                if instance['State']['Name'] != 'terminated':
                    tags = {tag['Key']: tag['Value'] for tag in instance.get('Tags', [])}
                    # Check for required tags (Name, Environment, etc.)
                    if not tags.get('Name') and not tags.get('Environment'):
                        untagged_instances.append(instance['InstanceId'])
        
        volumes = paginate_api_call(ec2.describe_volumes)
        untagged_volumes = []
        for v in volumes:
            tags = {tag['Key']: tag['Value'] for tag in v.get('Tags', [])}
            if not tags.get('Name') and not tags.get('Environment'):
                untagged_volumes.append(v['VolumeId'])
        
        inventory_results['untagged_resources'] = {
            'instances': len(untagged_instances),
            'volumes': len(untagged_volumes),
            'description': 'Resources without proper tagging',
            'region': region
        }
    except Exception as e:
        inventory_results['untagged_resources'] = {'error': str(e), 'region': region}
    
    # Orphaned resources
    try:
        # Unused Elastic IPs
        addresses = paginate_api_call(ec2.describe_addresses)
        unused_eips = [addr['PublicIp'] for addr in addresses if 'InstanceId' not in addr or not addr['InstanceId']]
        
        # Unattached volumes
        volumes = paginate_api_call(ec2.describe_volumes)
        unattached_volumes = [v['VolumeId'] for v in volumes if v['State'] == 'available']
        
        # Unused security groups (improved check)
        sgs = paginate_api_call(ec2.describe_security_groups)
        instances = paginate_api_call(ec2.describe_instances)
        used_sgs = set()
        
        # Check EC2 instances
        for reservation in instances:
            for instance in reservation.get('Instances', []):
                if instance['State']['Name'] != 'terminated':
                    for sg in instance.get('SecurityGroups', []):
                        used_sgs.add(sg['GroupId'])
        
        # Check network interfaces (used by RDS, ELB, etc.)
        try:
            network_interfaces = paginate_api_call(ec2.describe_network_interfaces)
            for ni in network_interfaces:
                for sg in ni.get('Groups', []):
                    used_sgs.add(sg['GroupId'])
        except Exception:
            pass  # May not have permission
        
        # Check load balancers (if available)
        try:
            elbv2 = boto3.client('elbv2', region_name=region)
            lbs = paginate_api_call(elbv2.describe_load_balancers)
            for lb in lbs:
                for sg_id in lb.get('SecurityGroups', []):
                    used_sgs.add(sg_id)
        except Exception:
            pass  # May not have permission or ELB not available
        
        unused_sgs = [sg['GroupId'] for sg in sgs 
                     if sg['GroupId'] not in used_sgs 
                     and sg['GroupName'] != 'default']
        
        # Updated cost estimates (as of 2024)
        eip_cost_per_month = 3.65  # $3.65/month for unattached EIP
        volume_cost_per_gb_month = 0.10  # ~$0.10/GB/month for gp3
        
        inventory_results['orphaned_resources'] = {
            'unused_eips': len(unused_eips),
            'unattached_volumes': len(unattached_volumes),
            'unused_security_groups': len(unused_sgs),
            'potential_monthly_savings': (
                len(unused_eips) * eip_cost_per_month + 
                len(unattached_volumes) * volume_cost_per_gb_month
            ),
            'region': region
        }
    except Exception as e:
        inventory_results['orphaned_resources'] = {'error': str(e), 'region': region}
    
    # License compliance
    try:
        instances = paginate_api_call(ec2.describe_instances)
        windows_instances = []
        
        for reservation in instances:
            for instance in reservation.get('Instances', []):
                if instance['State']['Name'] == 'running':
                    platform = instance.get('Platform', '')
                    if 'windows' in platform.lower():
                        windows_instances.append(instance['InstanceId'])
        
        inventory_results['license_compliance'] = {
            'windows_instances': len(windows_instances),
            'description': 'Windows instances requiring license tracking',
            'region': region
        }
    except Exception as e:
        inventory_results['license_compliance'] = {'error': str(e), 'region': region}
    
    return inventory_results


def security_assessment(profile=None, regions=None):
    """Run comprehensive AWS security assessment with CIS benchmarks, threat intelligence, and resource inventory"""
    
    # Validate profile
    session, profile_error = validate_profile(profile)
    if session is None:
        return {
            'error': profile_error,
            'timestamp': datetime.now().isoformat()
        }
    
    # Default to session region or us-east-1
    if regions is None:
        try:
            default_region = session.region_name or 'us-east-1'
            regions = [default_region]
        except Exception:
            regions = ['us-east-1']
    
    results = {
        'timestamp': datetime.now().isoformat(),
        'profile': profile or 'default',
        'regions': regions,
        'security_hub': {},
        'config_rules': {},
        'inspector': {},
        'cis_benchmarks': {},
        'threat_intelligence': {},
        'resource_inventory': {}
    }
    
    # IAM checks (global, not region-specific)
    iam = session.client('iam')
    cis_results = {}
    
    # CIS 1.1 - Root access keys
    cis_results['1.1_root_access_keys'] = check_cis_1_1_root_access_keys(iam)
    
    # CIS 1.2 - Root MFA
    cis_results['1.2_root_mfa'] = check_cis_1_2_root_mfa(iam)
    
    # CIS 1.4 - Access key rotation
    cis_results['1.4_access_key_rotation'] = check_cis_1_4_access_key_rotation(iam)
    
    # CIS 1.5-1.11 - Password policy
    password_policy_results = check_cis_1_5_password_policy(iam)
    if 'error' not in password_policy_results:
        cis_results.update(password_policy_results)
    else:
        cis_results['1.5_password_policy'] = password_policy_results
    
    # Region-specific checks
    for region in regions:
        try:
            ec2 = session.client('ec2', region_name=region)
            securityhub = session.client('securityhub', region_name=region)
            config_client = session.client('config', region_name=region)
            inspector_client = session.client('inspector2', region_name=region)
            guardduty_client = session.client('guardduty', region_name=region)
            cloudtrail_client = session.client('cloudtrail', region_name=region)
            
            # CIS 2.2.1 - EBS encryption
            ebs_result = check_cis_2_2_1_ebs_encryption(ec2, region)
            if '2.2.1_ebs_encryption' not in cis_results:
                cis_results['2.2.1_ebs_encryption'] = {}
            cis_results['2.2.1_ebs_encryption'][region] = ebs_result
            
            # CIS 2.9 - VPC Flow Logs
            vpc_result = check_cis_2_9_vpc_flow_logs(ec2, region)
            if '2.9_vpc_flow_logs' not in cis_results:
                cis_results['2.9_vpc_flow_logs'] = {}
            cis_results['2.9_vpc_flow_logs'][region] = vpc_result
            
            # CIS 4.1 - Security groups
            sg_result = check_cis_4_1_security_groups(ec2, region)
            if '4.1_security_groups' not in cis_results:
                cis_results['4.1_security_groups'] = {}
            cis_results['4.1_security_groups'][region] = sg_result
            
            # Security Hub
            sh_result = check_security_hub(securityhub, region)
            if region not in results['security_hub']:
                results['security_hub'][region] = sh_result
            
            # Config Rules
            config_result = check_config_rules(config_client, region)
            if region not in results['config_rules']:
                results['config_rules'][region] = config_result
            
            # Inspector
            inspector_result = check_inspector(inspector_client, region)
            if region not in results['inspector']:
                results['inspector'][region] = inspector_result
            
            # GuardDuty
            gd_result = check_guardduty(guardduty_client, region)
            if 'guardduty' not in results['threat_intelligence']:
                results['threat_intelligence']['guardduty'] = {}
            results['threat_intelligence']['guardduty'][region] = gd_result
            
            # CloudTrail
            ct_result = check_cloudtrail(cloudtrail_client, region)
            if 'suspicious_activity' not in results['threat_intelligence']:
                results['threat_intelligence']['suspicious_activity'] = {}
            results['threat_intelligence']['suspicious_activity'][region] = ct_result
            
            # Resource Inventory
            inventory = check_resource_inventory(ec2, region)
            if region not in results['resource_inventory']:
                results['resource_inventory'][region] = inventory
            
        except Exception as e:
            # Continue with other regions if one fails
            if region not in results['resource_inventory']:
                results['resource_inventory'][region] = {'error': str(e)}
    
    results['cis_benchmarks'] = cis_results
    
    # Cost Analysis (only for first region to avoid duplicate charges)
    if regions:
        print(f"Running cost analysis for region {regions[0]}...")
        cost_results = cost_analysis(session, regions[0])
        results['cost_analysis'] = cost_results
    
    # Enhanced Summary
    cis_passed = sum(1 for check in cis_results.values() 
                    if isinstance(check, dict) and check.get('status') == 'PASS')
    cis_failed = sum(1 for check in cis_results.values() 
                    if isinstance(check, dict) and check.get('status') == 'FAIL')
    
    # Calculate total cost optimization potential
    inventory_savings = 0
    for region_data in results['resource_inventory'].values():
        if isinstance(region_data, dict):
            orphaned = region_data.get('orphaned_resources', {})
            if isinstance(orphaned, dict):
                inventory_savings += orphaned.get('potential_monthly_savings', 0)
    
    cost_savings = results.get('cost_analysis', {}).get('potential_monthly_savings', {}).get('total', 0)
    total_savings = inventory_savings + cost_savings
    
    # Determine threat level
    threat_level = 'LOW'
    for gd_data in results.get('threat_intelligence', {}).get('guardduty', {}).values():
        if isinstance(gd_data, dict) and gd_data.get('high_severity_findings', 0) > 0:
            threat_level = 'HIGH'
            break
    
    results['summary'] = {
        'cis_compliance': {
            'total_checks': len([c for c in cis_results.values() if isinstance(c, dict)]),
            'passed': cis_passed,
            'failed': cis_failed,
            'compliance_percentage': round((cis_passed / len(cis_results)) * 100, 1) if cis_results else 0
        },
        'threat_level': threat_level,
        'cost_optimization_potential': total_savings,
        'monthly_cost': results.get('cost_analysis', {}).get('total_monthly_cost', 0)
    }
    
    return results


if __name__ == "__main__":
    import sys
    from datetime import datetime
    
    # Get profile from: command line arg > AWS_PROFILE env var > config.yaml > None
    profile = None
    regions = None
    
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
                        account_config = config['accounts'][0]
                        profile = account_config.get('profile')
                        regions = account_config.get('regions')
        except Exception:
            pass  # Fall back to default profile
    
    assessment = security_assessment(profile, regions)
    
    # Save to file
    timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
    filename = f'security-assessment_{timestamp}.json'
    
    with open(filename, 'w') as f:
        json.dump(assessment, f, indent=2, default=str)
    
    print(f"Assessment saved to: {filename}")
    print(json.dumps(assessment, indent=2, default=str))

