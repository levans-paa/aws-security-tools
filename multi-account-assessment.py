#!/usr/bin/env python3
import boto3
import yaml
import json
import os
from datetime import datetime
import argparse
from pathlib import Path
from orphaned_resources import OrphanedResourcesAnalyzer

class MultiAccountSecurityAssessment:
    def __init__(self, config_file='config.yaml'):
        self.config_path = Path(__file__).parent / config_file
        self.config = self.load_config()
    
    def load_config(self):
        with open(self.config_path, 'r') as f:
            return yaml.safe_load(f)
    
    def get_session(self, account_config):
        """Get boto3 session for account"""
        if 'role_arn' in account_config:
            # Cross-account role assumption
            sts = boto3.client('sts')
            assumed_role = sts.assume_role(
                RoleArn=account_config['role_arn'],
                RoleSessionName=f"security-assessment-{account_config['name']}",
                ExternalId=account_config.get('external_id')
            )
            
            return boto3.Session(
                aws_access_key_id=assumed_role['Credentials']['AccessKeyId'],
                aws_secret_access_key=assumed_role['Credentials']['SecretAccessKey'],
                aws_session_token=assumed_role['Credentials']['SessionToken']
            )
        elif 'profile' in account_config:
            return boto3.Session(profile_name=account_config['profile'])
        else:
            return boto3.Session()
    
    def run_cis_checks(self, session, region, enabled_checks):
        """Run CIS benchmark checks"""
        results = {}
        
        # Initialize clients
        iam = session.client('iam', region_name=region)
        ec2 = session.client('ec2', region_name=region)
        
        if '1.2_root_mfa' in enabled_checks:
            try:
                mfa_devices = iam.list_mfa_devices()['MFADevices']
                root_mfa = any(device['UserName'] == 'root' for device in mfa_devices)
                results['1.2_root_mfa'] = {
                    'status': 'PASS' if root_mfa else 'FAIL',
                    'description': 'MFA should be enabled for root account'
                }
            except Exception as e:
                results['1.2_root_mfa'] = {'error': str(e)}
        
        if '1.4_access_key_rotation' in enabled_checks:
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
                
                results['1.4_access_key_rotation'] = {
                    'status': 'FAIL' if old_keys else 'PASS',
                    'old_keys_count': len(old_keys)
                }
            except Exception as e:
                results['1.4_access_key_rotation'] = {'error': str(e)}
        
        if '2.2.1_ebs_encryption' in enabled_checks:
            try:
                volumes = ec2.describe_volumes()['Volumes']
                unencrypted = [v['VolumeId'] for v in volumes if not v.get('Encrypted', False)]
                results['2.2.1_ebs_encryption'] = {
                    'status': 'FAIL' if unencrypted else 'PASS',
                    'unencrypted_volumes': len(unencrypted)
                }
            except Exception as e:
                results['2.2.1_ebs_encryption'] = {'error': str(e)}
        
        if '4.1_security_groups' in enabled_checks:
            try:
                sgs = ec2.describe_security_groups()['SecurityGroups']
                open_sgs = []
                for sg in sgs:
                    for rule in sg['IpPermissions']:
                        for ip_range in rule.get('IpRanges', []):
                            if ip_range.get('CidrIp') == '0.0.0.0/0':
                                open_sgs.append(sg['GroupId'])
                
                results['4.1_security_groups'] = {
                    'status': 'FAIL' if open_sgs else 'PASS',
                    'open_rules_count': len(open_sgs)
                }
            except Exception as e:
                results['4.1_security_groups'] = {'error': str(e)}
        
        return results
    
    def run_resource_inventory(self, session, region):
        """Run resource inventory checks"""
        ec2 = session.client('ec2', region_name=region)
        results = {}
        
        try:
            # Untagged resources
            instances = ec2.describe_instances()['Reservations']
            untagged_instances = []
            for reservation in instances:
                for instance in reservation['Instances']:
                    if not instance.get('Tags') and instance['State']['Name'] != 'terminated':
                        untagged_instances.append(instance['InstanceId'])
            
            # Orphaned resources analysis
            orphaned_analyzer = OrphanedResourcesAnalyzer(session)
            orphaned_results = orphaned_analyzer.analyze_account(region)
            results['orphaned_resources'] = orphaned_results
            
            # Legacy orphaned resources check (keeping for compatibility)
            addresses = ec2.describe_addresses()['Addresses']
            unused_eips = [addr['PublicIp'] for addr in addresses if 'InstanceId' not in addr]
            
            volumes = ec2.describe_volumes()['Volumes']
            unattached_volumes = [v['VolumeId'] for v in volumes if v['State'] == 'available']
            
            results['inventory'] = {
                'untagged_instances': len(untagged_instances),
                'unused_eips': len(unused_eips),
                'unattached_volumes': len(unattached_volumes),
                'potential_monthly_savings': len(unused_eips) * 3.65 + len(unattached_volumes) * 0.10
            }
        except Exception as e:
            results['inventory'] = {'error': str(e)}
        
        return results
    
    def assess_account(self, account_config):
        """Run assessment for single account"""
        print(f"Assessing account: {account_config['name']}")
        
        session = self.get_session(account_config)
        regions = account_config.get('regions', ['us-east-1'])
        
        account_results = {
            'account_name': account_config['name'],
            'timestamp': datetime.now().isoformat(),
            'regions': {}
        }
        
        for region in regions:
            print(f"  Scanning region: {region}")
            region_results = {}
            
            # CIS Checks
            if self.config['assessment']['cis_checks']:
                region_results['cis_benchmarks'] = self.run_cis_checks(
                    session, region, self.config['assessment']['cis_checks']
                )
            
            # Resource Inventory
            if self.config['assessment']['resource_inventory']['enabled']:
                region_results.update(self.run_resource_inventory(session, region))
            
            account_results['regions'][region] = region_results
        
        return account_results
    
    def run_assessment(self, account_names=None):
        """Run assessment across configured accounts"""
        results = {
            'assessment_timestamp': datetime.now().isoformat(),
            'accounts': {}
        }
        
        accounts_to_assess = self.config['accounts']
        if account_names:
            accounts_to_assess = [acc for acc in accounts_to_assess if acc['name'] in account_names]
        
        for account_config in accounts_to_assess:
            try:
                account_results = self.assess_account(account_config)
                results['accounts'][account_config['name']] = account_results
            except Exception as e:
                results['accounts'][account_config['name']] = {'error': str(e)}
        
        return results
    
    def save_results(self, results):
        """Save results to file"""
        timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
        filename = f"security-assessment_{timestamp}.json"
        
        with open(Path(__file__).parent / filename, 'w') as f:
            json.dump(results, f, indent=2, default=str)
        
        # Generate enhanced report
        try:
            from enhanced_report import EnhancedSecurityReport
            import webbrowser
            reporter = EnhancedSecurityReport()
            enhanced_report = reporter.generate_enhanced_report(results)
            
            # Save to reports directory
            os.makedirs('reports', exist_ok=True)
            enhanced_filename = f'reports/enhanced_security_report_{timestamp}.json'
            with open(Path(__file__).parent / enhanced_filename, 'w') as f:
                json.dump(enhanced_report, f, indent=2, default=str)
            
            # Generate HTML report
            html_filename = reporter.generate_html_report(enhanced_report)
            
            print(f"Results saved to: {filename}")
            print(f"Enhanced report saved to: {enhanced_filename}")
            print(f"HTML report saved to: {html_filename}")
            print(f"Risk Score: {enhanced_report['executive_summary']['overall_risk_score']}/10")
            print(f"Compliance: {enhanced_report['executive_summary']['compliance_percentage']}%")
            
            # Open HTML report in browser
            try:
                webbrowser.open(f'file://{Path(html_filename).absolute()}')
                print("🌐 Opened report in browser")
            except Exception as e:
                print(f"⚠️  Could not open browser: {e}")
                
        except ImportError:
            print(f"Results saved to: {filename}")
            print("Enhanced reporting not available")

def main():
    parser = argparse.ArgumentParser(description='Multi-account AWS security assessment')
    parser.add_argument('--config', default='config.yaml', help='Configuration file path')
    parser.add_argument('--accounts', nargs='+', help='Specific accounts to assess')
    parser.add_argument('--output', choices=['json', 'summary'], default='json', help='Output format')
    
    args = parser.parse_args()
    
    assessor = MultiAccountSecurityAssessment(args.config)
    results = assessor.run_assessment(args.accounts)
    
    if args.output == 'summary':
        # Print summary
        for account_name, account_data in results['accounts'].items():
            if 'error' in account_data:
                print(f"{account_name}: ERROR - {account_data['error']}")
                continue
                
            print(f"\n{account_name.upper()}:")
            for region, region_data in account_data.get('regions', {}).items():
                cis_results = region_data.get('cis_benchmarks', {})
                passed = sum(1 for check in cis_results.values() if isinstance(check, dict) and check.get('status') == 'PASS')
                failed = sum(1 for check in cis_results.values() if isinstance(check, dict) and check.get('status') == 'FAIL')
                
                inventory = region_data.get('inventory', {})
                orphaned_data = region_data.get('orphaned_resources', {})
                legacy_savings = inventory.get('potential_monthly_savings', 0)
                orphaned_savings = orphaned_data.get('total_monthly_savings', 0)
                total_savings = legacy_savings + orphaned_savings
                
                print(f"  {region}: CIS {passed}✅/{failed}❌ | Savings: ${total_savings:.2f}/mo")
    else:
        print(json.dumps(results, indent=2, default=str))
    
    assessor.save_results(results)

if __name__ == "__main__":
    main()
