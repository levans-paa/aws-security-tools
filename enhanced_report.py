#!/usr/bin/env python3
import json
import os
from datetime import datetime
from typing import Dict, List, Any

class EnhancedSecurityReport:
    def __init__(self):
        self.risk_weights = {
            'CRITICAL': 10,
            'HIGH': 8,
            'MEDIUM': 5,
            'LOW': 2,
            'INFO': 1
        }
        
        # Compliance framework mappings
        self.compliance_frameworks = {
            'SOC2': {
                'name': 'SOC 2 Type II',
                'controls': {
                    'CC6.1': ['1.2_root_mfa', '1.4_access_key_rotation'],
                    'CC6.2': ['1.5_password_policy'],
                    'CC6.3': ['4.1_security_groups'],
                    'CC6.7': ['2.2.1_ebs_encryption'],
                    'CC7.2': ['2.9_vpc_flow_logs']
                }
            },
            'ISO27001': {
                'name': 'ISO 27001:2013',
                'controls': {
                    'A.9.2.1': ['1.2_root_mfa'],
                    'A.9.2.2': ['1.4_access_key_rotation'],
                    'A.9.4.3': ['1.5_password_policy'],
                    'A.10.1.1': ['2.2.1_ebs_encryption'],
                    'A.12.4.1': ['2.9_vpc_flow_logs'],
                    'A.13.1.1': ['4.1_security_groups']
                }
            },
            'CIS': {
                'name': 'CIS AWS Foundations Benchmark',
                'controls': {
                    '1.2': ['1.2_root_mfa'],
                    '1.4': ['1.4_access_key_rotation'],
                    '1.5': ['1.5_password_policy'],
                    '2.2.1': ['2.2.1_ebs_encryption'],
                    '2.9': ['2.9_vpc_flow_logs'],
                    '4.1': ['4.1_security_groups']
                }
            }
        }
        
        # Control descriptions for detailed reporting
        self.control_descriptions = {
            'SOC2': {
                'CC6.1': 'Logical Access Controls - The entity implements logical access security software, infrastructure, and architectures over protected information assets.',
                'CC6.2': 'Authentication - Prior to issuing system credentials and granting system access, the entity registers and authorizes new internal and external users.',
                'CC6.3': 'Network Security - The entity authorizes, modifies, or removes access to data, software, functions, and other protected information assets.',
                'CC6.7': 'Data Encryption - The entity restricts the transmission, movement, and removal of information to authorized internal and external users.',
                'CC7.2': 'System Monitoring - The entity monitors system components and the operation of controls to detect anomalies.'
            },
            'ISO27001': {
                'A.9.2.1': 'User Registration and De-registration - A formal user registration and de-registration process shall be implemented to enable assignment of access rights.',
                'A.9.2.2': 'User Access Provisioning - A formal user access provisioning process shall be implemented to assign or revoke access rights for all user types.',
                'A.9.4.3': 'Password Management System - Password management systems shall be interactive and shall ensure quality passwords.',
                'A.10.1.1': 'Cryptographic Controls - A policy on the use of cryptographic controls for protection of information shall be developed and implemented.',
                'A.12.4.1': 'Event Logging - Event logs recording user activities, exceptions, faults and information security events shall be produced.',
                'A.13.1.1': 'Network Controls - Networks shall be managed and controlled to protect information in systems and applications.'
            },
            'CIS': {
                '1.2': 'Ensure multi-factor authentication (MFA) is enabled for the root user account',
                '1.4': 'Ensure access keys are rotated every 90 days or less',
                '1.5': 'Ensure IAM password policy requires minimum length of 14 or greater',
                '2.2.1': 'Ensure EBS volume encryption is enabled',
                '2.9': 'Ensure VPC flow logging is enabled in all VPCs',
                '4.1': 'Ensure no security groups allow ingress from 0.0.0.0/0 to port 22'
            }
        }
        
        # Remediation links for compliance controls
        self.control_remediation_links = {
            'SOC2': {
                'CC6.1': 'https://docs.aws.amazon.com/IAM/latest/UserGuide/best-practices.html#enable-mfa-for-privileged-users',
                'CC6.2': 'https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_passwords_account-policy.html',
                'CC6.3': 'https://docs.aws.amazon.com/vpc/latest/userguide/VPC_SecurityGroups.html',
                'CC6.7': 'https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/EBSEncryption.html',
                'CC7.2': 'https://docs.aws.amazon.com/vpc/latest/userguide/flow-logs.html'
            },
            'ISO27001': {
                'A.9.2.1': 'https://docs.aws.amazon.com/IAM/latest/UserGuide/best-practices.html#enable-mfa-for-privileged-users',
                'A.9.2.2': 'https://docs.aws.amazon.com/IAM/latest/UserGuide/best-practices.html#rotate-credentials',
                'A.9.4.3': 'https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_passwords_account-policy.html',
                'A.10.1.1': 'https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/EBSEncryption.html',
                'A.12.4.1': 'https://docs.aws.amazon.com/vpc/latest/userguide/flow-logs.html',
                'A.13.1.1': 'https://docs.aws.amazon.com/vpc/latest/userguide/VPC_SecurityGroups.html'
            },
            'CIS': {
                '1.2': 'https://docs.aws.amazon.com/IAM/latest/UserGuide/id_root-user.html#id_root-user_manage_mfa',
                '1.4': 'https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_access-keys.html#Using_RotateAccessKey',
                '1.5': 'https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_passwords_account-policy.html',
                '2.2.1': 'https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/EBSEncryption.html#encryption-by-default',
                '2.9': 'https://docs.aws.amazon.com/vpc/latest/userguide/flow-logs.html#create-flow-log',
                '4.1': 'https://docs.aws.amazon.com/vpc/latest/userguide/VPC_SecurityGroups.html#sg-rules'
            }
        }
        
        # Simple, natural language descriptions for non-technical stakeholders
        self.control_simple_descriptions = {
            'SOC2': {
                'CC6.1': 'Ensure only authorized people can access your systems and data by requiring proper login credentials.',
                'CC6.2': 'Verify who someone is before giving them access to your systems (like checking ID at a building entrance).',
                'CC6.3': 'Control what parts of your network people can access, like having different security zones in a building.',
                'CC6.7': 'Protect sensitive data by scrambling it so unauthorized people cannot read it.',
                'CC7.2': 'Keep detailed logs of who accessed what and when, like a security camera system for your data.'
            },
            'ISO27001': {
                'A.9.2.1': 'Have a formal process for giving new employees access to systems and removing access when they leave.',
                'A.9.2.2': 'Control what each person can access based on their job role, like giving different key cards to different employees.',
                'A.9.4.3': 'Require strong passwords that are hard to guess and change them regularly.',
                'A.10.1.1': 'Use encryption to protect sensitive information, like putting documents in a locked safe.',
                'A.12.4.1': 'Keep detailed records of all system activities to detect suspicious behavior.',
                'A.13.1.1': 'Secure your network connections like having proper locks and alarms on all doors.'
            },
            'CIS': {
                '1.2': 'Require a second form of identification (like a phone code) when logging into the main administrator account.',
                '1.4': 'Change access keys regularly, like changing the locks on your building every few months.',
                '1.5': 'Require passwords to be long and complex enough to resist hacking attempts.',
                '2.2.1': 'Automatically encrypt all data storage, like having a safe that locks itself.',
                '2.9': 'Monitor all network traffic to detect suspicious activity, like having security guards watch all entrances.',
                '4.1': 'Do not leave network ports wide open to the internet, like not leaving your front door unlocked.'
            }
        }
        
        self.remediation_templates = {
            '1.2_root_mfa': {
                'title': 'Enable MFA for Root Account',
                'severity': 'HIGH',
                'risk_score': 9.0,
                'remediation_effort': 'LOW',
                'business_impact': 'Prevents account takeover and unauthorized access',
                'remediation_steps': [
                    'Sign in to AWS Management Console as root user',
                    'Navigate to IAM > Security credentials',
                    'In the Multi-factor authentication (MFA) section, choose Assign MFA device',
                    'Choose Virtual MFA device or Hardware MFA device',
                    'Follow the setup wizard to complete MFA configuration',
                    'Test MFA by signing out and signing back in'
                ],
                'aws_docs': 'https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_mfa_enable_virtual.html'
            },
            '1.4_access_key_rotation': {
                'title': 'Rotate Access Keys Regularly',
                'severity': 'MEDIUM',
                'risk_score': 6.0,
                'remediation_effort': 'MEDIUM',
                'business_impact': 'Reduces risk of compromised credentials',
                'remediation_steps': [
                    'Navigate to IAM > Users in the AWS Management Console',
                    'Select each user with old access keys',
                    'Go to Security credentials tab',
                    'Create new access key before deleting old one',
                    'Update applications/services with new access key',
                    'Test applications to ensure they work with new key',
                    'Delete the old access key once confirmed working'
                ],
                'aws_docs': 'https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_access-keys.html#Using_RotateAccessKey'
            },
            '2.2.1_ebs_encryption': {
                'title': 'Enable EBS Volume Encryption',
                'severity': 'HIGH',
                'risk_score': 7.0,
                'remediation_effort': 'MEDIUM',
                'business_impact': 'Protects data at rest from unauthorized access',
                'remediation_steps': [
                    'Navigate to EC2 > Account attributes > EBS encryption',
                    'Enable EBS encryption by default for new volumes',
                    'For existing volumes: Create snapshot of unencrypted volume',
                    'Create encrypted volume from snapshot',
                    'Stop instance and detach original volume',
                    'Attach new encrypted volume to instance',
                    'Start instance and verify functionality'
                ],
                'aws_docs': 'https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/EBSEncryption.html'
            },
            '2.9_vpc_flow_logs': {
                'title': 'Enable VPC Flow Logs',
                'severity': 'MEDIUM',
                'risk_score': 5.0,
                'remediation_effort': 'LOW',
                'business_impact': 'Enables network traffic monitoring and security analysis',
                'remediation_steps': [
                    'Navigate to VPC > Your VPCs in AWS Management Console',
                    'Select VPC without flow logs enabled',
                    'Choose Actions > Create flow log',
                    'Configure destination (CloudWatch Logs or S3)',
                    'Set appropriate IAM role for flow log delivery',
                    'Choose traffic type (All, Accepted, or Rejected)',
                    'Create the flow log and verify it is active'
                ],
                'aws_docs': 'https://docs.aws.amazon.com/vpc/latest/userguide/flow-logs.html'
            },
            '4.1_security_groups': {
                'title': 'Restrict Security Group Rules',
                'severity': 'HIGH',
                'risk_score': 8.0,
                'remediation_effort': 'MEDIUM',
                'business_impact': 'Prevents unauthorized network access to resources',
                'remediation_steps': [
                    'Navigate to EC2 > Security Groups',
                    'Review inbound rules for 0.0.0.0/0 or ::/0 sources',
                    'Identify overly permissive rules (especially SSH/RDP)',
                    'Replace broad CIDR blocks with specific IP ranges',
                    'Use security group references instead of IP ranges where possible',
                    'Remove unused or overly broad rules',
                    'Test connectivity after changes'
                ],
                'aws_docs': 'https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/security-group-rules-reference.html'
            },
            '1.5_password_policy': {
                'title': 'Configure Strong Password Policy',
                'severity': 'MEDIUM',
                'risk_score': 6.0,
                'remediation_effort': 'LOW',
                'business_impact': 'Strengthens user account security',
                'remediation_steps': [
                    'Navigate to IAM > Account settings',
                    'In Password policy section, choose Change',
                    'Set minimum password length (14+ characters recommended)',
                    'Require uppercase, lowercase, numbers, and symbols',
                    'Set password expiration (90 days recommended)',
                    'Prevent password reuse (24 previous passwords)',
                    'Save the password policy'
                ],
                'aws_docs': 'https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_passwords_account-policy.html'
            }
        }
    
    def calculate_compliance_scores(self, findings: List[Dict]) -> Dict:
        """Calculate compliance scores for different frameworks"""
        # Create a mapping of check IDs to their status
        check_status = {}
        for finding in findings:
            check_id = finding.get('id', '')
            check_status[check_id] = finding.get('status', 'FAIL')
        
        compliance_scores = {}
        
        for framework_id, framework in self.compliance_frameworks.items():
            total_controls = len(framework['controls'])
            passed_controls = 0
            
            control_details = {}
            
            for control_id, check_ids in framework['controls'].items():
                control_passed = True
                control_checks = []
                
                for check_id in check_ids:
                    status = check_status.get(check_id, 'FAIL')
                    control_checks.append({
                        'check_id': check_id,
                        'status': status
                    })
                    if status != 'PASS':
                        control_passed = False
                
                control_details[control_id] = {
                    'passed': control_passed,
                    'checks': control_checks
                }
                
                if control_passed:
                    passed_controls += 1
            
            compliance_percentage = (passed_controls / total_controls * 100) if total_controls > 0 else 0
            
            compliance_scores[framework_id] = {
                'name': framework['name'],
                'score': round(compliance_percentage, 1),
                'passed_controls': passed_controls,
                'total_controls': total_controls,
                'control_details': control_details
            }
        
        return compliance_scores
    
    def calculate_risk_score(self, findings: List[Dict]) -> float:
        if not findings:
            return 0.0
        
        total_score = sum(
            self.risk_weights.get(finding.get('severity', 'LOW'), 1) 
            for finding in findings
        )
        max_possible = len(findings) * 10
        return round((total_score / max_possible) * 10, 1)
    
    def generate_executive_summary(self, assessment_data: Dict) -> Dict:
        all_findings = []
        total_accounts = 0
        compliant_checks = 0
        total_checks = 0
        
        for account_name, account_data in assessment_data.get('accounts', {}).items():
            if 'error' in account_data:
                continue
                
            total_accounts += 1
            
            for region, region_data in account_data.get('regions', {}).items():
                cis_results = region_data.get('cis_benchmarks', {})
                
                for check_id, result in cis_results.items():
                    if isinstance(result, dict):
                        total_checks += 1
                        if result.get('status') == 'PASS':
                            compliant_checks += 1
                        elif result.get('status') == 'FAIL':
                            template = self.remediation_templates.get(check_id, {})
                            all_findings.append({
                                'check_id': check_id,
                                'severity': template.get('severity', 'MEDIUM'),
                                'account': account_name,
                                'region': region
                            })
        
        critical_findings = len([f for f in all_findings if f['severity'] == 'CRITICAL'])
        high_findings = len([f for f in all_findings if f['severity'] == 'HIGH'])
        
        compliance_percentage = round((compliant_checks / total_checks * 100) if total_checks > 0 else 0, 1)
        overall_risk_score = self.calculate_risk_score(all_findings)
        
        return {
            'assessment_timestamp': datetime.now().isoformat(),
            'accounts_assessed': total_accounts,
            'overall_risk_score': overall_risk_score,
            'compliance_percentage': compliance_percentage,
            'critical_findings': critical_findings,
            'high_findings': high_findings,
            'total_findings': len(all_findings),
            'high_priority_actions': critical_findings + high_findings
        }
    
    def enhance_findings(self, assessment_data: Dict) -> List[Dict]:
        enhanced_findings = []
        
        for account_name, account_data in assessment_data.get('accounts', {}).items():
            if 'error' in account_data:
                continue
                
            for region, region_data in account_data.get('regions', {}).items():
                cis_results = region_data.get('cis_benchmarks', {})
                
                for check_id, result in cis_results.items():
                    if isinstance(result, dict) and result.get('status') == 'FAIL':
                        template = self.remediation_templates.get(check_id, {})
                        
                        enhanced_findings.append({
                            'id': check_id,
                            'account': account_name,
                            'region': region,
                            'title': template.get('title', f'CIS Check {check_id}'),
                            'severity': template.get('severity', 'MEDIUM'),
                            'risk_score': template.get('risk_score', 5.0),
                            'remediation_effort': template.get('remediation_effort', 'MEDIUM'),
                            'business_impact': template.get('business_impact', 'Security risk'),
                            'remediation_steps': template.get('remediation_steps', []),
                            'aws_documentation': template.get('aws_docs', ''),
                            'detected_at': datetime.now().isoformat()
                        })
                
                # Add orphaned resources findings
                orphaned_data = region_data.get('orphaned_resources', {})
                if orphaned_data and orphaned_data.get('total_monthly_savings', 0) > 0:
                    for resource_type, resource_info in orphaned_data.get('orphaned_resources', {}).items():
                        if resource_info.get('count', 0) > 0:
                            severity = 'HIGH' if resource_info.get('monthly_savings', 0) > 50 else 'MEDIUM'
                            risk_score = min(8.0, 3.0 + (resource_info.get('monthly_savings', 0) / 10))
                            
                            enhanced_findings.append({
                                'id': f'orphaned_{resource_type}',
                                'account': account_name,
                                'region': region,
                                'title': f'Orphaned {resource_type.replace("_", " ").title()}',
                                'severity': severity,
                                'risk_score': risk_score,
                                'remediation_effort': 'LOW',
                                'business_impact': f'${resource_info.get("monthly_savings", 0):.2f}/month cost savings',
                                'remediation_steps': [resource_info.get('recommendation', 'Review and clean up resources')],
                                'aws_documentation': 'https://docs.aws.amazon.com/cost-management/',
                                'detected_at': datetime.now().isoformat(),
                                'resource_count': resource_info.get('count', 0),
                                'monthly_savings': resource_info.get('monthly_savings', 0)
                            })
        
        # Sort by risk score descending
        enhanced_findings.sort(key=lambda x: x['risk_score'], reverse=True)
        return enhanced_findings
    
    def normalize_assessment_data(self, raw_data: Dict) -> Dict:
        """Normalize single account or multi-account data to consistent format"""
        # Check if this is single account format (has 'cis_benchmarks' at root level)
        if 'cis_benchmarks' in raw_data:
            # Convert single account format to multi-account format
            normalized = {
                'assessment_timestamp': raw_data.get('timestamp', datetime.now().isoformat()),
                'accounts': {
                    'current-account': {
                        'regions': {
                            'us-east-1': {  # Default region for single account
                                'cis_benchmarks': raw_data.get('cis_benchmarks', {}),
                                'inventory': {
                                    'untagged_instances': raw_data.get('resource_inventory', {}).get('untagged_resources', {}).get('instances', 0),
                                    'potential_monthly_savings': raw_data.get('resource_inventory', {}).get('orphaned_resources', {}).get('potential_monthly_savings', 0.0)
                                }
                            }
                        }
                    }
                }
            }
            return normalized
        else:
            # Already in multi-account format
            return raw_data
    
    def generate_enhanced_report(self, assessment_data: Dict) -> Dict:
        # Normalize the data first
        normalized_data = self.normalize_assessment_data(assessment_data)
        
        executive_summary = self.generate_executive_summary(normalized_data)
        enhanced_findings = self.enhance_findings(normalized_data)
        compliance_scores = self.calculate_compliance_scores(enhanced_findings)
        
        return {
            'report_metadata': {
                'report_version': '2.0',
                'generated_at': datetime.now().isoformat(),
                'report_type': 'AWS Security Assessment - Enhanced by Peter Hallen Security Services'
            },
            'executive_summary': executive_summary,
            'findings': enhanced_findings,
            'compliance_scores': compliance_scores,
            'remediation_roadmap': self.generate_roadmap(enhanced_findings),
            'raw_assessment_data': normalized_data
        }
    
    def generate_html_report(self, enhanced_report: Dict, output_file: str = None) -> str:
        """Generate HTML report from enhanced report data"""
        if not output_file:
            timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
            output_file = f'reports/security_report_{timestamp}.html'
        
        # Ensure reports directory exists
        os.makedirs('reports', exist_ok=True)
        
        html_content = self._create_html_template(enhanced_report)
        
        with open(output_file, 'w') as f:
            f.write(html_content)
        
        return output_file
    
    def _create_html_template(self, report: Dict) -> str:
        """Create HTML template with executive dashboard and charts"""
        exec_summary = report['executive_summary']
        findings = report['findings']
        
        # Calculate dashboard metrics
        severity_counts = {'CRITICAL': 0, 'HIGH': 0, 'MEDIUM': 0, 'LOW': 0, 'INFO': 0}
        for finding in findings:
            severity = finding.get('severity', 'MEDIUM')
            severity_counts[severity] = severity_counts.get(severity, 0) + 1
        
        # Risk score trend (simulated for now - will be real historical data later)
        risk_trend_data = [
            {'date': '2025-10-19', 'score': 7.2},
            {'date': '2025-11-01', 'score': 6.8},
            {'date': '2025-11-15', 'score': 6.5},
            {'date': '2025-11-19', 'score': exec_summary['overall_risk_score']}
        ]
        
        severity_colors = {
            'CRITICAL': '#e74c3c',
            'HIGH': '#e67e22', 
            'MEDIUM': '#f39c12',
            'LOW': '#27ae60',
            'INFO': '#3498db'
        }
        
        findings_html = ""
        for finding in findings:
            color = severity_colors.get(finding['severity'], '#6c757d')
            steps_html = "".join([f"<li>{step}</li>" for step in finding['remediation_steps']])
            
            findings_html += f"""
            <div class="finding-card">
                <div class="finding-header">
                    <h3>{finding['title']}</h3>
                    <span class="severity-badge" style="background-color: {color};">{finding['severity']}</span>
                </div>
                <div class="finding-content">
                    <p><strong>Account:</strong> {finding['account']} | <strong>Region:</strong> {finding['region']}</p>
                    <p><strong>Risk Score:</strong> {finding['risk_score']}/10 | <strong>Effort:</strong> {finding['remediation_effort']}</p>
                    <p><strong>Business Impact:</strong> {finding['business_impact']}</p>
                    
                    <h4>Remediation Steps:</h4>
                    <ol>{steps_html}</ol>
                    
                    <p><strong>AWS Documentation:</strong> <a href="{finding['aws_documentation']}" target="_blank">View Guide</a></p>
                </div>
            </div>
            """
        
        # Helper function for control descriptions
        def get_control_description(framework_id, control_id):
            return self.control_descriptions.get(framework_id, {}).get(control_id, 'Control description not available')
        
        # Helper function for remediation links
        def get_remediation_link(framework_id, control_id):
            return self.control_remediation_links.get(framework_id, {}).get(control_id, '#')
        
        # Helper function for simple descriptions
        def get_simple_description(framework_id, control_id):
            return self.control_simple_descriptions.get(framework_id, {}).get(control_id, 'Simple description not available')
        
        # Generate roadmap HTML
        roadmap_html = ""
        roadmap_titles = {
            'immediate_action_required': 'Immediate Action Required',
            'short_term_improvements': 'Short-term Improvements', 
            'long_term_enhancements': 'Long-term Enhancements'
        }
        
        for category, category_data in report['remediation_roadmap'].items():
            title = roadmap_titles.get(category, category.replace('_', ' ').title())
            roadmap_html += f'''
            <div style="margin-bottom: 30px; padding: 20px; border: 1px solid #e8ecef; border-radius: 10px; background: #f8f9fa;">
                <h3 style="color: #2c3e50; margin-bottom: 15px;">{title}</h3>
                <p><strong>Timeframe:</strong> {category_data['timeframe']}</p>
                <p><strong>Priority Items:</strong> {category_data['count']}</p>
                <div style="display: grid; gap: 15px; margin-top: 20px;">
            '''
            
            for item in category_data.get('findings', []):
                roadmap_html += f'''
                    <div style="border: 1px solid #e8ecef; border-radius: 8px; padding: 15px; background: white;">
                        <h4 style="margin: 0 0 10px 0; color: #2c3e50;">{item['title']}</h4>
                        <p style="margin: 0; color: #666;">{item.get('business_impact', 'Business impact assessment pending')}</p>
                        <div style="margin-top: 10px; font-size: 0.85em;">
                            <strong>Risk Score:</strong> <span style="color: #e74c3c;">{item.get('risk_score', 'N/A')}/10</span>
                            <span style="margin-left: 20px;"><strong>Effort:</strong> {item.get('remediation_effort', 'TBD')}</span>
                        </div>
                    </div>
                '''
            
            roadmap_html += '''
                </div>
            </div>
            '''
        
        # Generate compliance details HTML
        compliance_details_html = ""
        for framework_id, framework_data in report.get('compliance_scores', {}).items():
            compliance_details_html += f'''
            <div style="margin-top: 30px;">
                <h3>{framework_data["name"]} - Control Details</h3>
                <div style="display: grid; gap: 15px; margin-top: 15px;">
            '''
            
            for control_id, control_info in framework_data["control_details"].items():
                bg_color = '#f8fff8' if control_info['passed'] else '#fff8f8'
                status_color = '#27ae60' if control_info['passed'] else '#e74c3c'
                status_text = '✅ PASS' if control_info['passed'] else '❌ FAIL'
                description = get_control_description(framework_id, control_id)
                simple_description = get_simple_description(framework_id, control_id)
                remediation_link = get_remediation_link(framework_id, control_id)
                
                checks_html = ""
                for check in control_info['checks']:
                    check_color = '#27ae60' if check['status'] == 'PASS' else '#e74c3c'
                    checks_html += f'<span style="margin-left: 10px; color: {check_color};">{check["check_id"]} ({check["status"]})</span>'
                
                compliance_details_html += f'''
                    <div style="border: 1px solid #e8ecef; border-radius: 8px; padding: 15px; background: {bg_color};">
                        <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 10px;">
                            <strong>{control_id}</strong>
                            <span style="color: {status_color}; font-weight: bold;">{status_text}</span>
                        </div>
                        <div style="font-size: 0.9em; color: #666; margin-bottom: 10px;">
                            <strong>What this means:</strong> {simple_description}
                        </div>
                        <div style="font-size: 0.85em; color: #888; margin-bottom: 10px; font-style: italic;">
                            <strong>Technical details:</strong> {description}
                        </div>
                        <div style="font-size: 0.85em;">
                            <strong>Checks:</strong>
                            {checks_html}
                        </div>
                        <div style="margin-top: 10px;">
                            <a href="{remediation_link}" target="_blank" style="color: #3498db; text-decoration: none; font-size: 0.85em;">
                                📖 AWS Remediation Guide →
                            </a>
                        </div>
                    </div>
                '''
            
            compliance_details_html += '''
                </div>
            </div>
            '''
        
        return f"""
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>AWS Security Assessment Report - Peter Hallen Security Services</title>
    <script src="https://cdn.jsdelivr.net/npm/chart.js"></script>
    <style>
        * {{ margin: 0; padding: 0; box-sizing: border-box; }}
        body {{ font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; line-height: 1.6; color: #2c3e50; background: #ecf0f1; }}
        .container {{ max-width: 1200px; margin: 0 auto; padding: 20px; }}
        .header {{ background: linear-gradient(135deg, #3498db 0%, #2980b9 100%); color: white; padding: 30px; border-radius: 12px; margin-bottom: 30px; text-align: center; box-shadow: 0 4px 15px rgba(52, 152, 219, 0.3); }}
        .header h1 {{ font-size: 2.5em; margin-bottom: 10px; }}
        .header p {{ font-size: 1.1em; opacity: 0.9; }}
        
        .dashboard {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(300px, 1fr)); gap: 20px; margin-bottom: 30px; }}
        .dashboard-card {{ background: white; padding: 25px; border-radius: 12px; box-shadow: 0 4px 20px rgba(0,0,0,0.08); border: 1px solid #e8ecef; }}
        .dashboard-card h3 {{ color: #2c3e50; margin-bottom: 15px; font-size: 1.2em; }}
        .metric {{ text-align: center; }}
        .metric-value {{ font-size: 2.5em; font-weight: bold; color: #3498db; }}
        .metric-label {{ color: #7f8c8d; font-size: 0.9em; text-transform: uppercase; letter-spacing: 1px; }}
        
        .chart-container {{ position: relative; height: 300px; }}
        .chart-small {{ height: 200px; }}
        
        .section {{ background: white; margin-bottom: 30px; border-radius: 12px; box-shadow: 0 4px 20px rgba(0,0,0,0.08); border: 1px solid #e8ecef; }}
        .section-header {{ background: linear-gradient(135deg, #34495e 0%, #2c3e50 100%); color: white; padding: 20px; border-radius: 12px 12px 0 0; }}
        .section-content {{ padding: 25px; }}
        
        .summary-grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap: 20px; }}
        .summary-item {{ text-align: center; padding: 20px; background: #f8f9fa; border-radius: 8px; }}
        .summary-value {{ font-size: 2em; font-weight: bold; color: #2c3e50; }}
        .summary-label {{ color: #7f8c8d; font-size: 0.9em; }}
        
        .finding-card {{ border: 1px solid #e8ecef; border-radius: 10px; margin-bottom: 20px; overflow: hidden; box-shadow: 0 2px 8px rgba(0,0,0,0.06); }}
        .finding-header {{ background: linear-gradient(135deg, #f8f9fa 0%, #e9ecef 100%); padding: 18px; display: flex; justify-content: space-between; align-items: center; border-bottom: 1px solid #e8ecef; }}
        .finding-header h3 {{ margin: 0; color: #2c3e50; }}
        .severity-badge {{ color: white; padding: 6px 14px; border-radius: 25px; font-size: 0.85em; font-weight: bold; text-transform: uppercase; letter-spacing: 0.5px; }}
        .finding-content {{ padding: 20px; }}
        .finding-content h4 {{ margin: 15px 0 10px 0; color: #2c3e50; }}
        .finding-content ol {{ margin-left: 20px; }}
        .finding-content li {{ margin-bottom: 5px; }}
        .finding-content a {{ color: #3498db; text-decoration: none; }}
        .finding-content a:hover {{ text-decoration: underline; }}
        
        /* Tab Navigation */
        .tab-nav {{ display: flex; background: white; border-radius: 12px 12px 0 0; box-shadow: 0 2px 10px rgba(0,0,0,0.1); margin-bottom: 0; }}
        .tab-btn {{ flex: 1; padding: 15px 20px; background: none; border: none; cursor: pointer; font-size: 1em; font-weight: 500; color: #7f8c8d; border-bottom: 3px solid transparent; transition: all 0.3s; }}
        .tab-btn.active {{ color: #2c3e50; border-bottom-color: #3498db; background: #f8f9fa; }}
        .tab-btn:hover {{ background: #f8f9fa; }}
        
        .tab-content {{ display: none; background: white; padding: 30px; border-radius: 0 0 12px 12px; box-shadow: 0 4px 20px rgba(0,0,0,0.08); border: 1px solid #e8ecef; border-top: none; }}
        .tab-content.active {{ display: block; }}
        
        @media (max-width: 768px) {{
            .dashboard {{ grid-template-columns: 1fr; }}
            .summary-grid {{ grid-template-columns: repeat(2, 1fr); }}
            .header h1 {{ font-size: 2em; }}
            .tab-nav {{ flex-direction: column; }}
        }}
    </style>
</head>
<body>
    <div class="container">
        <div class="header">
            <h1>🛡️ AWS Security Assessment</h1>
            <p>Generated on {exec_summary['assessment_timestamp'][:19].replace('T', ' ')}</p>
            <p style="margin-top: 10px; font-size: 14px; color: #ecf0f1;">Report by <a href="https://peterhallen.com" target="_blank" style="color: white; text-decoration: none; font-weight: bold; border-bottom: 1px solid rgba(255,255,255,0.5);">Peter Hallen Security Services</a></p>
        </div>
        
        <!-- Executive Dashboard -->
        <div class="dashboard">
            <div class="dashboard-card">
                <div class="metric">
                    <div class="metric-value" style="color: {'#27ae60' if exec_summary['overall_risk_score'] <= 3 else '#e67e22' if exec_summary['overall_risk_score'] <= 6 else '#e74c3c'}">{exec_summary['overall_risk_score']:.1f}/10</div>
                    <div class="metric-label">Risk Score</div>
                </div>
            </div>
            <div class="dashboard-card">
                <div class="metric">
                    <div class="metric-value" style="color: {'#27ae60' if exec_summary['compliance_percentage'] >= 80 else '#e67e22' if exec_summary['compliance_percentage'] >= 60 else '#e74c3c'}">{exec_summary['compliance_percentage']:.0f}%</div>
                    <div class="metric-label">Compliance</div>
                </div>
            </div>
            <div class="dashboard-card">
                <div class="metric">
                    <div class="metric-value">{exec_summary['total_findings']}</div>
                    <div class="metric-label">Total Findings</div>
                </div>
            </div>
            <div class="dashboard-card">
                <div class="metric">
                    <div class="metric-value">{exec_summary['high_priority_actions']}</div>
                    <div class="metric-label">High Priority</div>
                </div>
            </div>
        </div>

        <!-- Tab Navigation -->
        <div class="tab-nav">
            <button class="tab-btn active" onclick="showTab('overview')">📊 Overview</button>
            <button class="tab-btn" onclick="showTab('compliance')">📋 Compliance</button>
            <button class="tab-btn" onclick="showTab('cost')">💰 Cost Analysis</button>
            <button class="tab-btn" onclick="showTab('findings')">🔍 Security Findings</button>
            <button class="tab-btn" onclick="showTab('roadmap')">🗺️ Roadmap</button>
        </div>

        <!-- Overview Tab -->
        <div id="overview" class="tab-content active">
            <div class="dashboard">
                <div class="dashboard-card">
                    <h3>Risk Score Trend</h3>
                    <div class="chart-container chart-small">
                        <canvas id="riskTrendChart"></canvas>
                    </div>
                </div>
                <div class="dashboard-card">
                    <h3>Findings by Severity</h3>
                    <div class="chart-container chart-small">
                        <canvas id="severityChart"></canvas>
                    </div>
                </div>
            </div>
            <div class="summary-grid">
                <div class="summary-item">
                    <div class="summary-value">{exec_summary.get('critical_findings', 0)}</div>
                    <div class="summary-label">Critical</div>
                </div>
                <div class="summary-item">
                    <div class="summary-value">{exec_summary.get('high_findings', 0)}</div>
                    <div class="summary-label">High</div>
                </div>
                <div class="summary-item">
                    <div class="summary-value">{exec_summary.get('medium_findings', 0)}</div>
                    <div class="summary-label">Medium</div>
                </div>
                <div class="summary-item">
                    <div class="summary-value">{exec_summary.get('low_findings', 0)}</div>
                    <div class="summary-label">Low</div>
                </div>
            </div>
        </div>

        <!-- Compliance Tab -->
        <div id="compliance" class="tab-content">
            <div class="dashboard">
                {"".join([f'''
                <div class="dashboard-card">
                    <h3>{framework_data["name"]}</h3>
                    <div class="metric">
                        <div class="metric-value" style="color: {'#27ae60' if framework_data['score'] >= 80 else '#e67e22' if framework_data['score'] >= 60 else '#e74c3c'}">{framework_data["score"]:.1f}%</div>
                        <div class="metric-label">{framework_data["passed_controls"]}/{framework_data["total_controls"]} Controls</div>
                    </div>
                </div>
                ''' for framework_id, framework_data in report.get('compliance_scores', {}).items()])}
            </div>
            {compliance_details_html}
        </div>

        <!-- Cost Analysis Tab -->
        <div id="cost" class="tab-content">
            <div class="dashboard">
                <div class="dashboard-card">
                    <div class="metric">
                        <div class="metric-value">${report.get('raw_assessment_data', {}).get('cost_analysis', {}).get('total_monthly_cost', 0):.2f}</div>
                        <div class="metric-label">Monthly Cost</div>
                    </div>
                </div>
                <div class="dashboard-card">
                    <div class="metric">
                        <div class="metric-value">${sum([finding.get('monthly_savings', 0) for finding in report.get('findings', []) if finding.get('id', '').startswith('orphaned_')]):.2f}</div>
                        <div class="metric-label">Orphaned Resources Savings</div>
                    </div>
                </div>
                <div class="dashboard-card">
                    <div class="metric">
                        <div class="metric-value">${report.get('raw_assessment_data', {}).get('cost_analysis', {}).get('potential_monthly_savings', {}).get('total', 0):.2f}</div>
                        <div class="metric-label">Total Potential Savings</div>
                    </div>
                </div>
                <div class="dashboard-card">
                    <h3>Orphaned Resources</h3>
                    <div style="text-align: left;">
                        {"".join([f"<p><strong>{finding['title']}:</strong> ${finding.get('monthly_savings', 0):.2f}/mo ({finding.get('resource_count', 0)} resources)</p>" for finding in report.get('findings', []) if finding.get('id', '').startswith('orphaned_') and finding.get('monthly_savings', 0) > 0][:5])}
                    </div>
                </div>
            </div>
        </div>

        <!-- Security Findings Tab -->
        <div id="findings" class="tab-content">
            {"".join([f'''
            <div class="finding-card">
                <div class="finding-header">
                    <h3>{finding['title']}</h3>
                    <span class="severity-badge" style="background-color: {severity_colors.get(finding.get('severity', 'MEDIUM'), '#f39c12')}">{finding.get('severity', 'MEDIUM')}</span>
                </div>
                <div class="finding-content">
                    <p><strong>Business Impact:</strong> {finding.get('business_impact', 'Impact assessment pending')}</p>
                    <p><strong>Risk Score:</strong> {finding.get('risk_score', 'N/A')}/10</p>
                    <h4>Remediation Steps:</h4>
                    <ol>
                        {"".join([f"<li>{step}</li>" for step in finding.get('remediation_steps', ['Remediation steps being developed'])])}
                    </ol>
                    <div style="margin-top: 15px;">
                        {"".join([f'<p><a href="{link}" target="_blank" style="color: #3498db; text-decoration: none;">📖 {link_text} →</a></p>' for link, link_text in finding.get('documentation_links', [])])}
                        <p><a href="https://docs.aws.amazon.com/security/" target="_blank" style="color: #3498db; text-decoration: none;">📖 AWS Security Best Practices →</a></p>
                    </div>
                </div>
            </div>
            ''' for finding in report['findings']])}
        </div>

        <!-- Roadmap Tab -->
        <div id="roadmap" class="tab-content">
            {roadmap_html}
        </div>

        <script>
        function showTab(tabName) {{
            // Hide all tab contents
            const contents = document.querySelectorAll('.tab-content');
            contents.forEach(content => content.classList.remove('active'));
            
            // Remove active class from all buttons
            const buttons = document.querySelectorAll('.tab-btn');
            buttons.forEach(btn => btn.classList.remove('active'));
            
            // Show selected tab and activate button
            document.getElementById(tabName).classList.add('active');
            event.target.classList.add('active');
        }}
        </script>
                    <div class="summary-item">
                        <div class="summary-value">{exec_summary['accounts_assessed']}</div>
                        <div class="summary-label">Accounts Assessed</div>
                    </div>
                    <div class="summary-item">
                        <div class="summary-value">{exec_summary['critical_findings']}</div>
                        <div class="summary-label">Critical Findings</div>
                    </div>
                    <div class="summary-item">
                        <div class="summary-value">{exec_summary['high_findings']}</div>
                        <div class="summary-label">High Findings</div>
                    </div>
                    <div class="summary-item">
                        <div class="summary-value">{exec_summary['total_findings']}</div>
                        <div class="summary-label">Total Findings</div>
                    </div>
                </div>
            </div>
        </div>

    </div>

    <script>
        // Risk Trend Chart
        const riskCtx = document.getElementById('riskTrendChart').getContext('2d');
        new Chart(riskCtx, {{
            type: 'line',
            data: {{
                labels: {[f"'{item['date']}'" for item in risk_trend_data]},
                datasets: [{{
                    label: 'Risk Score',
                    data: {[item['score'] for item in risk_trend_data]},
                    borderColor: '#e74c3c',
                    backgroundColor: 'rgba(231, 76, 60, 0.1)',
                    borderWidth: 3,
                    fill: true,
                    tension: 0.4
                }}]
            }},
            options: {{
                responsive: true,
                maintainAspectRatio: false,
                scales: {{
                    y: {{
                        beginAtZero: true,
                        max: 10,
                        ticks: {{
                            color: '#7f8c8d'
                        }}
                    }},
                    x: {{
                        ticks: {{
                            color: '#7f8c8d'
                        }}
                    }}
                }},
                plugins: {{
                    legend: {{
                        display: false
                    }}
                }}
            }}
        }});

        // Severity Distribution Chart
        const severityCtx = document.getElementById('severityChart').getContext('2d');
        new Chart(severityCtx, {{
            type: 'doughnut',
            data: {{
                labels: ['Critical', 'High', 'Medium', 'Low', 'Info'],
                datasets: [{{
                    data: [{severity_counts['CRITICAL']}, {severity_counts['HIGH']}, {severity_counts['MEDIUM']}, {severity_counts['LOW']}, {severity_counts['INFO']}],
                    backgroundColor: ['#e74c3c', '#e67e22', '#f39c12', '#27ae60', '#3498db'],
                    borderWidth: 0
                }}]
            }},
            options: {{
                responsive: true,
                maintainAspectRatio: false,
                plugins: {{
                    legend: {{
                        position: 'bottom',
                        labels: {{
                            color: '#7f8c8d',
                            usePointStyle: true,
                            padding: 15
                        }}
                    }}
                }}
            }}
        }});
    </script>
</body>
</html>
        """
    
    def generate_roadmap(self, findings: List[Dict]) -> Dict:
        critical_high = [f for f in findings if f['severity'] in ['CRITICAL', 'HIGH']]
        medium = [f for f in findings if f['severity'] == 'MEDIUM']
        low = [f for f in findings if f['severity'] == 'LOW']
        
        return {
            'immediate_action_required': {
                'timeframe': '0-7 days',
                'findings': critical_high[:3],
                'count': len(critical_high)
            },
            'short_term_improvements': {
                'timeframe': '1-4 weeks', 
                'findings': medium[:5],
                'count': len(medium)
            },
            'long_term_enhancements': {
                'timeframe': '1-3 months',
                'findings': low[:5],
                'count': len(low)
            }
        }

def main():
    # Find latest assessment file
    import glob
    import webbrowser
    assessment_files = glob.glob('security-assessment_*.json')
    
    if not assessment_files:
        print("❌ No assessment files found.")
        print("Run an assessment first:")
        print("  python3 security-assessment.py")
        print("  python3 multi-account-assessment.py")
        return
    
    # Use the most recent file
    latest_file = max(assessment_files, key=os.path.getctime)
    print(f"📊 Using assessment file: {latest_file}")
    
    with open(latest_file, 'r') as f:
        raw_data = json.load(f)
    
    reporter = EnhancedSecurityReport()
    enhanced_report = reporter.generate_enhanced_report(raw_data)
    
    # Save enhanced JSON report
    timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
    os.makedirs('reports', exist_ok=True)
    json_filename = f'reports/enhanced_security_report_{timestamp}.json'
    
    with open(json_filename, 'w') as f:
        json.dump(enhanced_report, f, indent=2, default=str)
    
    # Generate HTML report
    html_filename = reporter.generate_html_report(enhanced_report)
    
    print(f"Enhanced JSON report saved to: {json_filename}")
    print(f"HTML report saved to: {html_filename}")
    print(f"Risk Score: {enhanced_report['executive_summary']['overall_risk_score']}/10")
    print(f"Compliance: {enhanced_report['executive_summary']['compliance_percentage']}%")
    
    # Open HTML report in browser
    try:
        webbrowser.open(f'file://{os.path.abspath(html_filename)}')
        print("🌐 Opened report in browser")
    except Exception as e:
        print(f"⚠️  Could not open browser: {e}")
        print(f"📁 Manually open: {html_filename}")

if __name__ == "__main__":
    main()
