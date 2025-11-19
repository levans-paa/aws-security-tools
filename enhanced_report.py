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
        
        return {
            'report_metadata': {
                'report_version': '2.0',
                'generated_at': datetime.now().isoformat(),
                'report_type': 'AWS Security Assessment - Enhanced by Peter Hallen Security Services'
            },
            'executive_summary': executive_summary,
            'findings': enhanced_findings,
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
        
        @media (max-width: 768px) {{
            .dashboard {{ grid-template-columns: 1fr; }}
            .summary-grid {{ grid-template-columns: repeat(2, 1fr); }}
            .header h1 {{ font-size: 2em; }}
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
                    <div class="metric-value">{exec_summary['overall_risk_score']:.1f}</div>
                    <div class="metric-label">Risk Score</div>
                </div>
            </div>
            <div class="dashboard-card">
                <div class="metric">
                    <div class="metric-value">{exec_summary['compliance_percentage']:.0f}%</div>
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
        
        <!-- Charts Section -->
        <div class="section">
            <div class="section-header">
                <h2>📊 Security Analytics</h2>
            </div>
            <div class="section-content">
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
            </div>
        </div>

        <!-- Executive Summary -->
        <div class="section">
            <div class="section-header">
                <h2>📋 Executive Summary</h2>
            </div>
            <div class="section-content">
                <div class="summary-grid">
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

        <!-- Cost Analysis Section -->
        <div class="section">
            <div class="section-header">
                <h2>💰 Cost Analysis</h2>
            </div>
            <div class="section-content">
                <div class="dashboard">
                    <div class="dashboard-card">
                        <div class="metric">
                            <div class="metric-value">${report.get('raw_assessment_data', {}).get('cost_analysis', {}).get('total_monthly_cost', 0):.2f}</div>
                            <div class="metric-label">Monthly Cost</div>
                        </div>
                    </div>
                    <div class="dashboard-card">
                        <div class="metric">
                            <div class="metric-value">${report.get('raw_assessment_data', {}).get('cost_analysis', {}).get('potential_monthly_savings', {}).get('total', 0):.2f}</div>
                            <div class="metric-label">Potential Savings</div>
                        </div>
                    </div>
                    <div class="dashboard-card">
                        <h3>Top Cost Services</h3>
                        <div style="text-align: left;">
                            {"".join([f"<p><strong>{service}:</strong> ${cost:.2f}</p>" for service, cost in report.get('raw_assessment_data', {}).get('cost_analysis', {}).get('top_cost_services', [])[:3]])}
                        </div>
                    </div>
                    <div class="dashboard-card">
                        <h3>Rightsizing Opportunities</h3>
                        <div class="metric">
                            <div class="metric-value">{len(report.get('raw_assessment_data', {}).get('cost_analysis', {}).get('rightsizing_recommendations', []))}</div>
                            <div class="metric-label">Instances to Optimize</div>
                        </div>
                    </div>
                </div>
            </div>
        </div>

        <!-- Security Findings -->
        <div class="section">
            <div class="section-header">
                <h2>🔍 Security Findings</h2>
            </div>
            <div class="section-content">
                {findings_html}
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
