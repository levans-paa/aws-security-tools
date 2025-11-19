#!/usr/bin/env python3
"""
Simple launcher script for AWS Security Assessment Tools
Makes it easy to run assessments without remembering command line options
"""

import os
import sys
import subprocess
import json
from pathlib import Path

def check_dependencies():
    """Check if required dependencies are installed"""
    try:
        import boto3
        import yaml
    except ImportError as e:
        print(f"❌ Missing dependency: {e}")
        print("Run: pip3 install -r requirements.txt")
        return False
    return True

def check_aws_credentials():
    """Check if AWS credentials are configured"""
    try:
        import boto3
        sts = boto3.client('sts')
        identity = sts.get_caller_identity()
        return identity['Account']
    except Exception:
        return None

def check_config():
    """Check if config.yaml exists"""
    return Path('config.yaml').exists()

def main():
    print("🛡️  AWS Security Assessment Tools")
    print("=================================")
    
    # Check dependencies
    if not check_dependencies():
        sys.exit(1)
    
    # Check AWS credentials
    account_id = check_aws_credentials()
    if account_id:
        print(f"✅ AWS credentials configured (Account: {account_id})")
    else:
        print("⚠️  AWS credentials not configured")
        print("   Run: aws configure")
        print("   Or set environment variables")
    
    # Check config
    if not check_config():
        print("⚠️  config.yaml not found")
        print("   Run: cp config.example.yaml config.yaml")
        print("   Then edit config.yaml with your settings")
    
    print("\n🚀 Choose an option:")
    print("1. Quick scan (current account)")
    print("2. Multi-account assessment") 
    print("3. Generate enhanced report from existing data")
    print("4. Setup help")
    print("5. Exit")
    
    while True:
        try:
            choice = input("\nEnter choice (1-5): ").strip()
            
            if choice == '1':
                print("\n🔍 Running single account assessment...")
                subprocess.run([sys.executable, 'security-assessment.py'])
                break
                
            elif choice == '2':
                if not check_config():
                    print("❌ config.yaml required for multi-account assessment")
                    break
                print("\n🏢 Running multi-account assessment...")
                subprocess.run([sys.executable, 'multi-account-assessment.py', '--output', 'summary'])
                break
                
            elif choice == '3':
                # Find latest assessment file
                assessment_files = list(Path('.').glob('security-assessment_*.json'))
                if not assessment_files:
                    print("❌ No assessment files found. Run an assessment first.")
                    break
                
                latest_file = max(assessment_files, key=os.path.getctime)
                print(f"\n📊 Generating enhanced report from {latest_file}...")
                
                # Generate enhanced report
                from enhanced_report import EnhancedSecurityReport
                with open(latest_file, 'r') as f:
                    data = json.load(f)
                
                reporter = EnhancedSecurityReport()
                enhanced_report = reporter.generate_enhanced_report(data)
                html_file = reporter.generate_html_report(enhanced_report)
                
                print(f"✅ Enhanced report generated: {html_file}")
                
                # Try to open in browser
                try:
                    import webbrowser
                    webbrowser.open(f'file://{Path(html_file).absolute()}')
                    print("🌐 Opened report in browser")
                except:
                    print(f"📁 Open {html_file} in your browser")
                break
                
            elif choice == '4':
                print("\n📖 Setup Help:")
                print("1. Install dependencies: pip3 install -r requirements.txt")
                print("2. Configure AWS: aws configure")
                print("3. Copy config: cp config.example.yaml config.yaml")
                print("4. Edit config.yaml with your account details")
                print("5. Run assessment: python3 run.py")
                
            elif choice == '5':
                print("👋 Goodbye!")
                break
                
            else:
                print("❌ Invalid choice. Please enter 1-5.")
                
        except KeyboardInterrupt:
            print("\n👋 Goodbye!")
            break
        except Exception as e:
            print(f"❌ Error: {e}")
            break

if __name__ == "__main__":
    main()
