.PHONY: setup install scan multi report clean help aws-setup aws-credentials target-setup

# Default target
help:
	@echo "🛡️  AWS Security Assessment Tools"
	@echo "================================="
	@echo ""
	@echo "Quick commands:"
	@echo "  make setup    - Install dependencies and configure"
	@echo "  make scan     - Run single account assessment"
	@echo "  make multi    - Run multi-account assessment"
	@echo "  make report   - Generate enhanced HTML report"
	@echo "  make clean    - Remove generated reports"
	@echo "  make install  - Install as system command"
	@echo "  make aws-setup - Bootstrap AWS user and role setup"
	@echo "  make aws-credentials - Configure AWS credentials"
	@echo "  make target-setup - Setup role in target account"

# Setup and install dependencies
setup:
	@echo "📦 Installing dependencies..."
	pip3 install -r requirements.txt
	@if [ ! -f config.yaml ]; then \
		cp config.example.yaml config.yaml; \
		echo "✅ Created config.yaml - please edit with your settings"; \
	fi
	@chmod +x *.py setup.sh
	@echo "✅ Setup complete!"

# Bootstrap AWS setup
aws-setup:
	@echo "🔧 Bootstrapping AWS setup..."
	@chmod +x bootstrap-aws-setup.sh
	@./bootstrap-aws-setup.sh

# Configure AWS credentials
aws-credentials:
	@echo "🔐 Configuring AWS credentials..."
	@chmod +x configure-aws-credentials.sh
	@./configure-aws-credentials.sh

# Setup target account
target-setup:
	@echo "🏢 Setting up target account..."
	@chmod +x setup-target-account.sh
	@./setup-target-account.sh

# Install system-wide (optional)

# Install system-wide (optional)
install: setup
	@echo "🔧 Installing system command..."
	@sudo ln -sf $(PWD)/run.py /usr/local/bin/aws-security-scan
	@echo "✅ Installed! Run 'aws-security-scan' from anywhere"

# Quick single account scan
scan:
	@echo "🔍 Running single account assessment..."
	@python3 security-assessment.py

# Multi-account assessment
multi:
	@echo "🏢 Running multi-account assessment..."
	@python3 multi-account-assessment.py --output summary

# Generate enhanced report
report:
	@echo "📊 Generating enhanced report..."
	@python3 enhanced_report.py

# Interactive launcher
run:
	@python3 run.py

# Clean up generated files
clean:
	@echo "🧹 Cleaning up generated reports..."
	@rm -f security-assessment_*.json
	@rm -rf reports/
	@rm -rf __pycache__
	@echo "✅ Cleanup complete!"

# Check AWS credentials
check:
	@echo "🔑 Checking AWS credentials..."
	@aws sts get-caller-identity || echo "❌ AWS credentials not configured"
