#!/bin/bash

# Banking Compliance Scanner
# Version: 1.1 - Updated for Prowler 5.12.0
# Purpose: Orchestrate Prowler scans for banking compliance

set -e

# Color codes for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m'

# Configuration
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(dirname "$SCRIPT_DIR")"
REPORTS_DIR="$PROJECT_ROOT/reports"
TIMESTAMP=$(date +%Y%m%d_%H%M%S)

# Check if we're in virtual environment, if not activate it
if [[ "$VIRTUAL_ENV" == "" ]]; then
    if [ -d "$PROJECT_ROOT/venv" ]; then
        echo -e "${YELLOW}[*] Activating virtual environment...${NC}"
        source "$PROJECT_ROOT/venv/bin/activate"
    fi
fi

# Determine Prowler path
PROWLER_CMD="prowler"
if ! command -v prowler &> /dev/null; then
    if [ -f "$PROJECT_ROOT/venv/bin/prowler" ]; then
        PROWLER_CMD="$PROJECT_ROOT/venv/bin/prowler"
    else
        echo -e "${RED}[!] Prowler not found. Run setup.sh first.${NC}"
        exit 1
    fi
fi

# Python from the virtual environment if available
PYTHON_CMD="python3"
if [ -f "$PROJECT_ROOT/venv/bin/python3" ]; then
    PYTHON_CMD="$PROJECT_ROOT/venv/bin/python3"
fi

# Function: Display banner
show_banner() {
    echo -e "${GREEN}"
    echo "╔════════════════════════════════════════════╗"
    echo "║   Cloud Banking Compliance Scanner         ║"
    echo "║        Powered by Prowler                  ║"
    echo "╚════════════════════════════════════════════╝"
    echo -e "${NC}"
}

# Function: Check prerequisites
check_prerequisites() {
    echo -e "${YELLOW}[*] Checking prerequisites...${NC}"
    
    # Check Prowler
    if ! $PROWLER_CMD --version &> /dev/null; then
        echo -e "${RED}[!] Prowler not working. Please run setup.sh${NC}"
        exit 1
    fi
    
    # Check AWS CLI
    if ! command -v aws &> /dev/null; then
        echo -e "${RED}[!] AWS CLI not found. Please install AWS CLI.${NC}"
        echo "Run: sudo apt install awscli"
        exit 1
    fi
    
    # Check AWS credentials
    if ! aws sts get-caller-identity &> /dev/null; then
        echo -e "${RED}[!] No working AWS credentials found.${NC}"
        echo "Use temporary credentials with read-only access, e.g.: aws sso login --profile <profile>"
        echo "See SECURITY.md (avoid long-lived keys from 'aws configure')."
        exit 1
    fi
    
    echo -e "${GREEN}[✓] All prerequisites met${NC}"
}

# Function: Run Prowler without letting "checks failed" stop the script
# Prowler exit codes: 0 = all checks passed, 3 = scan finished but some checks
# FAILED, anything else = Prowler itself errored. Because this script uses
# `set -e`, exit code 3 used to abort the run before the executive summary
# was generated. We treat 3 as a normal result and only stop on real errors.
run_prowler() {
    local rc=0
    "$PROWLER_CMD" "$@" || rc=$?
    if [ "$rc" -eq 3 ]; then
        echo -e "${YELLOW}[!] Scan finished with failed checks (Prowler exit code 3)${NC}"
        return 0
    fi
    if [ "$rc" -ne 0 ]; then
        echo -e "${RED}[!] Prowler failed with exit code ${rc}${NC}"
    fi
    return "$rc"
}

# Function: Run compliance scan
run_compliance_scan() {
    local framework=$1
    local output_name="${framework}_${TIMESTAMP}"
    
    echo -e "${YELLOW}[*] Running ${framework} compliance scan...${NC}"
    
    case $framework in
        "pci-dss")
            run_prowler aws \
                --compliance pci_4.0_aws \
                --output-formats json-ocsf html \
                --output-directory "$REPORTS_DIR" \
                --output-filename "$output_name" 
            ;;
        "sox")
            run_prowler aws \
                --compliance soc2_aws \
                --output-formats json-ocsf html \
                --output-directory "$REPORTS_DIR" \
                --output-filename "$output_name" 
            ;;
        "cis")
            run_prowler aws \
                --compliance cis_2.0_aws \
                --output-formats json-ocsf html \
                --output-directory "$REPORTS_DIR" \
                --output-filename "$output_name" 
            ;;
        "ffiec")
            run_prowler aws \
                --compliance ffiec_aws \
                --output-formats json-ocsf html \
                --output-directory "$REPORTS_DIR" \
                --output-filename "$output_name" 
            ;;
        "quick-test")
            # Quick test with just a few checks
            echo -e "${YELLOW}[*] Running quick test scan (limited checks)...${NC}"
            run_prowler aws \
                --check iam_root_mfa_enabled iam_password_policy_uppercase s3_bucket_level_public_access_block \
                --output-formats json-ocsf html \
                --output-directory "$REPORTS_DIR" \
                --output-filename "quick_test_${TIMESTAMP}" 
            ;;
        "exposure")
            # Credential and secret exposure checks. The list lives in
            # scripts/exposure_checks.py so the scanner and the scoring
            # always agree on which checks these are.
            echo -e "${YELLOW}[*] Running credential and secret exposure checks...${NC}"
            local exposure_checks
            exposure_checks=$("$PYTHON_CMD" "$SCRIPT_DIR/exposure_checks.py" --list)
            # Word splitting is intended here: one argument per check ID
            # shellcheck disable=SC2086
            run_prowler aws \
                --checks $exposure_checks \
                --output-formats json-ocsf html \
                --output-directory "$REPORTS_DIR" \
                --output-filename "$output_name"
            ;;
        "all-banking")
            # Run multiple compliance frameworks relevant to banking
            echo -e "${YELLOW}[*] Running comprehensive banking compliance scan...${NC}"
            
            # PCI-DSS
            echo -e "${YELLOW}Running PCI-DSS checks...${NC}"
            run_prowler aws \
                --compliance pci_4.0_aws \
                --output-formats json-ocsf \
                --output-directory "$REPORTS_DIR" \
                --output-filename "banking_pci_${TIMESTAMP}" 
            
            # SOC2
            echo -e "${YELLOW}Running SOC2 checks...${NC}"
            run_prowler aws \
                --compliance soc2_aws \
                --output-formats json-ocsf \
                --output-directory "$REPORTS_DIR" \
                --output-filename "banking_soc2_${TIMESTAMP}" 
            
            # FFIEC
            echo -e "${YELLOW}Running FFIEC checks...${NC}"
            run_prowler aws \
                --compliance ffiec_aws \
                --output-formats json-ocsf html \
                --output-directory "$REPORTS_DIR" \
                --output-filename "banking_comprehensive_${TIMESTAMP}" 
            ;;
        *)
            echo -e "${RED}[!] Unknown framework: $framework${NC}"
            echo "Available options: pci-dss, sox, cis, ffiec, exposure, quick-test, all-banking"
            return 1
            ;;
    esac
    
    echo -e "${GREEN}[✓] ${framework} scan completed${NC}"
}

# Function: Generate summary report
generate_summary() {
    echo -e "${YELLOW}[*] Generating executive summary...${NC}"
    
    # Find the latest JSON report
    LATEST_JSON=$(ls -t "$REPORTS_DIR"/*"${TIMESTAMP}"*.ocsf.json 2>/dev/null | head -n1)
    
    if [ -z "$LATEST_JSON" ]; then
        echo -e "${YELLOW}[!] No JSON report found, skipping summary generation${NC}"
        return
    fi
    
    $PYTHON_CMD "$SCRIPT_DIR/generate_summary.py" \
        --reports-dir "$REPORTS_DIR" \
        --timestamp "$TIMESTAMP"
    
    echo -e "${GREEN}[✓] Summary generated${NC}"
}

# Function: List available compliance frameworks
list_frameworks() {
    echo -e "${GREEN}Available Banking-Relevant Compliance Frameworks:${NC}"
    echo "  • pci-dss    - PCI Data Security Standard v4.0"
    echo "  • sox        - SOC 2 criteria (closest proxy for SOX IT general controls)"
    echo "  • cis        - CIS AWS Foundations Benchmark 2.0"
    echo "  • ffiec      - Federal Financial Institutions Examination Council"
    echo "  • exposure   - Stale credentials, admin attached to users, plain-text secrets"
    echo "  • all-banking - Run all banking compliance frameworks"
    echo "  • quick-test - Quick test with minimal checks"
    echo ""
    echo "To see all available Prowler compliance frameworks:"
    echo "  prowler aws --list-compliance"
}

# Main execution
main() {
    show_banner
    
    # Parse arguments
    FRAMEWORK=${1:-""}
    
    if [ -z "$FRAMEWORK" ]; then
        echo -e "${YELLOW}No framework specified${NC}"
        echo ""
        list_frameworks
        echo ""
        echo "Usage: $0 <framework>"
        echo "Example: $0 quick-test"
        exit 0
    fi
    
    if [ "$FRAMEWORK" == "list" ]; then
        list_frameworks
        exit 0
    fi
    
    check_prerequisites
    
    echo -e "${YELLOW}[*] Running framework: ${FRAMEWORK}${NC}"
    
    # Create reports directory if it doesn't exist
    mkdir -p "$REPORTS_DIR"
    
    # Run scan
    run_compliance_scan "$FRAMEWORK"
    
    # Generate summary
    generate_summary
    
    echo -e "${GREEN}"
    echo "════════════════════════════════════════"
    echo "    Scan Complete!"
    echo "    Reports saved in: $REPORTS_DIR"
    echo "    Timestamp: $TIMESTAMP"
    
    # List generated files
    echo ""
    echo "    Generated files:"
    for file in "$REPORTS_DIR"/*"$TIMESTAMP"*; do
        if [ -f "$file" ]; then
            echo "    • $(basename "$file")"
        fi
    done
    
    echo "════════════════════════════════════════"
    echo -e "${NC}"
}

# Run main function
main "$@"
