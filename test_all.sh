#!/bin/bash
# Test script for macOS Security Audit Tool

echo "======================================"
echo "Testing macOS Security Audit Tool"
echo "======================================"
echo ""

# Test 1: System Checks
echo "[1/5] Testing System Security Checks..." # Print header
python3 src/system_checks.py > /dev/null 2>&1 # Displays test progress to user
if [ $? -eq 0 ]; then # If succeeded
    echo "✓ System checks: PASSED"
else # If failed
    echo "✗ System checks: FAILED"
fi # End conditional
echo ""

# Test 2: User Checks
echo "[2/5] Testing User Account Checks..."
python3 src/user_checks.py > /dev/null 2>&1
if [ $? -eq 0 ]; then
    echo "✓ User checks: PASSED"
else
    echo "✗ User checks: FAILED"
fi
echo ""

# Test 3: File Checks
echo "[3/5] Testing File System Checks..."
python3 src/file_checks.py > /dev/null 2>&1
if [ $? -eq 0 ]; then
    echo "✓ File checks: PASSED"
else
    echo "✗ File checks: FAILED"
fi
echo ""

# Test 4: Network Checks
echo "[4/5] Testing Network Security Checks..."
python3 src/network_checks.py > /dev/null 2>&1
if [ $? -eq 0 ]; then
    echo "✓ Network checks: PASSED"
else
    echo "✗ Network checks: FAILED"
fi
echo ""

# Test 5: Full Audit
echo "[5/5] Testing Full Security Audit..."
python3 src/main.py -o reports/test_report.html > /dev/null 2>&1
if [ $? -eq 0 ] && [ -f reports/test_report.html ]; then
    echo "✓ Full audit: PASSED"
    echo "✓ Report generated successfully"
else
    echo "✗ Full audit: FAILED"
fi
echo ""

echo "======================================"
echo "Testing Complete!"
echo "======================================"