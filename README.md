# AccessAudit — The File Permission Security Checker

A local, read-only Python tool that reviews Windows file and folder Access Control Lists (ACLs) using PowerShell `Get-Acl` and numeric SIDs, flags selected broad allow grants, displays findings in a Streamlit dashboard, and exports safe CSV reports.

> **Disclaimer:** AccessAudit does not modify permissions or calculate effective access (it ignores Deny entries, full group memberships, and share permissions). Use it only on folders you own or have explicit permission to audit.

## Features

- **Read-Only ACL Inspection:** Uses PowerShell `Get-Acl` with numeric Security Identifiers (SIDs) rather than parsing localized `icacls` output.
- **Broad Group Flagging:** Checks allow rules for three well-known broad groups:
  - `Everyone` (`S-1-1-0`)
  - `Authenticated Users` (`S-1-5-11`)
  - `BUILTIN Users` (`S-1-5-32-545`)
- **Risk Classification:** Labels each item as `High` (broad write/control), `Medium` (broad read/list), `No flag` (no selected broad allow rule matched), or `Review` (no readable rules or ACL read error).
- **Safe Demo Mode:** Includes fictional test records (`demo.json`) so you can explore the dashboard and rules without touching real Windows permissions.
- **CSV Export with Formula Protection:** Neutralizes spreadsheet formula prefixes (`=`, `+`, `-`, `@`) in filenames before exporting.
- **Automated Unit Tests:** Includes 6 `unittest` tests covering broad write/read rules, deny/inherit-only handling, demo data, and CSV formula sanitization.

## Project Structure

```text
AccessAudit/
├── .streamlit/
│   └── config.toml       # Custom Streamlit theme
├── scanner.py            # Rule engine, risk labels, and safe CSV export
├── windows_acl.py        # Read-only PowerShell Get-Acl collector
├── dashboard.py          # Streamlit web interface
├── test_scanner.py       # Automated unit tests
├── demo.json             # Fictional sample ACL records
├── requirements.txt      # Python dependencies (streamlit)
├── .gitignore
└── README.md