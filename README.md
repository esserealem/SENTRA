# SENTRA
**Security Event & Threat Risk Analytics**

[![CI](https://github.com/esserealem/SENTRA/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/esserealem/SENTRA/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/Python-3.12-3776AB)
![Database](https://img.shields.io/badge/Database-SQLite-003B57)
![Reporting](https://img.shields.io/badge/Reporting-Power%20BI-F2C811)
![Tests](https://img.shields.io/badge/Tests-37%20passed-brightgreen)

An automated hybrid security analytics pipeline for physical security monitoring, digital authentication analysis, alert investigation, and external threat intelligence.

---

## Project Overview

Security information is often distributed across physical access control systems, digital authentication systems, and external intelligence sources.

SENTRA consolidates these information sources into a structured security analytics workflow, enabling automated detection, cross-domain event correlation, evidence-based investigation, and interactive reporting.

This project was developed as an independent cybersecurity portfolio project demonstrating security engineering, data analytics, automation, and security operations digitalization.

The v1.1 feature branch adds a [simulated door monitoring lab](docs/door-monitoring-lab.md) with local MQTT, SQLite deduplication, and a held-out detector comparison.

## Key Features

- Automated Extract, Transform, and Load (ETL) pipeline.
- Physical access denial detection.
- Digital authentication failure detection.
- Hybrid physical and digital security correlation.
- Dynamic identity registry and identity resolution.
- Evidence-based alert investigation.
- Reproducible synthetic security dataset generation.
- SQLite database and SQL reporting.
- Pipeline execution performance monitoring.
- External vulnerability intelligence using CISA KEV.
- Three interactive Power BI dashboards.
- Portable Power BI dashboard template.
- One-command workflow execution.
- Cross-platform continuous integration.

## Demonstration Results

The default demonstration dataset produces the following results:

| Metric | Result |
|---|---:|
| Security events | 10,000 |
| Physical access events | 4,699 |
| Digital authentication events | 5,301 |
| Registered accounts | 200 |
| Monitored facilities | 5 |
| Physical security alerts | 60 |
| Digital security alerts | 90 |
| Hybrid security alerts | 30 |
| Total security alerts | 180 |
| Alert-evidence relationships | 1,650 |
| Unresolved identity events | 300 |
| Rejected records | 0 |
| Automated tests passed | 37 |

A separate incoming-event simulation successfully processed 15 additional security events and generated three new alerts, increasing the dataset to 10,015 events and 183 alerts.

Repeated execution confirmed that existing events and alerts were not duplicated.

A fresh installation processed the baseline 10,000 events in approximately 0.30 seconds on the development machine. Performance varies depending on hardware and dataset characteristics.

External threat intelligence retrieval was verified using CISA KEV catalog version 2026.11.30, containing 1,810 vulnerability entries.

## Power BI Dashboards

### 1. Security Overview

Provides operational monitoring of physical and digital security events, access denial rates, monitored facilities, unresolved identities, and security alert distributions.

![Security Overview](docs/screenshots/security-overview.png)

### 2. Alert Investigation

Provides evidence-based security investigations by connecting generated alerts with their supporting physical and digital security records.

![Alert Investigation](docs/screenshots/alert-investigation.png)

### 3. Threat Intelligence

Provides external vulnerability intelligence through the CISA Known Exploited Vulnerabilities (KEV) catalog, including vendor distributions, ransomware associations, and recommended remediation actions.

![Threat Intelligence](docs/screenshots/threat-intelligence.png)

## System Architecture

```mermaid
flowchart TD
    A[Physical Access Logs] --> D[Python ETL Pipeline]
    B[Digital Authentication Logs] --> D
    C[Identity Registry] --> D
    D --> E[Validation and Normalization]
    E --> F[(SQLite Database)]
    F --> G[Physical Security Detection]
    F --> H[Digital Security Detection]
    G --> I[Hybrid Event Correlation]
    H --> I
    G --> J[Alerts and Supporting Evidence]
    H --> J
    I --> J
    J --> F
    K[CISA KEV Catalog] --> L[OSINT Ingestion]
    L --> F
    F --> M[SQL Analytics and CSV Reporting]
    M --> N[Power BI]
    N --> O[Security Overview]
    N --> P[Alert Investigation]
    N --> Q[Threat Intelligence]
```

## Technology Stack

| Technology | Application |
|---|---|
| Python 3.12 | Data processing, automation, detection and testing |
| SQLite | Structured local data storage |
| SQL | Data querying and analytical reporting |
| Power BI | Interactive security visualization |
| DAX | Analytical measures and KPIs |
| Power Query | Data transformation and connectivity |
| Git and GitHub | Version control and distribution |
| GitHub Actions | Automated cross-platform testing |
| CISA KEV | Public vulnerability intelligence |

## Security Detection Rules

| Rule ID | Detection Logic | Severity |
|---|---|---|
| PHY-001 | Five denied physical access attempts involving the same employee, facility and access point within ten minutes | High |
| DIG-001 | Ten failed authentication attempts involving the same account, facility and target system within five minutes | High |
| HYB-001 | Related physical and digital security alerts involving the same resolved employee and facility within thirty minutes | High |

Detection thresholds are demonstration assumptions and do not represent official organizational security policies.

Generated alerts identify suspicious activity requiring investigation rather than confirmed security incidents.

## Installation and Usage

### Prerequisites

- Python 3.12
- Git
- Internet connectivity for CISA KEV retrieval
- Power BI Desktop on Windows for dashboard visualization

The Python backend uses standard library components and does not require a separate database server.

### 1. Clone the Repository

```bash
git clone https://github.com/esserealem/SENTRA.git
cd SENTRA
```

### 2. Create a Virtual Environment

Windows PowerShell:

```powershell
python -m venv .venv
```

Linux:

```bash
python3 -m venv .venv
```

### 3. Execute SENTRA

Windows PowerShell:

```powershell
.\.venv\Scripts\python.exe run_demo.py
```

Linux:

```bash
./.venv/bin/python run_demo.py
```

The automated workflow performs the following operations:

1. Generates synthetic security data if no demonstration dataset exists.
2. Loads and validates physical and digital security events.
3. Stores normalized security events in SQLite.
4. Executes security detection and correlation rules.
5. Exports analytical reporting datasets.
6. Retrieves and validates the public CISA KEV catalog.
7. Exports external threat intelligence records.

Existing complete demonstration datasets are preserved during subsequent executions.

### 4. Open the Power BI Dashboard

1. Install Power BI Desktop on Windows.
2. Open `dashboard/SENTRA.pbit`.
3. When prompted, configure the `ReportingPath` parameter.
4. Enter the absolute path to the generated reporting directory:

```text
data/processed/generated/demo/reporting
```

For example:

```text
C:\Projects\SENTRA\data\processed\generated\demo\reporting
```

5. Load the reporting datasets.
6. Save the report locally as a `.pbix` file.
7. After subsequent pipeline executions, select Home > Refresh in Power BI.

## Reporting Datasets

The reporting workflow generates six CSV files:

| File | Description |
|---|---|
| events.csv | Normalized physical and digital security records |
| alerts.csv | Generated security alerts |
| alert_evidence.csv | Relationships between alerts and supporting events |
| accounts.csv | Registered digital identities |
| daily_activity.csv | Aggregated daily security activity |
| threat_intelligence.csv | External CISA KEV vulnerability intelligence |

Generated datasets and SQLite databases are excluded from version control.

## Project Structure

```text
SENTRA/
├── .github/
│   └── workflows/
│       └── ci.yml
├── dashboard/
│   └── SENTRA.pbit
├── data/
│   ├── raw/
│   ├── reference/
│   └── processed/
├── docs/
│   └── screenshots/
│       ├── security-overview.png
│       ├── alert-investigation.png
│       └── threat-intelligence.png
├── sql/
│   └── schema.sql
├── src/
│   ├── database.py
│   ├── detection.py
│   ├── generate_data.py
│   ├── ingestion.py
│   ├── osint.py
│   ├── pipeline.py
│   ├── reporting.py
│   └── validation.py
├── tests/
│   ├── test_generated_dataset.py
│   ├── test_identity.py
│   ├── test_integration.py
│   ├── test_osint.py
│   └── test_validation.py
├── run_demo.py
├── .gitignore
└── README.md
```

## Automated Testing

Windows PowerShell:

```powershell
.\.venv\Scripts\python.exe -m unittest discover -s tests -v
```

Linux:

```bash
./.venv/bin/python -m unittest discover -s tests -v
```

The automated test suite covers:

- Input validation and normalization.
- Identity registry functionality.
- Unresolved account handling.
- Physical and digital detection thresholds.
- Hybrid correlation time boundaries.
- Pipeline idempotency.
- Reproducible dataset generation.
- Existing dataset protection.
- Threat intelligence validation.
- Database transaction rollback.
- CSV export functionality.

GitHub Actions automatically executes the test suite on Windows and Ubuntu during pushes and pull requests to the configured branches.

## Security and Privacy

- Internal security records are synthetic.
- No actual employee credentials or organizational security logs are used.
- Generated databases and reporting datasets are excluded from Git.
- External vulnerability intelligence is retrieved from a public source.
- Pre-publication Git history secret scanning was conducted using Gitleaks 8.30.1, with no detected leaks.

Secret scanning does not constitute a comprehensive application security audit.

## Data Sources

### Internal Security Events

Synthetic physical access and digital authentication datasets generated for controlled testing and demonstration.

### External Threat Intelligence

Cybersecurity and Infrastructure Security Agency (CISA) Known Exploited Vulnerabilities Catalog.

https://www.cisa.gov/known-exploited-vulnerabilities-catalog

External vulnerability statistics may change as the catalog is updated.

## Limitations

- SENTRA is a portfolio demonstration rather than a production-ready SIEM.
- Internal security records are synthetic.
- Detection uses deterministic rules rather than artificial intelligence or machine learning.
- Generated alerts require human investigation.
- Processing is batch-based rather than continuous real-time streaming.
- Late-arriving events may affect detection completeness.
- External vulnerability intelligence is not correlated with an organizational asset inventory.
- CISA catalog entries do not establish that a particular organization is affected.
- Unknown ransomware association does not mean ransomware exploitation has never occurred.
- The external intelligence catalog is stored as a current snapshot rather than a historical archive.
- Power BI requires a manual refresh after reporting datasets are updated.
- External intelligence retrieval requires internet connectivity.
- SQLite is used for local demonstration rather than enterprise-scale concurrent workloads.

## Future Development

- Integration with authorized organizational security log sources.
- Automated scheduled ingestion.
- Asset inventory and vulnerability exposure correlation.
- Risk-based alert prioritization.
- Expanded detection and behavioral analytics.
- Physical security and IoT monitoring integration.
- Enterprise database and deployment architecture.

## Author

**William Yahya Siagian**

Cybersecurity undergraduate — BINUS University

Independent project focused on security engineering, security analytics, automation, and security operations digitalization.
