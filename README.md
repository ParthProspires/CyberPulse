# 🛡️ CYBERPULSE
### Global Cyber Threat Intelligence, Vulnerability Analytics & Business Risk Decision Support Platform

<p align="center">
  <strong>Transforming Global Vulnerability Intelligence into Actionable Business Risk Insights</strong>
</p>

---

## 📌 Overview

**CYBERPULSE** is a cybersecurity intelligence and vulnerability analytics platform designed to help organizations understand, prioritize and assess software vulnerabilities using publicly available cybersecurity intelligence.

Modern organizations depend on complex software infrastructures, making vulnerability management an essential part of cybersecurity operations. However, thousands of vulnerabilities are published every year, and understanding which vulnerabilities deserve immediate attention can be challenging.

CYBERPULSE addresses this challenge by integrating vulnerability information from trusted cybersecurity sources, correlating it with organizational software inventories and providing a foundation for business-oriented risk prioritization.

The platform combines:

- National Vulnerability Database (NVD) vulnerability intelligence.
- CISA Known Exploited Vulnerabilities (KEV) catalogue.
- FIRST Exploit Prediction Scoring System (EPSS).
- Software asset inventory and CPE-based matching.
- Custom business risk scoring methodology.
- Interactive analytics and visualization.

The ultimate goal is to bridge the gap between technical vulnerability information and business-level cybersecurity decision-making.

---

## 🎯 Project Objectives

1. Collect vulnerability intelligence from trusted global cybersecurity sources.
2. Integrate CVSS severity, EPSS scores and known exploitation evidence.
3. Maintain a centralized vulnerability intelligence database.
4. Identify potential relationships between organizational software assets and known vulnerabilities.
5. Prioritize eligible vulnerability matches using a transparent risk-scoring methodology.
6. Present cybersecurity intelligence through an interactive dashboard.
7. Support informed vulnerability assessment and remediation planning.

---

## ✨ Key Features

### 1. Global Vulnerability Intelligence

- Retrieve CVE records from the NIST National Vulnerability Database.
- Store CVE identifiers, descriptions, publication dates and CVSS information.
- Extract affected software CPE criteria and version boundaries.
- Maintain a centralized vulnerability database.

### 2. CISA KEV Intelligence

Integrates the CISA Known Exploited Vulnerabilities catalogue.

Provides information including:
- CVE identifiers.
- Vendor and product information.
- Date added to the KEV catalogue.
- Remediation due dates.
- Required actions.
- Known ransomware campaign usage indicators.

KEV information helps distinguish vulnerabilities with documented exploitation evidence from vulnerabilities without that evidence.

### 3. EPSS-Based Exploitation Intelligence

Integrates the FIRST Exploit Prediction Scoring System.

EPSS provides an estimate of the probability that a published vulnerability will be exploited in the wild within the next 30 days.

CYBERPULSE stores:
- EPSS score.
- EPSS percentile.
- Score date.
- Historical score records.

Missing EPSS information is treated as unknown rather than automatically considered zero risk.

### 4. Organization Asset Inventory

Maintains an inventory of organizational software assets.

Each asset can include:
- Asset name.
- Vendor.
- Product.
- Installed version.
- Asset type.
- Business criticality.
- Network exposure.
- Operating environment.

The inventory provides the foundation for asset-specific vulnerability assessment.

### 5. CPE-Based Vulnerability Matching

CYBERPULSE uses Common Platform Enumeration (CPE) criteria to compare software inventory records with vulnerability information.

The matching engine evaluates:
- Vendor and product identifiers.
- Software versions.
- Version inclusion and exclusion boundaries.
- Available CPE platform information.
- Matching evidence and review requirements.

Current matching results are classified as:
- `candidate_match`
- `needs_review`

A candidate match represents a potential match requiring further validation. It is not automatically a confirmed vulnerability finding.

### 6. Business Risk Scoring Engine

CYBERPULSE implements a custom heuristic scoring model that combines technical severity, exploitation intelligence and asset context.

The proposed scoring formula is:

**R = 0.25C + 0.20E + 0.25K + 0.20A + 0.10X**

Where:

| Component | Description | Weight |
|---|---|---:|
| C | CVSS normalized score | 25% |
| E | EPSS score converted to a 0–100 scale | 20% |
| K | CISA KEV indicator | 25% |
| A | Asset business criticality | 20% |
| X | Asset network exposure | 10% |

All components are normalized to a scale of 0–100.

**Risk classification:**

| Score | Risk Level |
|---|---|
| 80–100 | Critical |
| 60–79 | High |
| 35–59 | Medium |
| 0–34 | Low |

This is a project-specific prioritization heuristic, not an official industry standard or a probability of organizational breach.

Risk scores are calculated only for eligible candidate matches with the required input data.

### 7. Interactive Dashboard

The Streamlit dashboard is designed to provide a centralized view of cybersecurity intelligence.

Planned dashboard capabilities include:

- Total vulnerability statistics.
- CISA KEV catalogue statistics.
- CVSS severity distribution.
- Highest EPSS-scoring vulnerabilities.
- Recently added KEV records.
- Organization asset inventory.
- Vulnerability matching status.
- Business risk score visualization.

---

## 🏗️ System Architecture

The platform follows a modular architecture consisting of data ingestion, database storage, vulnerability matching, analytics and visualization.

```text
                 CYBERPULSE
                      |
          +-----------+-----------+
          |           |           |
         NVD         CISA        FIRST
       Database      KEV         EPSS
          |           |           |
          +-----------+-----------+
                      |
              Data Ingestion
                      |
                      v
               MySQL Database
                      |
          +-----------+-----------+
          |                       |
     Asset Inventory         CVE Intelligence
          |                       |
          +-----------+-----------+
                      |
               CPE Matching
                      |
              Match Evaluation
                      |
               Risk Engine
                      |
              Risk Prioritization
                      |
               Streamlit UI
                      |
              Security Insights
```

---

## 🧰 Technology Stack

| Technology | Purpose |
|---|---|
| Python | Core application and processing |
| MySQL | Relational database |
| SQLAlchemy | Database connectivity |
| Pandas | Data processing and analysis |
| NumPy | Numerical operations |
| Requests | API and data retrieval |
| Streamlit | Interactive dashboard |
| Plotly | Data visualization |
| Packaging | Software version comparison |
| Git & GitHub | Version control |

---

## 📡 Data Sources

CYBERPULSE uses publicly available cybersecurity intelligence.

| Source | Information | Official Resource |
|---|---|---|
| NIST NVD | CVE records, CVSS and CPE information | https://nvd.nist.gov/ |
| CISA KEV | Known exploited vulnerabilities | https://www.cisa.gov/known-exploited-vulnerabilities-catalog |
| FIRST EPSS | Exploitation probability estimates | https://www.first.org/epss/ |

**Important:** Data availability, update frequency and API rate limits depend on the respective external providers.

---

## 🗄️ Database Design

The project uses MySQL as its central relational database.

Principal tables include:

| Table | Purpose |
|---|---|
| `vulnerabilities` | Stores NVD vulnerability information |
| `kev_records` | Stores CISA KEV catalogue records |
| `epss_history` | Stores EPSS scores and dates |
| `organization_assets` | Stores organizational software inventory |
| `vulnerability_cpe_matches` | Stores extracted CPE matching criteria |
| `asset_vulnerability_matches` | Stores asset-level matching evaluations |
| `asset_risk_scores` | Stores calculated asset risk scores |

A unified database view, `unified_vulnerability_intelligence`, combines NVD, KEV and the latest available EPSS information.

---

## 📂 Project Structure

```text
CyberPulse/
│
├── analytics/
│   ├── __init__.py
│   └── risk_engine.py
│
├── dashboard/
│   ├── __init__.py
│   └── queries.py
│
├── database/
│   ├── __init__.py
│   └── connection.py
│
├── ingestion/
│   ├── __init__.py
│   ├── nvd_collector.py
│   ├── kev_collector.py
│   ├── kev_enrichment.py
│   └── epss_collector.py
│
├── matching/
│   └── cpe_matcher.py
│
├── app.py
├── requirements.txt
├── .env
├── .gitignore
└── README.md
```

---

## ⚙️ Installation and Setup

### Prerequisites

Install the following:

- Python 3.10 or later (a compatible Python version).
- MySQL Server.
- MySQL Workbench (optional, for database management).
- Git.
- Visual Studio Code (recommended).

### Step 1: Clone the Repository

```bash
git clone https://github.com/ParthProspires/CyberPulse.git

cd CyberPulse
```

### Step 2: Create a Virtual Environment

```bash
python -m venv venv
```

Activate it on Windows:

```powershell
venv\Scripts\activate
```

### Step 3: Install Dependencies

```bash
pip install -r requirements.txt
```

### Step 4: Create the Database

Open MySQL Workbench and execute:

```sql
CREATE DATABASE cyberpulse;
```

Create the required database tables and unified view using the project's database setup scripts and SQL definitions.

### Step 5: Configure Environment Variables

Create a `.env` file in the root directory.

```env
DB_HOST=localhost
DB_USER=root
DB_PASSWORD=your_mysql_password
DB_NAME=cyberpulse
```

Replace the example password with your local MySQL credentials.

**Security note:** Never upload `.env` or database credentials to GitHub.

### Step 6: Verify Database Connection

```bash
python database/connection.py
```

### Step 7: Run Data Ingestion

Run the collectors from the project root:

```bash
python -m ingestion.nvd_collector

python -m ingestion.kev_collector

python -m ingestion.epss_collector
```

KEV enrichment can be executed separately:

```bash
python -m ingestion.kev_enrichment
```

### Step 8: Run Vulnerability Matching

```bash
python -m matching.cpe_matcher
```

### Step 9: Run the Risk Engine

```bash
python -m analytics.risk_engine
```

Risk scoring requires eligible candidate matches and all required scoring inputs.

### Step 10: Launch the Dashboard

```bash
streamlit run app.py
```

Open the local URL provided by Streamlit in your browser.

---

## 📊 Current Implementation Status

CYBERPULSE is under active development.

| Module | Status |
|---|---|
| MySQL database connection | Implemented |
| NVD data ingestion | Implemented |
| CISA KEV ingestion | Implemented |
| FIRST EPSS ingestion | Implemented |
| Unified intelligence view | Implemented |
| CPE extraction | Implemented |
| Asset inventory | Implemented |
| CPE-based matching engine | Initial implementation |
| Match evidence storage | Implemented |
| Custom risk scoring engine | Implemented |
| Dashboard data query layer | Implemented |
| Complete interactive dashboard | In development |
| Advanced asset-level risk analytics | Planned |
| Automated data refresh and monitoring | Planned |
| CSV asset inventory import | Planned |
| Power BI integration | Planned |

### Current Development Dataset

The development database has been populated with:

- 6,010 NVD vulnerability records.
- 1,867 CISA KEV catalogue records.
- 5,965 matching current EPSS records.
- 5 sample organizational assets.
- 23,312 extracted CPE criteria.
- 7 asset-vulnerability records requiring manual review.

These are development-environment counts, not guaranteed live catalogue totals.

No eligible candidate matches are currently available, so the risk engine has not yet generated asset-level risk scores.

---

## 🔐 Security and Limitations

CYBERPULSE is a defensive cybersecurity intelligence and decision-support project.

Important limitations:

1. CPE matching is currently an initial implementation. NVD nested AND/OR configuration relationships and negation semantics are not fully preserved by the current extraction process.
2. Some software version formats may require additional validation.
3. `needs_review` records must not be interpreted as confirmed vulnerabilities.
4. Missing EPSS or CVSS information is treated as unknown rather than automatically assigned zero risk.
5. The risk-scoring formula is a custom heuristic and requires further validation.
6. Development inventory records are sample data and should not be treated as real organizational assets.
7. The platform does not perform active penetration testing, network scanning, intrusion detection or live attack monitoring.
8. Results depend on the completeness and freshness of external intelligence sources.

---

## 🚀 Future Enhancements

Planned improvements include:

- Complete Streamlit dashboard with interactive filters.
- Advanced vulnerability search and exploration.
- Improved CPE logical matching and version validation.
- Automated enrichment of the complete CISA KEV catalogue.
- Reliable scheduled intelligence updates.
- CSV/Excel asset inventory uploads.
- Advanced asset-level risk prioritization.
- Risk trend analysis and historical reporting.
- Exportable PDF and CSV security reports.
- Power BI integration.
- Unit testing and automated validation.
- Improved data freshness monitoring.

---

## 🎓 Project Information

**Project Name:** CYBERPULSE

**Project Category:** Cybersecurity / Vulnerability Intelligence / Business Risk Analytics

**Project Type:** Academic Final-Year Project

**Developer:** Parth Gupta

**GitHub:** https://github.com/ParthProspires/CyberPulse

---

## 📜 Disclaimer

CYBERPULSE is an academic and defensive cybersecurity research project.

It aggregates publicly available vulnerability intelligence and provides analytical decision-support capabilities. Its matching results and risk scores are not guarantees of exploitability, compromise or organizational breach probability.

Organizations should independently validate findings and follow appropriate security assessment and remediation procedures.

---

## ⭐ Support

If you find this project interesting, consider starring the repository on GitHub.

**CYBERPULSE — Turning Vulnerability Intelligence into Business-Aware Security Decisions.**