# CloudSentinel — AWS Infrastructure Monitoring & Alert Automation

> A cloud-native observability stack built for SRE workflows: Prometheus metric scraping, Grafana SLI dashboards, automated alert remediation via AWS Lambda, and documented incident response runbooks.

---

## Architecture

```
┌─────────────────────────────────────────────────────────────────┐
│                        AWS Infrastructure                        │
│                                                                  │
│  ┌──────────┐   ┌──────────┐   ┌──────────┐   ┌─────────────┐  │
│  │  EC2 #1  │   │  EC2 #2  │   │   RDS    │   │   Lambda    │  │
│  │ :9100    │   │ :9100    │   │(CloudWatch│   │  (custom    │  │
│  │ node_exp │   │ node_exp │   │ exporter)│   │  exporter)  │  │
│  └────┬─────┘   └────┬─────┘   └────┬─────┘   └──────┬──────┘  │
│       │              │              │                  │         │
│  ┌────▼──────────────▼──────────────▼──────────────────▼──────┐ │
│  │                   Prometheus (:9090)                        │ │
│  │        Scrapes → Evaluates Rules → Fires Alerts             │ │
│  └────────────────────────┬────────────────────────────────────┘ │
│                           │                                      │
│              ┌────────────▼───────────┐                          │
│              │   Alertmanager (:9093) │                          │
│              │  Routes by severity    │                          │
│              └────────────┬───────────┘                          │
│                           │                                      │
│              ┌────────────▼───────────┐                          │
│              │      SNS Topic         │                          │
│              │  (alert notifications) │                          │
│              └─────┬──────────┬───────┘                          │
│                    │          │                                   │
│          ┌─────────▼──┐  ┌───▼────────────────┐                 │
│          │  Email /   │  │  Lambda             │                 │
│          │  PagerDuty │  │  auto_remediate.py  │                 │
│          └────────────┘  │  → SSM Run Command  │                 │
│                          │  → EC2 Start/Reboot │                 │
│                          │  → CloudWatch metric│                 │
│                          └─────────────────────┘                 │
│                                                                  │
│  ┌─────────────────────────────────────────────────────────┐    │
│  │              Grafana (:3000)                             │    │
│  │  Dashboards: CPU · Memory · Disk · HTTP SLIs · Lambda   │    │
│  └─────────────────────────────────────────────────────────┘    │
└─────────────────────────────────────────────────────────────────┘
```

---

## Repository Structure

```
CloudSentinel-AWS-Monitoring/
├── prometheus/
│   ├── prometheus.yml              # Scrape configs (EC2, RDS, Lambda, App)
│   ├── alertmanager.yml            # Alert routing & notification config
│   └── rules/
│       ├── recording_rules.yml     # Pre-computed metric queries
│       └── alert_rules.yml         # Alert thresholds (CPU, disk, latency, etc.)
├── grafana/
│   ├── dashboards/
│   │   └── infrastructure_sli.json # Importable Grafana dashboard
│   └── provisioning/
│       └── datasources/
│           └── prometheus.yml      # Auto-configures Prometheus datasource
├── scripts/
│   └── auto_remediate.py           # Lambda function: SSM-based auto-remediation
├── terraform/
│   └── main.tf                     # EC2, VPC, CloudWatch alarms, SNS, Lambda IaC
├── runbooks/
│   └── alert_triage.md             # SRE runbook: triage + resolution for every alert
├── docker-compose.yml              # Run full stack locally (no AWS needed)
└── README.md
```

---

## Quick Start (Local — no AWS account needed)

Run the full observability stack locally using Docker Compose:

```bash
# 1. Clone the repo
git clone https://github.com/anushkasj06/CloudSentinel-AWS-Monitoring.git
cd CloudSentinel-AWS-Monitoring

# 2. Start Prometheus + Grafana + Alertmanager + Node Exporter
docker-compose up -d

# 3. Access the UIs
open http://localhost:9090   # Prometheus
open http://localhost:3000   # Grafana (admin / cloudsentinel)
open http://localhost:9093   # Alertmanager
```

Grafana will auto-provision the Prometheus datasource and load the dashboard.

---

## AWS Deployment (via Terraform)

```bash
cd terraform/

# Initialize Terraform
terraform init

# Preview infrastructure changes
terraform plan \
  -var="key_pair_name=your-key-pair" \
  -var="alert_email=your-email@example.com"

# Apply (provisions EC2, VPC, CloudWatch alarms, SNS, Lambda)
terraform apply \
  -var="key_pair_name=your-key-pair" \
  -var="alert_email=your-email@example.com"

# Outputs
# app_instance_ips      → add these to prometheus/prometheus.yml scrape targets
# monitoring_instance_ip → Prometheus + Grafana host
# prometheus_url        → http://<ip>:9090
# grafana_url           → http://<ip>:3000
```

After deployment, SSH to the monitoring instance and run Docker Compose there.

---

## What Gets Monitored

### Infrastructure (EC2 via node_exporter)
| Metric | Warning | Critical |
|---|---|---|
| CPU Utilization | > 85% for 5m | > 95% for 2m |
| Memory Usage | > 85% for 5m | — |
| Disk Usage | > 75% for 10m | > 90% for 5m |
| Instance Up/Down | — | Down for 2m |

### Application (Spring Boot via Actuator/Micrometer)
| Metric | Warning | Critical |
|---|---|---|
| HTTP Error Rate | > 5% for 5m | — |
| P95 Latency | > 2s for 5m | — |
| Service Up/Down | — | Down for 1m |

### AWS Lambda
| Metric | Warning |
|---|---|
| Error Rate | > 10% for 5m |
| Throttles | > 5/min for 3m |

---

## Auto-Remediation

When alerts fire, Alertmanager sends to SNS → Lambda (`auto_remediate.py`):

| Alert | Auto-Action |
|---|---|
| `DiskSpaceCritical` | SSM Run Command: deletes logs >7d, clears `/tmp`, apt/yum cache |
| `HighCPUUsage` | SSM Run Command: restarts `app` systemd service |
| `CriticalCPUUsage` | SSM Run Command: restarts `app` + dumps top processes |
| `InstanceDown` | EC2 Start (if stopped) or Reboot (if running but unresponsive) |
| All others | SNS email notification to on-call team |

Every remediation emits a custom CloudWatch metric under `CloudSentinel/Remediation` for audit trail.

---

## Grafana Dashboard

Import `grafana/dashboards/infrastructure_sli.json` directly into any Grafana instance:

1. Grafana → Dashboards → Import
2. Upload `infrastructure_sli.json`
3. Select your Prometheus datasource

**Panels included:**
- CPU / Memory / Disk gauges (per instance)
- Network I/O time series
- HTTP request rate
- HTTP error rate gauge (with SLO threshold lines)
- P95 / P99 latency time series

---

## SRE Runbooks

Full triage procedures for every alert are in [`runbooks/alert_triage.md`](runbooks/alert_triage.md), including:

- Step-by-step bash commands for diagnosis
- Resolution steps with examples
- Threshold tuning guidance
- Escalation policy
- Post-incident report template

---

## Technologies Used

| Layer | Technology |
|---|---|
| Metrics collection | Prometheus, node_exporter, CloudWatch Exporter |
| Dashboards | Grafana |
| Alerting | Prometheus Alertmanager → SNS |
| Auto-remediation | AWS Lambda (Python 3.12), AWS SSM |
| Infrastructure as Code | Terraform |
| Containerization | Docker, Docker Compose |
| Cloud | AWS (EC2, RDS, Lambda, SNS, CloudWatch, SSM, VPC) |
| Scripting | Python, Bash |

---

## Skills Demonstrated

- Configuring Prometheus scrape configs for heterogeneous targets
- Writing PromQL recording rules and alert threshold expressions
- Building Grafana dashboards from exported JSON
- Implementing SSM-based auto-remediation via Lambda
- Provisioning production AWS infrastructure with Terraform
- Writing SRE runbooks aligned with on-call incident response workflows
- Defining SLIs (error rate, latency, availability) and corresponding alerts

---

*Built as part of CloudSentinel — a personal SRE portfolio project focused on observability, alerting, and automated incident response on AWS.*
