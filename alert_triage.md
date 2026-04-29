# CloudSentinel — Alert Triage Runbook

> **Purpose:** Step-by-step response procedures for every alert defined in `prometheus/rules/alert_rules.yml`.  
> **Audience:** On-call SRE / InfoSec engineers.  
> **Last updated:** April 2026

---

## Table of Contents

1. [General Triage Principles](#1-general-triage-principles)
2. [Alert: HighCPUUsage / CriticalCPUUsage](#2-alert-highcpuusage--criticalcpuusage)
3. [Alert: HighMemoryUsage](#3-alert-highmemoryusage)
4. [Alert: DiskSpaceWarning / DiskSpaceCritical](#4-alert-diskspacewarning--diskspacecritical)
5. [Alert: InstanceDown](#5-alert-instancedown)
6. [Alert: HighErrorRate](#6-alert-higherrorrate)
7. [Alert: HighLatencyP95](#7-alert-highlatencyp95)
8. [Alert: ServiceDown](#8-alert-servicedown)
9. [Alert: LambdaHighErrorRate / LambdaThrottling](#9-alert-lambdahigherrorrate--lambdathrottling)
10. [Threshold Tuning Guide](#10-threshold-tuning-guide)
11. [Escalation Policy](#11-escalation-policy)
12. [Post-Incident Documentation](#12-post-incident-documentation)

---

## 1. General Triage Principles

Before touching anything, follow this checklist:

- [ ] **Verify the alert is real** — check Grafana dashboard, confirm the metric is actually breaching threshold (not a data gap or scrape failure).
- [ ] **Check for related alerts** — a single root cause often triggers multiple alerts simultaneously.
- [ ] **Check recent deployments** — did anything deploy in the past 30 minutes? (Check CI/CD pipeline logs.)
- [ ] **Acknowledge the alert** in Alertmanager to stop re-notifications.
- [ ] **Open a war room / incident channel** for severity=critical alerts.
- [ ] **Document your actions** in the incident log as you go (see Section 12).

**Severity definitions:**

| Severity | Response Time | Who gets paged |
|---|---|---|
| `warning` | Within 30 minutes | On-call SRE |
| `critical` | Immediately | On-call SRE + Engineering lead |

---

## 2. Alert: HighCPUUsage / CriticalCPUUsage

**Trigger:** CPU > 85% for 5 min (warning) / CPU > 95% for 2 min (critical)  
**Auto-remediation:** Lambda attempts to restart the `app` systemd service.

### Diagnosis Steps

```bash
# 1. SSH to the affected instance (or use SSM Session Manager)
aws ssm start-session --target <instance-id>

# 2. Check top CPU consumers
top -b -n1 | head -20
ps aux --sort=-%cpu | head -10

# 3. Check application logs for runaway threads or infinite loops
journalctl -u app -n 100 --no-pager
tail -f /var/log/app/application.log

# 4. Check system load average
uptime
cat /proc/loadavg
```

### Resolution Steps

**If caused by a runaway process:**
```bash
# Kill the specific PID (replace 1234 with actual PID)
kill -15 1234
# If it doesn't stop after 10s:
kill -9 1234
```

**If caused by legitimate traffic spike:**
```bash
# Scale out via AWS Auto Scaling (if configured)
aws autoscaling set-desired-capacity \
  --auto-scaling-group-name cloudsentinel-asg \
  --desired-capacity <current+1>
```

**If caused by memory pressure / swapping:**
→ Follow the [HighMemoryUsage](#3-alert-highmemoryusage) runbook.

### Threshold Tuning
If CPU regularly runs 80-85% during business hours (expected load), raise warning threshold to 90%:
```yaml
# alert_rules.yml
expr: job:node_cpu_usage:rate5m > 90   # was 85
for: 5m
```

---

## 3. Alert: HighMemoryUsage

**Trigger:** Memory > 85% for 5 minutes

### Diagnosis Steps

```bash
# 1. Check memory breakdown
free -h
cat /proc/meminfo | grep -E "MemTotal|MemFree|MemAvailable|Cached|Buffers"

# 2. Find memory-hungry processes
ps aux --sort=-%mem | head -10

# 3. Check for memory leaks in Java app (JVM heap)
# If JMX is enabled:
jstat -gcutil <java-pid> 5000 5
```

### Resolution Steps

**Clear page cache (safe, Linux re-populates as needed):**
```bash
sync && echo 1 > /proc/sys/vm/drop_caches
```

**If JVM heap is full → trigger GC or restart:**
```bash
# Trigger GC via actuator endpoint
curl -X POST http://localhost:8080/actuator/gc

# Or restart the app service
systemctl restart app
```

**Long-term:** If memory is consistently high, increase instance type or optimize application heap settings (`-Xmx`).

---

## 4. Alert: DiskSpaceWarning / DiskSpaceCritical

**Trigger:** Disk > 75% (warning) / Disk > 90% (critical)  
**Auto-remediation (critical only):** Lambda runs SSM cleanup script — deletes logs >7 days, clears `/tmp`, cleans package cache.

### Diagnosis Steps

```bash
# 1. Find what's eating disk space
df -h
du -sh /* 2>/dev/null | sort -rh | head -20
du -sh /var/log/* | sort -rh | head -10

# 2. Find large files
find / -type f -size +100M -exec ls -lh {} \; 2>/dev/null | sort -k5 -rh | head -10

# 3. Check for deleted-but-open files (common with log files)
lsof +L1 | grep -v proc | head -20
```

### Resolution Steps

**Manual cleanup:**
```bash
# Remove old log files
find /var/log -name "*.log" -mtime +7 -delete
find /var/log -name "*.gz"  -mtime +3 -delete

# Clear tmp
rm -rf /tmp/*

# Clear journal logs older than 3 days
journalctl --vacuum-time=3d

# Check docker disk usage (if applicable)
docker system df
docker system prune -f
```

**If SSM auto-remediation ran**, check the SSM command output:
```bash
aws ssm get-command-invocation \
  --command-id <CommandId-from-alert-notification> \
  --instance-id <instance-id>
```

**Long-term:** Add log rotation policy (`/etc/logrotate.d/app`) and configure lifecycle rules for S3 log buckets.

---

## 5. Alert: InstanceDown

**Trigger:** `up{job="ec2_node_exporter"} == 0` for 2 minutes  
**Auto-remediation:** Lambda checks instance state and starts/reboots if possible.

### Diagnosis Steps

```bash
# 1. Check EC2 instance state in AWS console or CLI
aws ec2 describe-instances \
  --instance-ids <instance-id> \
  --query "Reservations[].Instances[].[InstanceId,State.Name,PublicIpAddress]" \
  --output table

# 2. Check EC2 system status checks
aws ec2 describe-instance-status --instance-ids <instance-id>

# 3. If instance is running, check if node_exporter is alive
aws ssm start-session --target <instance-id>
systemctl status node_exporter
```

### Resolution Steps

**If node_exporter crashed:**
```bash
systemctl restart node_exporter
systemctl status node_exporter
```

**If instance is stopped:**
```bash
aws ec2 start-instances --instance-ids <instance-id>
```

**If instance is unreachable (hardware failure):**
1. Create a replacement instance from the latest AMI.
2. Attach the same EBS volume if data recovery is needed.
3. Update `prometheus.yml` scrape targets with the new IP.

---

## 6. Alert: HighErrorRate

**Trigger:** HTTP error ratio (4xx + 5xx) > 5% for 5 minutes

### Diagnosis Steps

```bash
# 1. Check application logs for error patterns
tail -f /var/log/app/application.log | grep -E "ERROR|WARN|Exception"

# 2. Check which endpoints are erroring (Grafana → App SLIs dashboard)
# Or query Prometheus directly:
# rate(http_server_requests_seconds_count{status=~"5.."}[5m])

# 3. Check database connectivity
curl http://localhost:8080/actuator/health | python3 -m json.tool

# 4. Check downstream dependencies
curl http://localhost:8080/actuator/health/db
```

### Resolution Steps

- **5xx errors** → application bug or downstream failure. Check logs, redeploy if related to recent push.
- **4xx errors spike** → possible bad client, malformed requests, or auth issue. Check access logs for source IPs.
- **Database errors** → follow [RDS connectivity checklist](../docs/rds-troubleshooting.md).

---

## 7. Alert: HighLatencyP95

**Trigger:** P95 request latency > 2 seconds for 5 minutes

### Diagnosis Steps

```bash
# 1. Identify slow endpoints (Grafana → filter by uri label)

# 2. Check database query performance
# In MySQL:
SHOW PROCESSLIST;
SELECT * FROM information_schema.innodb_trx;

# 3. Check JVM GC pauses
jstat -gcutil <java-pid> 1000 10

# 4. Check thread pool saturation
curl http://localhost:8080/actuator/metrics/executor.pool.size
curl http://localhost:8080/actuator/metrics/executor.queue.size
```

### Resolution Steps

- Increase DB connection pool size if threads are waiting for connections.
- Add DB indexes if slow queries are found.
- Scale horizontally if CPU/memory are also high.

---

## 8. Alert: ServiceDown

**Trigger:** `up{job="spring_boot_app"} == 0` for 1 minute

### Resolution Steps

```bash
# Check service status
systemctl status app

# View recent logs
journalctl -u app -n 50 --no-pager

# Restart
systemctl restart app

# Verify health endpoint
curl http://localhost:8080/actuator/health
```

If the service fails to start, check for:
- Out of memory (check `dmesg | grep -i oom`)
- Port conflict (`ss -tlnp | grep 8080`)
- Bad deployment artifact (roll back via CI/CD)

---

## 9. Alert: LambdaHighErrorRate / LambdaThrottling

### LambdaHighErrorRate
```bash
# Get recent error details from CloudWatch Logs
aws logs filter-log-events \
  --log-group-name /aws/lambda/<function-name> \
  --filter-pattern "ERROR" \
  --start-time $(date -d '15 minutes ago' +%s000)
```

Check for: timeout issues, downstream API failures, IAM permission errors.

### LambdaThrottling
```bash
# Check current concurrency settings
aws lambda get-function-concurrency --function-name <function-name>

# Request concurrency increase (or set reserved concurrency)
aws lambda put-function-concurrency \
  --function-name <function-name> \
  --reserved-concurrent-executions 50
```

---

## 10. Threshold Tuning Guide

Thresholds should be reviewed **monthly** or after any significant traffic change.

| Metric | Current Warning | Current Critical | Tuning Signal |
|---|---|---|---|
| CPU | 85% | 95% | Raise if >3 false positives/week |
| Memory | 85% | — | Raise if app has known high baseline |
| Disk | 75% | 90% | Lower if disk fills fast (e.g. high log volume) |
| Error Rate | 5% | — | Lower for critical user-facing APIs |
| P95 Latency | 2s | — | Adjust per API SLA agreement |

To update a threshold, edit `prometheus/rules/alert_rules.yml` and reload Prometheus:
```bash
curl -X POST http://localhost:9090/-/reload
```

---

## 11. Escalation Policy

```
Severity WARNING → On-call SRE (SNS email/SMS)
        ↓ No resolution in 30 min
Severity CRITICAL → Engineering Lead paged
        ↓ No resolution in 15 min
        → Director of Engineering notified
        → Customer communication drafted (if user-facing)
```

---

## 12. Post-Incident Documentation

After every `critical` alert, fill in this template and add it to `/runbooks/incidents/YYYY-MM-DD-<alert>.md`:

```markdown
## Incident Report

**Date:** YYYY-MM-DD  
**Alert:** [AlertName]  
**Severity:** critical  
**Duration:** HH:MM – HH:MM UTC  
**Affected:** [instance / service]

### Timeline
- HH:MM — Alert fired
- HH:MM — On-call engineer paged
- HH:MM — Root cause identified: [description]
- HH:MM — Remediation applied: [what was done]
- HH:MM — Service restored

### Root Cause
[Detailed explanation]

### Resolution
[Steps taken to fix]

### Action Items (prevent recurrence)
- [ ] [Owner] [Task] by [Date]
- [ ] [Owner] [Task] by [Date]
```
