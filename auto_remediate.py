"""
CloudSentinel - Auto-Remediation Lambda
========================================
Triggered by AWS SNS → Lambda when Prometheus/CloudWatch alerts fire.
Handles common operational issues automatically and notifies the team.

Trigger flow:
  Prometheus Alert → Alertmanager → SNS Topic → This Lambda

Supported remediations:
  - DiskSpaceCritical  : delete old logs, temp files on the EC2 instance
  - HighCPUUsage       : restart the application service on EC2
  - InstanceDown       : attempt EC2 instance reboot
  - LambdaHighErrorRate: publish metric, notify team (no auto-restart)
  - Default            : log + notify team for manual intervention

Environment variables required:
  SNS_NOTIFY_ARN     : ARN of the SNS topic for team notifications
  EC2_KEY_PAIR_NAME  : EC2 key pair name (for SSM-based remediation)
  AWS_DEFAULT_REGION : AWS region (set automatically in Lambda)
"""

import json
import logging
import os
import boto3
from botocore.exceptions import ClientError
from datetime import datetime

logger = logging.getLogger()
logger.setLevel(logging.INFO)

# AWS clients (initialized once, reused across warm invocations)
ec2_client     = boto3.client("ec2")
ssm_client     = boto3.client("ssm")
sns_client     = boto3.client("sns")
cloudwatch     = boto3.client("cloudwatch")

SNS_NOTIFY_ARN = os.environ.get("SNS_NOTIFY_ARN", "")


# ============================================================
# Lambda handler
# ============================================================

def lambda_handler(event, context):
    """
    Entry point. Parses the SNS message from Alertmanager,
    routes to the correct remediation, and sends a notification.
    """
    logger.info("CloudSentinel auto-remediation triggered.")
    logger.info("Raw event: %s", json.dumps(event))

    results = []

    for record in event.get("Records", []):
        try:
            sns_message = json.loads(record["Sns"]["Message"])
            alerts      = sns_message.get("alerts", [])

            for alert in alerts:
                result = handle_alert(alert)
                results.append(result)

        except (KeyError, json.JSONDecodeError) as e:
            logger.error("Failed to parse SNS record: %s", e)
            results.append({"status": "parse_error", "error": str(e)})

    return {"statusCode": 200, "body": json.dumps(results)}


# ============================================================
# Alert router
# ============================================================

def handle_alert(alert: dict) -> dict:
    """Routes an alert to the correct remediation function."""
    alert_name = alert.get("labels", {}).get("alertname", "Unknown")
    instance   = alert.get("labels", {}).get("instance", "unknown")
    severity   = alert.get("labels", {}).get("severity", "unknown")
    status     = alert.get("status", "firing")

    logger.info(
        "Handling alert: %s | instance: %s | severity: %s | status: %s",
        alert_name, instance, severity, status
    )

    # Only act on firing alerts
    if status != "firing":
        logger.info("Alert %s is resolved — no action needed.", alert_name)
        return {"alert": alert_name, "status": "resolved_skip"}

    # Route to remediation
    remediation_map = {
        "DiskSpaceCritical":   remediate_disk_pressure,
        "DiskSpaceWarning":    notify_team,
        "HighCPUUsage":        remediate_high_cpu,
        "CriticalCPUUsage":    remediate_high_cpu,
        "InstanceDown":        remediate_instance_down,
        "LambdaHighErrorRate": notify_team,
        "HighErrorRate":       notify_team,
        "HighLatencyP95":      notify_team,
    }

    handler_fn = remediation_map.get(alert_name, notify_team)
    result     = handler_fn(alert)

    # Always emit a CloudWatch custom metric for audit trail
    emit_remediation_metric(alert_name, instance, result.get("status", "unknown"))

    return result


# ============================================================
# Remediations
# ============================================================

def remediate_disk_pressure(alert: dict) -> dict:
    """
    Uses SSM Run Command to clean up disk space on the EC2 instance.
    Deletes: old log files (>7 days), /tmp contents, apt/yum caches.
    """
    instance_id = _extract_instance_id(alert)
    if not instance_id:
        return notify_team(alert, extra="Could not resolve instance ID for disk remediation.")

    cleanup_script = """#!/bin/bash
set -e
echo "[CloudSentinel] Starting disk cleanup on $(hostname)"

# Remove log files older than 7 days
find /var/log -type f -name "*.log" -mtime +7 -exec rm -f {} \\;
find /var/log -type f -name "*.gz"  -mtime +3 -exec rm -f {} \\;

# Clear temp files
rm -rf /tmp/*

# Clear package manager cache
if command -v apt-get &> /dev/null; then
    apt-get clean -y
elif command -v yum &> /dev/null; then
    yum clean all
fi

# Report remaining disk usage
df -h /
echo "[CloudSentinel] Disk cleanup complete."
"""

    try:
        response = ssm_client.send_command(
            InstanceIds=[instance_id],
            DocumentName="AWS-RunShellScript",
            Parameters={"commands": [cleanup_script]},
            Comment=f"CloudSentinel disk cleanup — {datetime.utcnow().isoformat()}"
        )
        command_id = response["Command"]["CommandId"]
        logger.info("SSM cleanup command sent. CommandId: %s", command_id)

        notify_team(
            alert,
            extra=f"Auto-remediation: disk cleanup initiated via SSM (CommandId: {command_id})."
        )
        return {"alert": "DiskSpaceCritical", "status": "remediated", "command_id": command_id}

    except ClientError as e:
        logger.error("SSM command failed: %s", e)
        notify_team(alert, extra=f"SSM disk cleanup FAILED: {e}. Manual intervention required.")
        return {"alert": "DiskSpaceCritical", "status": "failed", "error": str(e)}


def remediate_high_cpu(alert: dict) -> dict:
    """
    Uses SSM to restart the application service on the affected EC2 instance.
    Assumes the app runs as a systemd service named 'app'.
    """
    instance_id = _extract_instance_id(alert)
    if not instance_id:
        return notify_team(alert, extra="Could not resolve instance ID for CPU remediation.")

    restart_script = """#!/bin/bash
echo "[CloudSentinel] Attempting service restart on $(hostname)"

# Try to restart the app service
if systemctl is-active --quiet app; then
    systemctl restart app
    echo "[CloudSentinel] Service 'app' restarted successfully."
else
    echo "[CloudSentinel] Service 'app' not active — skipping restart."
fi

# Report top CPU-consuming processes for the runbook
echo "--- Top 10 processes by CPU ---"
ps aux --sort=-%cpu | head -11
"""

    try:
        response = ssm_client.send_command(
            InstanceIds=[instance_id],
            DocumentName="AWS-RunShellScript",
            Parameters={"commands": [restart_script]},
            Comment=f"CloudSentinel CPU remediation — {datetime.utcnow().isoformat()}"
        )
        command_id = response["Command"]["CommandId"]
        logger.info("SSM restart command sent. CommandId: %s", command_id)

        notify_team(
            alert,
            extra=f"Auto-remediation: app service restarted via SSM (CommandId: {command_id}). Please verify."
        )
        return {"alert": alert["labels"]["alertname"], "status": "remediated", "command_id": command_id}

    except ClientError as e:
        logger.error("SSM restart failed: %s", e)
        notify_team(alert, extra=f"SSM restart FAILED: {e}. Manual intervention required.")
        return {"alert": alert["labels"]["alertname"], "status": "failed", "error": str(e)}


def remediate_instance_down(alert: dict) -> dict:
    """
    Attempts to reboot the EC2 instance if it is stopped/unhealthy.
    """
    instance_id = _extract_instance_id(alert)
    if not instance_id:
        return notify_team(alert, extra="Could not resolve instance ID for reboot.")

    try:
        # Check current state first
        response = ec2_client.describe_instances(InstanceIds=[instance_id])
        state    = response["Reservations"][0]["Instances"][0]["State"]["Name"]
        logger.info("Instance %s current state: %s", instance_id, state)

        if state == "stopped":
            ec2_client.start_instances(InstanceIds=[instance_id])
            action = "started"
        elif state == "running":
            # Running but node_exporter is down — reboot
            ec2_client.reboot_instances(InstanceIds=[instance_id])
            action = "rebooted"
        else:
            action = f"no_action (state={state})"

        logger.info("Instance %s %s.", instance_id, action)
        notify_team(alert, extra=f"Auto-remediation: instance {instance_id} {action}.")
        return {"alert": "InstanceDown", "status": action, "instance_id": instance_id}

    except ClientError as e:
        logger.error("EC2 action failed: %s", e)
        notify_team(alert, extra=f"EC2 reboot FAILED: {e}. Manual intervention required.")
        return {"alert": "InstanceDown", "status": "failed", "error": str(e)}


# ============================================================
# Notification
# ============================================================

def notify_team(alert: dict, extra: str = "") -> dict:
    """Sends an SNS notification to the on-call team."""
    if not SNS_NOTIFY_ARN:
        logger.warning("SNS_NOTIFY_ARN not set — skipping notification.")
        return {"status": "notify_skipped"}

    alert_name  = alert.get("labels", {}).get("alertname", "Unknown")
    instance    = alert.get("labels", {}).get("instance", "N/A")
    severity    = alert.get("labels", {}).get("severity", "N/A")
    description = alert.get("annotations", {}).get("description", "No description.")
    runbook     = alert.get("annotations", {}).get("runbook", "N/A")

    message = f"""
🚨 CloudSentinel Alert
━━━━━━━━━━━━━━━━━━━━━━
Alert    : {alert_name}
Severity : {severity.upper()}
Instance : {instance}
Time     : {datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S UTC")}

Description:
{description}

Runbook: {runbook}
{"" if not extra else f"Auto-remediation note: {extra}"}
━━━━━━━━━━━━━━━━━━━━━━
Sent by CloudSentinel auto-remediation system.
""".strip()

    try:
        sns_client.publish(
            TopicArn=SNS_NOTIFY_ARN,
            Subject=f"[{severity.upper()}] CloudSentinel: {alert_name} on {instance}",
            Message=message
        )
        logger.info("SNS notification sent for alert: %s", alert_name)
        return {"alert": alert_name, "status": "notified"}

    except ClientError as e:
        logger.error("SNS publish failed: %s", e)
        return {"alert": alert_name, "status": "notify_failed", "error": str(e)}


# ============================================================
# CloudWatch custom metric
# ============================================================

def emit_remediation_metric(alert_name: str, instance: str, status: str):
    """Emits a custom CloudWatch metric for every remediation attempt."""
    try:
        cloudwatch.put_metric_data(
            Namespace="CloudSentinel/Remediation",
            MetricData=[
                {
                    "MetricName": "RemediationAttempt",
                    "Dimensions": [
                        {"Name": "AlertName", "Value": alert_name},
                        {"Name": "Instance",  "Value": instance},
                        {"Name": "Status",    "Value": status},
                    ],
                    "Value": 1,
                    "Unit": "Count",
                    "Timestamp": datetime.utcnow()
                }
            ]
        )
    except ClientError as e:
        logger.warning("Failed to emit CloudWatch metric: %s", e)


# ============================================================
# Helpers
# ============================================================

def _extract_instance_id(alert: dict) -> str:
    """
    Extracts the EC2 instance ID from alert labels.
    Prometheus node_exporter labels usually contain the private IP.
    We use SSM Fleet Manager to resolve IP → instance ID.
    """
    instance_label = alert.get("labels", {}).get("instance", "")

    # If the label already looks like an instance ID
    if instance_label.startswith("i-"):
        return instance_label

    # Otherwise try to resolve via SSM (private IP lookup)
    ip = instance_label.split(":")[0]  # strip port if present
    if not ip:
        logger.warning("No instance IP found in alert labels.")
        return ""

    try:
        response = ssm_client.describe_instance_information(
            Filters=[{"Key": "IPAddress", "Values": [ip]}]
        )
        instances = response.get("InstanceInformationList", [])
        if instances:
            instance_id = instances[0]["InstanceId"]
            logger.info("Resolved %s → %s", ip, instance_id)
            return instance_id
        else:
            logger.warning("No SSM-managed instance found for IP: %s", ip)
            return ""
    except ClientError as e:
        logger.error("SSM describe_instance_information failed: %s", e)
        return ""
