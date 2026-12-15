"""Read-only checks. Each one takes a boto3 session and returns findings."""

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

# Approximate us-east-1 list prices in USD. Other regions differ.
VOLUME_GB_MONTH = {
    "gp2": 0.10,
    "gp3": 0.08,
    "io1": 0.125,
    "io2": 0.125,
    "st1": 0.045,
    "sc1": 0.015,
    "standard": 0.05,
}
SNAPSHOT_GB_MONTH = 0.05
IDLE_IP_MONTH = 0.005 * 730
LOG_GB_MONTH = 0.03


@dataclass(frozen=True)
class Finding:
    check: str
    resource_id: str
    detail: str
    monthly_usd: float


def volume_cost(volume):
    return volume["Size"] * VOLUME_GB_MONTH.get(volume["VolumeType"], 0.10)


def unattached_volumes(session, snapshot_days):
    pages = session.client("ec2").get_paginator("describe_volumes").paginate(
        Filters=[{"Name": "status", "Values": ["available"]}]
    )
    return [
        Finding(
            "unattached-volume",
            volume["VolumeId"],
            f"{volume['Size']} GB {volume['VolumeType']}",
            volume_cost(volume),
        )
        for page in pages
        for volume in page["Volumes"]
    ]


def idle_addresses(session, snapshot_days):
    addresses = session.client("ec2").describe_addresses()["Addresses"]
    return [
        Finding(
            "idle-elastic-ip",
            address.get("AllocationId", address["PublicIp"]),
            address["PublicIp"],
            IDLE_IP_MONTH,
        )
        for address in addresses
        if "AssociationId" not in address and not address.get("InstanceId")
    ]


def old_snapshots(session, snapshot_days):
    cutoff = datetime.now(timezone.utc) - timedelta(days=snapshot_days)
    pages = session.client("ec2").get_paginator("describe_snapshots").paginate(
        OwnerIds=["self"]
    )
    return [
        Finding(
            "old-snapshot",
            snapshot["SnapshotId"],
            f"{snapshot['VolumeSize']} GB, created {snapshot['StartTime']:%Y-%m-%d}",
            snapshot["VolumeSize"] * SNAPSHOT_GB_MONTH,
        )
        for page in pages
        for snapshot in page["Snapshots"]
        if snapshot["StartTime"] < cutoff
    ]


def stopped_instances(session, snapshot_days):
    """A stopped instance is free, but the disks attached to it are not."""
    ec2 = session.client("ec2")
    pages = ec2.get_paginator("describe_instances").paginate(
        Filters=[{"Name": "instance-state-name", "Values": ["stopped"]}]
    )
    findings = []
    for page in pages:
        for reservation in page["Reservations"]:
            for instance in reservation["Instances"]:
                volume_pages = ec2.get_paginator("describe_volumes").paginate(
                    Filters=[
                        {
                            "Name": "attachment.instance-id",
                            "Values": [instance["InstanceId"]],
                        }
                    ]
                )
                volumes = [v for p in volume_pages for v in p["Volumes"]]
                findings.append(
                    Finding(
                        "stopped-instance",
                        instance["InstanceId"],
                        f"{instance['InstanceType']}, "
                        f"{sum(v['Size'] for v in volumes)} GB of disks",
                        sum(volume_cost(v) for v in volumes),
                    )
                )
    return findings


def logs_without_retention(session, snapshot_days):
    pages = session.client("logs").get_paginator("describe_log_groups").paginate()
    findings = []
    for page in pages:
        for group in page["logGroups"]:
            if "retentionInDays" not in group:
                gigabytes = group.get("storedBytes", 0) / 1024**3
                findings.append(
                    Finding(
                        "log-without-retention",
                        group["logGroupName"],
                        f"{gigabytes:.2f} GB, never expires",
                        gigabytes * LOG_GB_MONTH,
                    )
                )
    return findings


CHECKS = [
    unattached_volumes,
    idle_addresses,
    old_snapshots,
    stopped_instances,
    logs_without_retention,
]
