import pytest

from cloudsweep import checks

ZONE = "eu-north-1a"


def ids(findings):
    return [finding.resource_id for finding in findings]


def test_reports_only_unattached_volumes(session, ec2, instance_id):
    volume = ec2.create_volume(Size=100, VolumeType="gp3", AvailabilityZone=ZONE)

    findings = checks.unattached_volumes(session, 90)

    assert ids(findings) == [volume["VolumeId"]]
    assert findings[0].monthly_usd == pytest.approx(8.0)


def test_reports_only_idle_addresses(session, ec2, instance_id):
    idle = ec2.allocate_address(Domain="vpc")
    used = ec2.allocate_address(Domain="vpc")
    ec2.associate_address(InstanceId=instance_id, AllocationId=used["AllocationId"])

    findings = checks.idle_addresses(session, 90)

    assert ids(findings) == [idle["AllocationId"]]
    assert findings[0].monthly_usd == pytest.approx(3.65)


def test_reports_snapshots_older_than_the_limit(session, ec2):
    volume = ec2.create_volume(Size=20, AvailabilityZone=ZONE)
    snapshot = ec2.create_snapshot(VolumeId=volume["VolumeId"])

    assert checks.old_snapshots(session, 90) == []
    # A negative limit puts the cutoff in the future, so a new snapshot is "old".
    # The fake account also has built-in snapshots, so look only for ours.
    found = {f.resource_id: f for f in checks.old_snapshots(session, -1)}
    assert found[snapshot["SnapshotId"]].monthly_usd == pytest.approx(1.0)


def test_reports_stopped_instances_with_their_disk_cost(session, ec2, instance_id):
    assert checks.stopped_instances(session, 90) == []

    ec2.stop_instances(InstanceIds=[instance_id])

    findings = checks.stopped_instances(session, 90)
    assert ids(findings) == [instance_id]
    assert findings[0].monthly_usd > 0


def test_reports_only_logs_without_retention(session):
    logs = session.client("logs")
    logs.create_log_group(logGroupName="/aws/lambda/forever")
    logs.create_log_group(logGroupName="/aws/lambda/limited")
    logs.put_retention_policy(logGroupName="/aws/lambda/limited", retentionInDays=14)

    assert ids(checks.logs_without_retention(session, 90)) == ["/aws/lambda/forever"]
