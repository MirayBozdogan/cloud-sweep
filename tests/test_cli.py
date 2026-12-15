import json
from pathlib import Path

from botocore.exceptions import ClientError

from cloudsweep import cli

SCAN = ["scan", "--region", "eu-north-1"]


def test_empty_account(session, capsys):
    assert cli.main(SCAN) == 0
    assert "No forgotten resources found." in capsys.readouterr().out


def test_table_shows_total(session, ec2, capsys):
    ec2.create_volume(Size=100, VolumeType="gp3", AvailabilityZone="eu-north-1a")
    ec2.allocate_address(Domain="vpc")

    assert cli.main(SCAN) == 0
    assert "2 findings, about $11.65 per month" in capsys.readouterr().out


def test_json_output(session, ec2, capsys):
    ec2.allocate_address(Domain="vpc")

    assert cli.main([*SCAN, "--json"]) == 0
    assert json.loads(capsys.readouterr().out)[0]["check"] == "idle-elastic-ip"


def test_missing_credentials(monkeypatch, capsys):
    monkeypatch.setattr("boto3.Session.get_credentials", lambda self: None)

    assert cli.main(SCAN) == 1
    assert "no AWS credentials found" in capsys.readouterr().err


def test_one_denied_check_does_not_stop_the_others(session, ec2, monkeypatch, capsys):
    def denied(session, snapshot_days):
        raise ClientError(
            {"Error": {"Code": "AccessDenied", "Message": "no"}}, "DescribeVolumes"
        )

    ec2.allocate_address(Domain="vpc")
    monkeypatch.setattr(cli, "CHECKS", [denied, *cli.CHECKS])

    assert cli.main(SCAN) == 1
    output = capsys.readouterr()
    assert "denied: " in output.err
    assert "idle-elastic-ip" in output.out


def test_scan_calls_only_actions_in_the_iam_policy(session, ec2, instance_id):
    ec2.stop_instances(InstanceIds=[instance_id])
    policy = json.loads((Path(__file__).parent.parent / "iam-policy.json").read_text())
    calls = set()
    session.events.register(
        "before-call.*.*",
        lambda model, **_: calls.add(
            f"{model.service_model.endpoint_prefix}:{model.name}"
        ),
    )

    _, errors = cli.scan(session, 90)

    assert errors == []
    assert calls == set(policy["Statement"][0]["Action"])
