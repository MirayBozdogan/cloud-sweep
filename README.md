# CloudSweep

A small command line tool that finds forgotten AWS resources that may be costing you money.

It is read-only: it never changes or deletes anything, and it creates no AWS resources.

```
$ cloudsweep scan --region eu-north-1
CHECK                  RESOURCE                    DETAIL                   USD/MONTH
unattached-volume      vol-8094c201e75c667d9       100 GB gp3               8.00
idle-elastic-ip        eipalloc-83828b78559f56a83  127.1.13.220             3.65
stopped-instance       i-9f56b72078e4a22b1         t3.micro, 8 GB of disks  0.80
log-without-retention  /aws/lambda/my-function     0.00 GB, never expires   0.00

4 findings, about $12.45 per month
```

The output above comes from a fake AWS account.

## What it checks

| Check | Reports |
| --- | --- |
| `unattached-volume` | EBS volumes not attached to any instance |
| `idle-elastic-ip` | Elastic IPs not associated with anything |
| `old-snapshot` | Your EBS snapshots older than 90 days (change with `--snapshot-days`) |
| `stopped-instance` | Stopped EC2 instances, with the cost of their disks |
| `log-without-retention` | CloudWatch log groups that never expire |

## Install

You need Python 3.11 or newer.

```sh
git clone https://github.com/MirayBozdogan/cloud-sweep.git
cd cloud-sweep
python3 -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
```

## Test without an AWS account

```sh
pytest
```

The tests use [moto](https://github.com/getmoto/moto), an in-memory fake of AWS, so they need no account and cost nothing.

## Scan a real account

CloudSweep uses your normal AWS credentials. Give them only the five read actions in [iam-policy.json](iam-policy.json); a test checks that the tool calls exactly those actions.

```sh
cloudsweep scan --region eu-north-1
cloudsweep scan --region eu-north-1 --profile my-profile --json
```

The exit code is `1` if any check could not run, for example because of a missing permission.

## Limitations

- Costs are estimates based on approximate us-east-1 list prices. They ignore the free tier, and extra IOPS and throughput charges.
- Snapshot costs are an upper limit. Snapshots are incremental, so the real cost is usually lower.
- One region is scanned at a time.
- A finding is a hint, not proof that something is unused. Check before you delete it.
