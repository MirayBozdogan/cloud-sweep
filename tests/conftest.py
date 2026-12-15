import boto3
import pytest
from moto import mock_aws

REGION = "eu-north-1"


@pytest.fixture
def session(monkeypatch):
    """A session on a fake, in-memory AWS account."""
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "testing")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "testing")
    monkeypatch.delenv("AWS_PROFILE", raising=False)
    with mock_aws():
        yield boto3.Session(region_name=REGION)


@pytest.fixture
def ec2(session):
    return session.client("ec2")


@pytest.fixture
def instance_id(ec2):
    image_id = ec2.describe_images()["Images"][0]["ImageId"]
    response = ec2.run_instances(
        ImageId=image_id, InstanceType="t3.micro", MinCount=1, MaxCount=1
    )
    return response["Instances"][0]["InstanceId"]
