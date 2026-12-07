"""The deploy policy must cover every AWS service the Terraform uses, and nothing broad.

When a new resource type is added to infra/, test_every_resource_type_is_mapped fails
until it's mapped to its service here, which is the reminder to check the policy."""

import json
import re
from pathlib import Path

INFRA = Path(__file__).parent.parent / "infra"
POLICY = json.loads((INFRA / "deploy-policy.json").read_text(encoding="utf-8"))

# Terraform resource or data type -> the IAM service prefix whose actions it needs.
# None: no API call (built locally by Terraform).
SERVICE = {
    "aws_vpc": "ec2",
    "aws_default_security_group": "ec2",
    "aws_subnet": "ec2",
    "aws_internet_gateway": "ec2",
    "aws_route_table": "ec2",
    "aws_route_table_association": "ec2",
    "aws_security_group": "ec2",
    "aws_vpc_security_group_ingress_rule": "ec2",
    "aws_vpc_security_group_egress_rule": "ec2",
    "aws_flow_log": "ec2",
    "aws_instance": "ec2",
    "aws_availability_zones": "ec2",
    "aws_iam_role": "iam",
    "aws_iam_role_policy": "iam",
    "aws_iam_role_policy_attachment": "iam",
    "aws_iam_instance_profile": "iam",
    "aws_iam_policy_document": None,
    "aws_s3_bucket": "s3",
    "aws_s3_bucket_public_access_block": "s3",
    "aws_s3_bucket_ownership_controls": "s3",
    "aws_s3_bucket_versioning": "s3",
    "aws_s3_bucket_server_side_encryption_configuration": "s3",
    "aws_s3_bucket_lifecycle_configuration": "s3",
    "aws_s3_bucket_policy": "s3",
    "aws_sns_topic": "sns",
    "aws_sns_topic_subscription": "sns",
    "aws_cloudwatch_metric_alarm": "cloudwatch",
    "aws_budgets_budget": "budgets",
    "aws_ssm_parameter": "ssm",
    "aws_caller_identity": "sts",
}


def actions() -> list[str]:
    out = []
    for statement in POLICY["Statement"]:
        listed = statement["Action"]
        out += [listed] if isinstance(listed, str) else listed
    return out


def terraform_types() -> set[str]:
    text = "\n".join(p.read_text(encoding="utf-8") for p in INFRA.glob("*.tf"))
    return set(re.findall(r'^(?:resource|data)\s+"(aws_[a-z0-9_]+)"', text, flags=re.M))


def test_every_resource_type_is_mapped():
    unmapped = terraform_types() - SERVICE.keys()
    assert not unmapped, f"map these to a service and check the policy: {sorted(unmapped)}"


def test_every_service_used_has_actions():
    services = {SERVICE[t] for t in terraform_types()} - {None}
    granted = {a.split(":")[0] for a in actions()}
    assert services <= granted, services - granted


def test_nothing_is_granted_wholesale():
    for action in actions():
        service, _, name = action.partition(":")
        assert name not in ("*", ""), action
        assert not (service == "iam" and "*" in name), action  # no IAM wildcards at all


def test_writes_are_scoped():
    """Anything that can change or delete must be limited by name or by region."""
    for statement in POLICY["Statement"]:
        listed = statement["Action"]
        listed = [listed] if isinstance(listed, str) else listed
        writes = [a for a in listed if not re.match(r"\w+:(Get|Describe|List)", a)]
        if not writes or statement["Sid"] in ("FlowLogDeliveryToS3", "ReadOnlyLookups"):
            continue
        resources = statement["Resource"]
        resources = [resources] if isinstance(resources, str) else resources
        scoped = all(r != "*" for r in resources) or "aws:RequestedRegion" in json.dumps(
            statement.get("Condition", {})
        )
        assert scoped, statement["Sid"]


def test_role_can_only_go_to_ec2_and_only_get_the_ssm_policy():
    by_sid = {s["Sid"]: s for s in POLICY["Statement"]}
    assert by_sid["PassTheRoleOnlyToEc2"]["Condition"]["StringEquals"] == {
        "iam:PassedToService": "ec2.amazonaws.com"
    }
    attach = by_sid["OnlyTheSsmManagedPolicyMayBeAttached"]["Condition"]["ArnEquals"]
    assert attach == {"iam:PolicyARN": "arn:aws:iam::aws:policy/AmazonSSMManagedInstanceCore"}


def test_runbook_resource_count_matches_the_terraform():
    text = "\n".join(p.read_text(encoding="utf-8") for p in INFRA.glob("*.tf"))
    count = len(re.findall(r'^resource\s+"', text, flags=re.M))
    runbook = (INFRA.parent / "docs" / "DEPLOY.md").read_text(encoding="utf-8")
    assert f"{count} to add" in runbook, f"docs/DEPLOY.md should say {count} to add"
