import argparse

import boto3
from botocore.exceptions import ClientError

PROFILE = "cspm-admin"
REGION = "ap-south-1"
TAG_KEY, TAG_VALUE = "Project", "cspm-lab"
PREFIX = "gt-"

session = boto3.Session(profile_name=PROFILE, region_name=REGION)
ec2 = session.client("ec2")


def find_lab_groups():
    groups = []
    paginator = ec2.get_paginator("describe_security_groups")
    pages = paginator.paginate(
        Filters=[{"Name": f"tag:{TAG_KEY}", "Values": [TAG_VALUE]}]
    )
    for page in pages:
        for sg in page["SecurityGroups"]:
            if sg["GroupName"].startswith(PREFIX):
                groups.append(sg)
            else:
                print(f"  SKIP {sg['GroupName']}: tagged but no '{PREFIX}' prefix")
    return groups


def revoke_ingress(group_id, name):
    rules = ec2.describe_security_group_rules(
        Filters=[{"Name": "group-id", "Values": [group_id]}]
    )["SecurityGroupRules"]
    ingress_ids = [r["SecurityGroupRuleId"] for r in rules if not r["IsEgress"]]
    if ingress_ids:
        ec2.revoke_security_group_ingress(GroupId=group_id, SecurityGroupRuleIds=ingress_ids)
        print(f"  revoked {len(ingress_ids)} inbound rule(s) on {name}")


def main():
    parser = argparse.ArgumentParser(description="Delete all cspm-lab fixtures.")
    parser.add_argument("--yes", action="store_true", help="actually delete (default: dry run)")
    args = parser.parse_args()

    groups = find_lab_groups()
    print(f"Found {len(groups)} lab security group(s):")
    for sg in groups:
        print(f"  {sg['GroupName']} ({sg['GroupId']})")

    if not args.yes:
        print("\nDry run - nothing deleted. Re-run with --yes to delete.")
        return

    # Pass 1: remove inbound rules so no group is still referenced by another.
    for sg in groups:
        revoke_ingress(sg["GroupId"], sg["GroupName"])

    # Pass 2: delete the groups.
    for sg in groups:
        try:
            ec2.delete_security_group(GroupId=sg["GroupId"])
            print(f"  deleted {sg['GroupName']}")
        except ClientError as err:
            print(f"  FAILED {sg['GroupName']}: {err.response['Error']['Code']}")


if __name__ == "__main__":
    main()