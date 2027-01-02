import urllib.request

import boto3
from botocore.exceptions import ClientError

PROFILE = "cspm-admin"
REGION = "ap-south-1"
PROJECT_TAG = {"Key": "Project", "Value": "cspm-lab"}

session = boto3.Session(profile_name=PROFILE, region_name=REGION)
ec2 = session.client("ec2")


def get_default_vpc_id():
    vpcs = ec2.describe_vpcs(
        Filters=[{"Name": "isDefault", "Values": ["true"]}]
    )["Vpcs"]
    if not vpcs:
        raise SystemExit(f"No default VPC in {REGION}.")
    return vpcs[0]["VpcId"]


def get_my_ip():
    with urllib.request.urlopen("https://checkip.amazonaws.com", timeout=10) as resp:
        return resp.read().decode().strip()


def get_or_create_group(vpc_id, name, description):
    try:
        sg = ec2.create_security_group(
            GroupName=name,
            Description=description,
            VpcId=vpc_id,
            TagSpecifications=[{
                "ResourceType": "security-group",
                "Tags": [PROJECT_TAG, {"Key": "Name", "Value": name}],
            }],
        )
        print(f"  created  {name}: {sg['GroupId']}")
        return sg["GroupId"]
    except ClientError as err:
        if err.response["Error"]["Code"] != "InvalidGroup.Duplicate":
            raise
        existing = ec2.describe_security_groups(
            Filters=[
                {"Name": "group-name", "Values": [name]},
                {"Name": "vpc-id", "Values": [vpc_id]},
            ]
        )["SecurityGroups"]
        group_id = existing[0]["GroupId"]
        print(f"  exists   {name}: {group_id}")
        return group_id


def add_rule(group_id, name, permission):
    try:
        ec2.authorize_security_group_ingress(GroupId=group_id, IpPermissions=[permission])
        print(f"  rule added on {name}")
    except ClientError as err:
        if err.response["Error"]["Code"] != "InvalidPermission.Duplicate":
            raise
        print(f"  rule already present on {name}")


def world_v4(port_from, port_to):
    return {
        "IpProtocol": "tcp",
        "FromPort": port_from,
        "ToPort": port_to,
        "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
    }


def main():
    vpc_id = get_default_vpc_id()
    my_ip = get_my_ip()
    print(f"Default VPC: {vpc_id}")

    fixtures = [
        ("SG-F1", "gt-ssh-world", "SSH open to the world", world_v4(22, 22)),
        ("SG-F2", "gt-rdp-ipv6", "RDP open to the world over IPv6", {
            "IpProtocol": "tcp", "FromPort": 3389, "ToPort": 3389,
            "Ipv6Ranges": [{"CidrIpv6": "::/0"}],
        }),
        ("SG-F3", "gt-mysql-world", "MySQL open to the world", world_v4(3306, 3306)),
        ("SG-F4", "gt-range-world", "Port range 20-25 contains SSH", world_v4(20, 25)),
        ("SG-F5", "gt-all-traffic", "All protocols open to the world", {
            "IpProtocol": "-1",
            "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
        }),
        ("SG-F6", "gt-https-world", "HTTPS open to the world", world_v4(443, 443)),
        ("SG-F7", "gt-telnet-world", "Telnet open to the world", world_v4(23, 23)),
        ("SG-P1", "gt-ssh-myip", "SSH from a single /32 only", {
            "IpProtocol": "tcp", "FromPort": 22, "ToPort": 22,
            "IpRanges": [{"CidrIp": f"{my_ip}/32"}],
        }),
    ]

    ids = {}
    for gt_id, name, desc, permission in fixtures:
        print(gt_id)
        group_id = get_or_create_group(vpc_id, name, f"Ground truth {gt_id}: {desc}")
        add_rule(group_id, name, permission)
        ids[name] = group_id

    # SG-P2 points at SG-P1, so it has to be created after it.
    print("SG-P2")
    ref_id = get_or_create_group(
        vpc_id, "gt-sg-ref", "Ground truth SG-P2: SSH from a security group reference"
    )
    add_rule(ref_id, "gt-sg-ref", {
        "IpProtocol": "tcp", "FromPort": 22, "ToPort": 22,
        "UserIdGroupPairs": [{"GroupId": ids["gt-ssh-myip"]}],
    })


if __name__ == "__main__":
    main()