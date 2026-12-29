from scanner.models import Severity
ADMIN_PORTS = [22, 3389, 3306, 5432, 1433, 27017, 6379]

WORLD_V4 = "0.0.0.0/0"
WORLD_V6 = "::/0"

def world_open_sources(permission):
    found = []

    for r in permission.get("IpRanges",[]):
        if r.get("CidrIp") == WORLD_V4:
            found.append(WORLD_V4)

    for r in permission.get("Ipv6Ranges",[]):
        if r.get("CidrIpv6") == WORLD_V6:
            found.append(WORLD_V6)

    return found

def list_security_groups(session,region):
    ec2 = session.client("ec2", region_name = region)
    groups = []
    paginator = ec2.get_paginator("describe_security_groups")

    for page in paginator.paginate():
        for sg in page["SecurityGroups"]:
            groups.append(sg)

    return groups

def rule_severity(permission):
    protocol = permission.get("IpProtocol")

    if protocol == "-1":
        return Severity.CRITICAL

    from_port = permission.get("FromPort")
    to_port = permission.get("ToPort")

    for port in ADMIN_PORTS:
        if from_port <= port <= to_port :
            return Severity.HIGH

    return Severity.LOW

if __name__ == "__main__":
    import boto3
    session = boto3.Session(profile_name="cspm-scanner")
    for sg in list_security_groups(session, "ap-south-1"):
        for perm in sg["IpPermissions"]:
            print(sg["GroupName"], world_open_sources(perm), rule_severity(perm))
