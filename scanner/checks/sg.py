from scanner.models import Result, Severity, Status
from botocore.exceptions import ClientError
ADMIN_PORTS = [20, 21, 22, 23, 3389, 3306, 5432, 1433, 27017, 6379]
SEVERITY_RANK = {Severity.LOW: 1, Severity.MEDIUM: 2, Severity.HIGH: 3, Severity.CRITICAL: 4}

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

    if from_port is None or to_port is None:
        return Severity.LOW

    for port in ADMIN_PORTS:
        if from_port <= port <= to_port :
            return Severity.HIGH

    return Severity.LOW

def describe_rule(permission, source):
    protocol = permission.get("IpProtocol")
    if protocol == "-1":
        return f"all traffic from {source}"

    from_port = permission.get("FromPort")
    to_port = permission.get("ToPort")
    if from_port is None or to_port is None:
        return f"protocol {protocol} from {source}"

    ports = str(from_port) if from_port == to_port else f"{from_port}-{to_port}"
    return f"{protocol}/{ports} from {source}"

def check_security_groups(session, region, account_id):
    results = []

    try:
        groups = list_security_groups(session,region)      # the call that can fail
    except ClientError as err:
        return [Result(
            check_id="SG-001",
            status=Status.ERROR,
            region=region,
            account_id=account_id,
            evidence=[f'{err.response["Error"]["Code"]}: {err.response["Error"]["Message"]}'],
        )]


    for sg in groups:
        evidence = []
        worst = None

        for perm in sg["IpPermissions"]:
            sources = world_open_sources(perm)
            if not sources:          
                continue

            severity = rule_severity(perm)
            for source in sources:
                evidence.append(describe_rule(perm, source))

            if worst is None or SEVERITY_RANK[severity] > SEVERITY_RANK[worst]:  
                worst = severity

        status = Status.FAIL if evidence else Status.PASS  

        results.append(Result(
            check_id="SG-001",
            status=status,
            region=region,
            account_id=account_id,
            severity=worst,
            resource_id=sg["GroupId"],
            resource_name=sg["GroupName"],
            resource_arn=sg.get("SecurityGroupArn"),
            evidence=evidence,
        ))

    return results

    
if __name__ == "__main__":
    import boto3
    session = boto3.Session(profile_name="cspm-scanner")
    account_id = session.client("sts").get_caller_identity()["Account"]
    for r in check_security_groups(session, "ap-south-1", account_id):
        print(r.status.value, r.severity.value if r.severity else "-", r.resource_name, r.evidence)
