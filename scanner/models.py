from dataclasses import dataclass, field
from typing import Optional
from enum import Enum

class Status(str,Enum):
    PASS = "PASS"
    FAIL = "FAIL"
    ERROR = "ERROR"
    MANUAL = "MANUAL"

class Severity(str,Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"

@dataclass
class CheckInfo:
    title: str
    cis_id: str
    risk: str
    remediation: str

@dataclass
class Result:
    check_id: str
    status: Status
    region: str
    account_id: str
    severity: Optional[Severity] = None
    resource_id: Optional[str] = None
    resource_name: Optional[str] = None
    resource_arn: Optional[str] = None
    evidence: list[str] = field(default_factory=list)

    def __post_init__(self):
        # Convert status to Enum so typos like "FAILED" raise an error
        # instead of silently breaking FAIL counts in the report
        self.status = Status(self.status)

        # Convert severity to Enum only if one was given: PASS and ERROR
        # results have no severity, and Severity(None) would crash
        if self.severity is not None:
            self.severity = Severity(self.severity)

        # Reject a FAIL with no severity: a finding that can't be prioritised
        # means a check forgot to set it, which is a bug to catch early
        if self.status is Status.FAIL and self.severity is None:
            raise ValueError(f"{self.check_id}: FAIL result must have a severity")

        # Reject a PASS or ERROR with a severity: it's a contradiction, and
        # code counting HIGH findings would wrongly include it
        if self.status in (Status.PASS, Status.ERROR) and self.severity is not None:
            raise ValueError(f"{self.check_id}: {self.status.value} result must not have a severity")

if __name__ == "__main__":
    r = Result(check_id="SG-001", status=Status.FAIL, region="ap-south-1", account_id="XXXX",
               severity=Severity.HIGH, resource_id="sg-123", resource_name="gt-ssh-world",evidence=["tcp/22 from 0.0.0.0/0"])
    print(r)

    e = Result(check_id="S3-001", status=Status.ERROR, region="global", account_id="XXXX")
    print(e)





