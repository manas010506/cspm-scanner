# Ground Truth — Planted Lab Fixtures

Written **before** any resource is created or any scanner is run. Every scanner result (mine, Prowler, ScoutSuite) is compared against this file, not against each other.

- **Region:** ap-south-1 (Mumbai) for all regional fixtures
- **Naming:** every fixture starts with `gt-` and carries the tag `Project=cspm-lab`, so teardown can find all of them
- **Planted with:** `cspm-admin` · **Scanned with:** `cspm-scanner`
- **Benchmark:** CIS AWS Foundations v5.0.0 (control IDs filled in from the official PDF)

## Design decisions these verdicts depend on

| # | Decision | Choice | Reason |
|---|---|---|---|
| D1 | Read-only wildcards (`ec2:Describe*` on `*`) | **PASS** | Many read actions can't be scoped to a resource; flagging them is noise |
| D2 | AWS-managed policies | **Not scanned.** Customer-managed and inline only | Findings on policies I can't edit aren't actionable |
| D3 | Security group severity | **Tiered.** Admin/DB ports = HIGH, all traffic = CRITICAL, other public ports = LOW | Public HTTPS is often intended; SSH/RDP/DB to the world never is |
| D4 | AccessDenied | **ERROR**, a third state alongside PASS/FAIL | "Couldn't look" must never be reported as "secure" |

Admin/DB port list for D3: 22, 3389, 3306, 5432, 1433, 27017, 6379.

## Pre-planting state (21 Dec 2026, read with cspm-scanner)

| Check | API | Result | Verdict |
|---|---|---|---|
| S3-A1 Account BPA | `s3control get-public-access-block` | `NoSuchPublicAccessBlockConfiguration` | **FAIL** — error means "never configured", not ERROR |
| EBS-A1 Default encryption (ap-south-1) | `ec2 get-ebs-encryption-by-default` | `false` | **FAIL** |
| CT-1 Trails | `cloudtrail describe-trails` (ap-south-1, us-east-1) | empty | **FAIL** — describe-trails is regional; single-region trails elsewhere are invisible from one region |

## Fixtures

### S3 — public buckets

| ID | Fixture | Setup | Expected | Severity | Why |
|---|---|---|---|---|---|
| S3-F1 | `gt-public-bucket` | Bucket BPA off; policy allows `s3:GetObject` to `Principal: "*"`; no objects | **FAIL** | HIGH | Effective public read access |
| S3-P1 | `gt-private-bucket` | All defaults | **PASS** | — | BPA on, no policy |
| S3-P2 | `gt-blocked-bucket` | Public policy added with BPA off, then BPA turned back on | **PASS** | — | Policy says public, BPA overrides it. Tests whether the check evaluates *effective* access |
| S3-A1 | Account-level BPA | Record actual state before planting | **FAIL** if off | MEDIUM | Must be off for S3-F1 to exist. Its state is itself a finding |

### IAM — wildcard policies (all attached to test role `gt-test-role`, trust limited to this account)

| ID | Policy | Statement | Expected | Severity | Why |
|---|---|---|---|---|---|
| IAM-F1 | `gt-full-admin` | `Action: "*"`, `Resource: "*"` | **FAIL** | CRITICAL | Full admin |
| IAM-F2 | `gt-notaction` | `NotAction: "iam:*"`, `Resource: "*"` | **FAIL** | HIGH | Near-admin with no literal `*` in Action |
| IAM-F3 | `gt-s3-write-all` | `Action: "s3:*"`, `Resource: "*"` | **FAIL** | MEDIUM | Service-wide write wildcard |
| IAM-P1 | `gt-describe-only` | `Action: "ec2:Describe*"`, `Resource: "*"` | **PASS** | — | D1 |
| IAM-P2 | `gt-scoped` | `Action: "s3:GetObject"`, `Resource: <gt-private-bucket ARN>/*` | **PASS** | — | No wildcard |
| IAM-X1 | `AmazonS3ReadOnlyAccess` attached to role | AWS-managed | **Not evaluated** | — | D2 |

### EBS — unencrypted volumes

| ID | Fixture | Setup | Expected | Severity | Why |
|---|---|---|---|---|---|
| EBS-F1 | `gt-unencrypted` | 1 GiB gp3, unencrypted, unattached | **FAIL** | MEDIUM | Data at rest unencrypted |
| EBS-P1 | `gt-encrypted` | 1 GiB gp3, encrypted (`aws/ebs`), unattached | **PASS** | — | Encrypted |
| EBS-A1 | Default encryption (Mumbai) | Left **off** during planting | **FAIL** | MEDIUM | Must be off, or EBS-F1 can't be created. Separate account-level check |

### Security groups — open ingress (default VPC, Mumbai)

| ID | Group | Inbound rule | Expected | Severity | Why |
|---|---|---|---|---|---|
| SG-F1 | `gt-ssh-world` | TCP 22 from `0.0.0.0/0` | **FAIL** | HIGH | Admin port to the world |
| SG-F2 | `gt-rdp-ipv6` | TCP 3389 from `::/0` | **FAIL** | HIGH | Tests `Ipv6Ranges` |
| SG-F3 | `gt-mysql-world` | TCP 3306 from `0.0.0.0/0` | **FAIL** | HIGH | DB port to the world |
| SG-F4 | `gt-range-world` | TCP 20–25 from `0.0.0.0/0` | **FAIL** | HIGH | Range *contains* 22. Tests range logic, not equality |
| SG-F5 | `gt-all-traffic` | All protocols (`-1`) from `0.0.0.0/0` | **FAIL** | CRITICAL | No FromPort/ToPort in the API response |
| SG-F6 | `gt-https-world` | TCP 443 from `0.0.0.0/0` | **FAIL** | LOW | D3: public but not admin |
| SG-P1 | `gt-ssh-myip` | TCP 22 from my `/32` | **PASS** | — | Restricted source |
| SG-P2 | `gt-sg-ref` | TCP 22 from `gt-ssh-myip` (SG reference) | **PASS** | — | Tests `UserIdGroupPairs` |
| SG-P3 | `default` (both regions) | Self-reference only | **PASS** | — | Unchanged default |

### CloudTrail — disabled logging (staged)

| ID | Stage | State | Expected | Severity | Why |
|---|---|---|---|---|---|
| CT-1 | Before planting | Record whether any trail exists | **FAIL** if none | HIGH | No audit trail |
| CT-2 | After creating `gt-trail` | Multi-region, management events, logging on | **PASS** | — | Compliant |
| CT-3 | After `stop-logging` on `gt-trail` | Trail exists, `IsLogging = false` | **FAIL** | HIGH | Tests `get_trail_status`, not just `describe_trails` |

### ERROR state

| ID | Fixture | Setup | Expected | Why |
|---|---|---|---|---|
| ERR-1 | `gt-deny-scanner` bucket | Bucket policy denies `s3:GetBucketPolicy` to the `cspm-scanner` role | **ERROR** | D4: proves AccessDenied is surfaced, not swallowed |

## Open questions

- [ ] Unattached customer-managed policies with `*:*`: finding or not? (CIS focuses on attached policies.)
- [ ] Fill in the CIS v5.0.0 control ID for each check from the official PDF
- [ ] Severity rubric: write one sentence defining CRITICAL / HIGH / MEDIUM / LOW

## Results (filled after scanning)

| ID | Expected | Mine | Prowler | ScoutSuite | Notes |
|---|---|---|---|---|---|
| | | | | | |
