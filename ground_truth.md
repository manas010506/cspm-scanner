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
- *2 Jan 2027: extended with 20, 21, 23 (FTP, Telnet) after the Prowler comparison. See SG-F4 and SG-F7.*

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
| SG-F7 | `gt-telnet-world` | TCP 23 from `0.0.0.0/0` | **FAIL** | HIGH | Tests the port list itself: no other admin port in range to rescue it. *Added 2 Jan 2027 after the Prowler comparison showed 20/21/23 missing.* |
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
- [ ] SG: prefix-list sources (PrefixListIds) are not evaluated; should become MANUAL
- [x] SG: protocols with no ports (e.g. ESP "50") crashed the port comparison; now return LOW
- [ ] SG: only one region scanned; runner must loop over enabled regions
- [ ] SG: reports misconfiguration, not exposure (does not check attachment)
- [ ] SG: exact-match on 0.0.0.0/0 and ::/0 misses equivalent broad ranges (e.g. 0.0.0.0/1 + 128.0.0.0/1)

## Results (filled after scanning)

| ID | Expected | Mine | Prowler | ScoutSuite | Notes |
|---|---|---|---|---|---|
| SG-F1 | FAIL HIGH | ✅ FAIL HIGH | ✅ port_22 HIGH | | Agree |
| SG-F2 | FAIL HIGH | ✅ FAIL HIGH | ✅ port_3389 HIGH | | Both detect IPv6 ::/0 |
| SG-F3 | FAIL HIGH | ✅ FAIL HIGH | ✅ mysql_3306 HIGH | | Agree |
| SG-F4 | FAIL HIGH | ✅ FAIL HIGH | ✅ 4 findings (22, FTP 20/21, Telnet 23, high-risk) | | Prowler names FTP/Telnet in the range; my port list lacks 20/21/23. *2 Jan 2027: 20/21/23 added to the port list; SG-F7 added because SG-F4 can't detect this gap (port 22 always matches first).* |
| SG-F5 | FAIL CRITICAL | ✅ FAIL CRITICAL | ⚠️ all_ports HIGH | | Both FAIL; severity differs |
| SG-F6 | FAIL LOW | ✅ FAIL LOW | ❌ PASS | | Prowler's any-port check only fails a group that is attached to a network interface, so an unused group with 443 open passes. Its port-specific checks (e.g. port 22) don't require that, so Prowler is inconsistent on unused groups. |
| SG-F7 | FAIL HIGH | ✅ FAIL HIGH | | | Would have been LOW before 20/21/23 were added |
| SG-P1 | PASS | ✅ PASS | ❌ any_port_from_ip MEDIUM | | Prowler flags any port open to a public IP address, even a single one, while my scanner treats a single /32 as restricted and only flags 0.0.0.0/0 and ::/0. |
| SG-P2 | PASS | ✅ PASS | ✅ not flagged | | Agree |
| SG-P3 | PASS | ✅ PASS | ❌ default_restrict_traffic HIGH | | Prowler checks the CIS rule that the default security group should have no rules, while my check only asks whether a group is open to the internet. |
| EBS-A1 | FAIL | — (not built yet) | ✅ ebs_default_encryption HIGH | | Prowler confirms pre-planting state |
