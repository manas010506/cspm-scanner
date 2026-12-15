# Account Baseline — 7 Dec 2026

Before planting any test misconfigurations, I audited and cleaned the AWS account so that scanner results reflect only the planted ground truth, not leftovers from earlier labs. All identifiers (account ID, key IDs, resource IDs) are omitted.

## Root account hardening

- **MFA:** Root already had a passkey registered as MFA. The passkey syncs through the same Google account that receives root email, so one compromised Google account would hand over both password reset and the second factor. A second, independent TOTP device is pending.
- **Access keys:** Confirmed root has none. A root access key is unrestricted programmatic access with no MFA prompt.
- **Security contact:** Added, so AWS abuse/compromise notices don't depend solely on the root inbox.
- **IAM access to billing:** Activated, so billing can be checked without signing in as root.
- **Verification:** Downloaded the IAM credential report and confirmed the root row shows `mfa_active = true` and both access keys inactive.

## Pre-existing findings

| Resource | Finding | Risk |
|---|---|---|
| IAM user (lab user 1) | Console password without MFA; active access key never used in ~6 months | Live, unmonitored credential; password-only console access |
| IAM user (lab user 2) | Console password without MFA; inactive ~6 months | Password-only console access to a forgotten account |
| IAM user (personal CLI user) | Active access key ~6 months old, unused since July | Exceeds 90-day rotation and 45-day unused-credential thresholds |
| IAM group | Both lab users in a group with `AmazonS3ReadOnlyAccess` | Low risk; would become an empty orphaned group after cleanup |
| KMS (ap-south-1) | One customer-managed key with no dependent resources (no S3 buckets, EBS volumes, snapshots, or Glue catalog entries) | ~$1/month for nothing once credits run out |
| Security groups (ap-south-1) | 6 non-default groups from earlier labs, unattached (including `launch-wizard-*` groups) | Unused groups, typically created with SSH open, that would surface as noise in scans |
| Default security groups | Present in every region; checked ap-south-1 and us-east-1 | Default rule (inbound from itself only) — acceptable, not changed |
| EC2 key pairs (ap-south-1) | 3 key pairs from earlier labs, unused | Stale SSH credentials; private keys may persist on local machines |

Billing showed a small KMS charge offset by credits; a $5 monthly budget with 85% actual, 100% actual, and 100% forecasted alerts was already in place.

## Remediation

1. **Deactivated before deleting.** AWS blocks deleting a user who has an active access key, so the lab user's key was deactivated first. Then both lab users and the now-empty group were deleted.
2. **Personal CLI key deactivated, not deleted.** Deactivation is reversible, so anything that still depends on the key will fail visibly instead of silently breaking. Confirmed with `aws sts get-caller-identity`, which now returns `InvalidClientTokenId`. The user will be deleted once SSO replaces it.
3. **Leak check.** Searched the full git history of repos active during the key's lifetime for `AKIA[0-9A-Z]{16}`. No matches.
4. **KMS key scheduled for deletion with a 30-day window.** Deleting a key makes anything encrypted with it permanently unreadable, so dependencies were checked first. The maximum waiting period was chosen because keys pending deletion aren't billed, so the safety margin is free.
5. **Security groups deleted** after confirming no instances or network interfaces used them.
6. **Evidence preserved** (credential report, security group export, a sample managed policy) in a git-ignored folder before any deletion.
7. **Deleted the 3 EC2 key pairs** (missed in the first inventory pass — a manual checklist is only as complete as the list it checks against).
8. **Replaced long-term keys with IAM Identity Center.** Two permission sets: `cspm-admin` (AdministratorAccess) for planting and teardown, `cspm-scanner` (SecurityAudit + ViewOnlyAccess) for all scanning. Verified the scanner role is denied `ec2:CreateSecurityGroup` (implicit deny). Single-Region instance chosen to avoid a customer-managed KMS key.
9. **Credential exposure incident.** The legacy secret key was shown in a screenshot while asking for help. The key was already inactive; the user and key were deleted immediately and the local credentials file removed. The machine now holds no long-term AWS credentials.

## Scanner design notes

- **Global vs. regional services.** IAM and S3 are global APIs. EC2, EBS, and KMS are regional. The scanner has to iterate enabled regions for regional checks only.
- **Security group identity.** One group had a `Name` tag that contradicted its group name. Findings must report the group ID plus both name fields.
- **Three places a rule source can live.** `IpRanges` (IPv4 CIDRs), `Ipv6Ranges` (IPv6, where `::/0` appears), and `UserIdGroupPairs` (security-group references, like the default group's self-rule). A check that reads only `IpRanges` misses open IPv6.
- **AWS-managed policies use wildcards legitimately.** `AmazonS3ReadOnlyAccess` grants `s3:Get*`/`s3:List*` on `Resource: "*"`. The IAM check has to decide whether managed policies are in scope and how wildcard severity is graded.
- **Credential report is asynchronous.** It must be generated, polled, then fetched. Relevant if IAM credential checks are added later.

## Open items

- [ ] Register a backup TOTP device for root MFA, independent of the Google account
- [x] Set up IAM Identity Center (`cspm-admin` and `cspm-scanner` permission sets)
- [x] Remove the legacy local CLI profile and delete the personal CLI user once SSO works
