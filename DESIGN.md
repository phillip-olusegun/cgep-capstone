# Acme Health Patient Intake API: GRC design

**Primary framework: HIPAA Security Rule (45 CFR Part 164, Subpart C).**
The API collects patient intake forms, which are electronic protected health information (ePHI). HIPAA is the obligation Acme already carries, so it is the most defensible primary framework; SOC 2 and CMMC L2 are cross-referenced where helpful.

## Scope
In scope (from WORKLOAD.md): VPC, Lambda `intake`, DynamoDB `intake` table, S3 `uploads` bucket, the Lambda IAM role, and the API Gateway `$default` stage. Added governance: KMS key, evidence vault, CloudTrail, OIDC pipeline role.

## Gap remediation plan

| Gap | Issue | HIPAA citation | Fix in Terraform | Block in policy |
|---|---|---|---|---|
| GAP-01 | S3 uploads use AWS-managed SSE-S3 | 164.312(a)(2)(iv) encryption | SSE-KMS with Acme CMK | `hipaa_s3_cmk` |
| GAP-02 | DynamoDB uses the AWS-owned key | 164.312(a)(2)(iv) encryption | Table encrypted with Acme CMK | `hipaa_dynamodb_cmk` |
| GAP-03 | S3 allows non-TLS requests | 164.312(e)(1) transmission security | Bucket policy denying `aws:SecureTransport = false` | `hipaa_s3_tls_only` |
| GAP-04 | S3 has no versioning | 164.308(a)(7)(ii)(A) data backup plan | Versioning enabled | `hipaa_s3_versioning` |
| GAP-05 | Lambda outside the VPC | 164.312(e)(1) transmission security | Lambda in the starter's private subnets + gateway endpoints for S3 and DynamoDB | `hipaa_lambda_in_vpc` |
| GAP-06 | No concurrency limit, DLQ or tracing | 164.312(b) audit controls; 164.308(a)(7) contingency | Reserved concurrency, SQS DLQ (CMK), X-Ray active | Not blocked (operational) |
| GAP-07 | Lambda role has `dynamodb:*` and `s3:*` | 164.312(a)(1) access control (least privilege) | Only the actions the handler uses | `hipaa_iam_no_wildcards` |
| GAP-08 | API has no access logs, throttling or WAF | 164.312(b) audit controls | Access logs to CloudWatch (CMK) + throttling. **WAF: not supported for HTTP APIs**, documented as a gap | Stretch: `hipaa_apigw_access_logs` |

## Governance baseline (Layer 1)
- **KMS key** with annual rotation, used for S3 uploads, DynamoDB, the DLQ, logs and the evidence vault.
- **Evidence vault**: S3 with Object Lock, **GOVERNANCE mode, 90-day retention**, versioned, KMS-encrypted.
- **CloudTrail**: multi-region, log-file validation on, delivered to its own encrypted bucket.
- **Terraform state** in an encrypted S3 bucket so the pipeline and the laptop share one record of what exists.

## Pipeline (Layer 3)
Pull request → **Plan** → **Policy check** (Conftest, fails closed) → merge to `main` → **Apply** → **Sign** (Cosign keyless via GitHub OIDC) → **Upload** to the vault with a receipt. Evidence for every run is verifiable with `scripts/verify-evidence.sh`.

## Decisions and trade-offs
| Decision | Choice | Trade-off accepted |
|---|---|---|
| Region | us-east-2 | Account restricted to us-east-2; no data-residency requirement beyond the US |
| Object Lock | GOVERNANCE, 90 days | A privileged admin could bypass the lock (logged); chosen so the sandbox can be cleaned up. Production: COMPLIANCE |
| Deploy | Apply on merge to `main` | No human approval after merge; the policy gate and PR review are the control |
| Accounts | Single AWS account | An account compromise could reach the vault; production would use a separate evidence account |
| Gap split | Fix in Terraform **and** block in policy | Fixing closes the gap now; the policy stops it returning |

## OSCAL (Layer 4)
Component `oscal/components/acme-intake.json`. HIPAA has no official OSCAL catalog; following FRAMEWORKS.md, NIST SP 800-66 Rev. 2 is the cited source, with HIPAA 164.x sections as props on each implemented requirement. To be confirmed in Week 4.

## Out of scope (stated, not hidden)
API authentication (Cognito), PHI lifecycle (deletion and export), WAF on the HTTP API, AWS Config recorder, separate evidence account.