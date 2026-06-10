# AWS Privilege Escalation — Research Notes

Documenting IAM misconfiguration patterns that enable privilege escalation,
tooling landscape, and non-obvious attack chains. All examples use fabricated
but realistic policy snippets for illustration.

---

## IAM Fundamentals Attackers Need Internalized

IAM policy evaluation order (simplified):

```
1. Explicit Deny in any policy -> DENY (always wins)
2. SCP allows the action -> continue
3. Permission boundary allows -> continue
4. Identity-based policy allows -> continue
5. Resource-based policy allows -> ALLOW
6. Default -> DENY
```

The attacker's goal: find a path where an action is not explicitly denied and
something in the chain grants Allow. Overly broad policies, missing permission
boundaries, and absent SCPs create that path.

Key distinction: IAM policies are **additive** for Allows and **absolute** for Denies.
If you have two roles and can assume both, your effective permissions are the union of both.

---

## High-Value IAM Actions for Privilege Escalation

### iam:PassRole

This is probably the most dangerous single IAM action. It allows a principal to
attach an IAM role to a service. If you can PassRole on a high-privilege role and
also create/modify a service (Lambda, EC2, ECS, Glue, etc.), you can run code as
that role.

Vulnerable policy snippet:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": [
        "iam:PassRole",
        "lambda:CreateFunction",
        "lambda:InvokeFunction"
      ],
      "Resource": "*"
    }
  ]
}
```

Attack chain:
```
1. Create Lambda function, specifying arn:aws:iam::ACCOUNT:role/AdminRole as execution role
   (PassRole lets you do this even if you don't have admin)
2. Write Lambda that calls sts:GetCallerIdentity and returns env vars, or
   that creates a new IAM user with admin access
3. Invoke Lambda
4. You now have admin-level access
```

The fix: scope `iam:PassRole` to specific roles via condition:

```json
{
  "Condition": {
    "ArnLike": {
      "iam:PassedToService": "lambda.amazonaws.com",
      "iam:AssociatedResourceARN": "arn:aws:lambda:us-east-1:123456789012:function/specific-function"
    }
  }
}
```

Most orgs don't do this. PassRole on `*` is common.

### ec2:RunInstances + iam:PassRole

Similar pattern but broader. If you can launch EC2 instances and pass a role:

```json
{
  "Effect": "Allow",
  "Action": [
    "ec2:RunInstances",
    "iam:PassRole"
  ],
  "Resource": "*"
}
```

Attack chain:
```
1. Launch EC2 instance with AdminRole attached as instance profile
2. In UserData, run: curl -s http://169.254.169.254/latest/meta-data/iam/security-credentials/AdminRole
3. Exfiltrate creds via UserData output to S3, or just SSH in and query IMDS directly
```

### sts:AssumeRole Chains

Direct AssumeRole grants let you pivot:

```json
{
  "Effect": "Allow",
  "Action": "sts:AssumeRole",
  "Resource": "arn:aws:iam::*:role/DevOpsRole"
}
```

If DevOpsRole has further AssumeRole to ProductionRole, you have a chain.
PMapper maps these chains as a graph. The non-obvious finding: chains can be
3-4 hops long, and each hop goes through a different trust boundary that looks
"secure" in isolation.

Cross-account assumption:

```json
// In account B's role trust policy
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Principal": {
        "AWS": "arn:aws:iam::ACCOUNT_A:role/SomeRole"
      },
      "Action": "sts:AssumeRole"
    }
  ]
}
```

If you compromise SomeRole in Account A, you can pivot into Account B.
Multi-account orgs commonly have this pattern for deployment pipelines.

### lambda:UpdateFunctionCode

If a Lambda already exists with a high-privilege role attached, you don't need
PassRole at all — just update the code:

```json
{
  "Effect": "Allow",
  "Action": [
    "lambda:UpdateFunctionCode",
    "lambda:InvokeFunction"
  ],
  "Resource": "arn:aws:lambda:us-east-1:123456789012:function:PrivilegedFunction"
}
```

Attack chain:
```
1. Update function code to exfiltrate env vars / call admin APIs
2. Invoke function
3. Collect results
```

No PassRole needed because the role is already attached. This is why code
deployment permissions to privileged Lambda functions are effectively admin-equivalent.

### iam:CreatePolicyVersion

If you can create a new version of an existing policy:

```json
{
  "Effect": "Allow",
  "Action": [
    "iam:CreatePolicyVersion",
    "iam:SetDefaultPolicyVersion"
  ],
  "Resource": "arn:aws:iam::123456789012:policy/SomePolicy"
}
```

Attack chain:
```
1. Create a new version of SomePolicy that grants AdministratorAccess
2. Set it as default
3. Anything attached to that policy now has admin
```

If the attacker's role itself is attached to SomePolicy, this is direct self-escalation.

---

## The Confused Deputy Problem

The confused deputy problem in AWS occurs when a service acts on behalf of a caller
with more permissions than the caller should have.

Classic example — resource-based policies that trust services without condition keys:

```json
// S3 bucket policy (vulnerable)
{
  "Effect": "Allow",
  "Principal": {
    "Service": "lambda.amazonaws.com"
  },
  "Action": "s3:GetObject",
  "Resource": "arn:aws:s3:::sensitive-bucket/*"
}
```

This allows ANY Lambda function in ANY account to access the bucket if they
can be set up to call that bucket. The service principal doesn't scope to
a specific account.

Fix: use `aws:SourceAccount` or `aws:SourceArn` condition:

```json
{
  "Condition": {
    "StringEquals": {
      "aws:SourceAccount": "123456789012"
    }
  }
}
```

Confused deputy in cross-account scenarios: if Account B trusts a role in Account A
without an ExternalId, any entity in Account A that can assume that role can abuse
the trust. ExternalId is not a secret — it is a coordination mechanism to prevent
confused deputy when the trust is established through a third-party SaaS.

---

## IMDS v1 vs v2: Why IMDSv1 Is Dangerous with SSRF

### IMDSv1 Request Flow

```
Attacker controls SSRF vector in web application
  |
  v
HTTP GET http://169.254.169.254/latest/meta-data/iam/security-credentials/
  |
  v
Response: role name (e.g., "MyAppRole")
  |
  v
HTTP GET http://169.254.169.254/latest/meta-data/iam/security-credentials/MyAppRole
  |
  v
Response:
{
  "Code": "Success",
  "LastUpdated": "2024-01-01T00:00:00Z",
  "Type": "AWS-HMAC",
  "AccessKeyId": "ASIA...",
  "SecretAccessKey": "abc123...",
  "Token": "IQoJ...",
  "Expiration": "2024-01-01T06:00:00Z"
}
```

Two HTTP requests. No authentication. Any SSRF that can make GET requests to
169.254.169.254 gets full role credentials.

### IMDSv2 Request Flow

```
Step 1 - GET session token:
PUT http://169.254.169.254/latest/api/token
Header: X-aws-ec2-metadata-token-ttl-seconds: 21600
Response: <session-token-string>

Step 2 - Use token:
GET http://169.254.169.254/latest/meta-data/iam/security-credentials/
Header: X-aws-ec2-metadata-token: <session-token-string>
```

The PUT requirement defeats most SSRF scenarios because:
- Many SSRF implementations only allow GET
- Browser-based SSRF (via JS fetch) follows CORS — PUT requires preflight
- XML external entities (XXE) typically only allow GET

However, IMDSv2 does NOT protect against:
- SSRF bugs that allow arbitrary HTTP methods
- Server-side request forgery via curl/wget with full control
- Code execution (if attacker has RCE, they query IMDS directly)
- NGINX/proxy configs that forward PUT requests transparently

The hop-count defense: IMDSv2 sets `X-Forwarded-For` hop limit.
Requests coming through a proxy that adds X-Forwarded-For headers fail.
This protects against some proxy-based SSRF patterns specifically.

### Enforcement

IMDSv2-only mode can be enforced at instance launch or modified post-launch:

```bash
aws ec2 modify-instance-metadata-options \
  --instance-id i-1234567890abcdef0 \
  --http-tokens required \
  --http-endpoint enabled
```

SCP to prevent launching instances without IMDSv2:

```json
{
  "Effect": "Deny",
  "Action": "ec2:RunInstances",
  "Resource": "arn:aws:ec2:*:*:instance/*",
  "Condition": {
    "StringNotEquals": {
      "ec2:MetadataHttpTokens": "required"
    }
  }
}
```

---

## AWS SSO / IAM Identity Center Abuse

AWS SSO (now IAM Identity Center) creates short-lived credentials for human users
via a browser-based flow. The credential format looks different from traditional
IAM keys: the access key starts with `ASIA` (same as any STS token).

SSO attack surface:

**1. SSO permission set overpermissioning**
Permission sets are attached to accounts. A permission set with AdministratorAccess
attached to all accounts in the org is equivalent to org-wide admin.

**2. External IdP compromise**
If SSO is federated to an external IdP (Okta, Azure AD, etc.), compromising that
IdP gives access to all SSO roles. One Okta admin = potential AWS org admin.

**3. SSO portal enumeration**
The SSO portal URL is often predictable (company-name.awsapps.com). Unauthenticated
users can sometimes enumerate account names and permission set names.

**4. Credential lifetime**
SSO credentials default to 1-8 hour lifetime. Unlike IAM user keys, there is no
way to create long-lived SSO credentials. But if you have persistent access to the
IdP, you can refresh continuously.

---

## Cross-Account Role Chaining

Full attack path example (illustrative):

```
Starting position: Compromised web app in Account A (DEV)
  -> Web app has instance role: arn:aws:iam::111111:role/WebAppRole

WebAppRole permissions include:
  sts:AssumeRole on arn:aws:iam::222222:role/DeployRole (Account B - STAGING)

DeployRole permissions include:
  iam:PassRole on deployment roles
  lambda:UpdateFunctionCode on arn:aws:lambda:*:222222:function:*

One of those Lambda functions in STAGING has:
  Role: arn:aws:iam::333333:role/ProductionDataRole (Account C - PROD)
  (Cross-account trust because this Lambda writes prod metrics)

ProductionDataRole in Account C has:
  s3:* on the production data bucket
  rds-db:connect on the production RDS cluster
```

Path: DEV web app -> STAGING Lambda code execution -> PROD data access.
Each hop looks "reasonable" in isolation. The chain is only visible with
graph analysis across all three accounts.

PMapper handles this with multi-account graph analysis. The query is:

```
pmapper --account 111111 --account 222222 --account 333333 \
  query "who can reach arn:aws:iam::333333:role/ProductionDataRole"
```

---

## Tooling: Pacu and aws-escalate

### Pacu

Pacu is a modular AWS exploitation framework. Key modules for privesc:

```
iam__privesc_scan         - Enumerate privesc paths for current identity
iam__enum_permissions     - Map all permissions available
iam__bruteforce_permissions - Determine permissions via trial-and-error API calls
iam__enum_users_roles_policies_groups - Full IAM enumeration
ec2__enum                 - Enumerate EC2 instances, security groups, etc.
lambda__enum              - List Lambda functions and their roles
```

Usage pattern:
```bash
# Start Pacu
python3 pacu.py

# Set keys
set_keys

# Enumerate permissions
run iam__enum_permissions

# Scan for privesc
run iam__privesc_scan
```

Pacu's privesc scan checks all known privesc paths from the Rhino Security research
and reports which ones are available given current permissions.

### aws-escalate (Rhino Security Labs)

Simpler than Pacu, focused specifically on privesc enumeration.
Takes IAM credentials and checks all ~20+ known privesc techniques:

```bash
python3 aws_escalate.py \
  --access-key-id AKIA... \
  --secret-access-key abc123... \
  --all-users
```

Output indicates which escalation paths are available and provides
remediation guidance. Useful for quick assessment.

### Detection Evasion Notes

Both tools generate CloudTrail events. Common fingerprints:
- Many `List*` and `Get*` calls in rapid succession
- `iam:SimulatePrincipalPolicy` calls (Pacu uses this)
- `iam:GetAccountAuthorizationDetails` (full IAM dump in one call)

Low-noise alternative: use `iam:GetUserPolicy`, `iam:ListAttachedUserPolicies`,
`iam:GetRolePolicy` incrementally rather than bulk enumeration.

---

## Defense Recommendations (Attacker Perspective)

Things that meaningfully raise the cost of these attacks:

1. **Permission boundaries on all roles** — Even if a role can create new roles,
   permission boundaries limit what those new roles can do. Breaks many privesc chains.

2. **SCPs on every OU** — Prevent AdministratorAccess from being self-granted.
   Deny iam:CreatePolicyVersion, iam:PutRolePolicy unless from a specific pipeline role.

3. **PMapper in CI/CD** — Run graph analysis on every IAM change in PRs.
   Reject changes that create new privesc paths.

4. **CloudTrail with immutable log destination** — Separate logging account
   that the main account cannot write to or delete from.

5. **GuardDuty + anomaly baselines** — Particularly the credential-exfiltration
   findings (UnauthorizedAccess:IAMUser/InstanceCredentialExfiltration).

---

## References

- Spencer Gietzen, "AWS IAM Privilege Escalation Methods and Mitigation" — Rhino Security Labs
- "Hacking the Cloud" wiki (hackingthe.cloud)
- Scott Piper, "Summit Route" blog — IAM policy analysis
- Pacu GitHub (github.com/RhinoSecurityLabs/pacu)
- PMapper GitHub (github.com/nccgroup/PMapper)
- AWS IAM documentation: Policy evaluation logic
