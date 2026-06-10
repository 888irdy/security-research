# Cloud Security Research — Overview

Personal research notes on cloud attack surface, threat modeling, and exploitation patterns.
Focus: AWS-heavy, with notes on Azure/GCP where attack patterns diverge meaningfully.

---

## Why Cloud Security Is a Different Problem

On-prem security is fundamentally about network segments, firewalls, and host hardening.
The mental model is: protect the perimeter, assume internal traffic is trusted, layer defenses
inward. This model fails completely in cloud environments.

Cloud security threat model inversion:

- **No perimeter**: Compute is ephemeral, IPs are dynamic, "internal" doesn't mean trusted
- **Identity is everything**: The "perimeter" is IAM — who can call which API with what credentials
- **Configuration is attack surface**: Misconfigurations in policy JSON are equivalent to firewall holes
- **The blast radius is a function of attached permissions, not network position**

An EC2 instance on a private subnet with an overpermissioned instance role is more dangerous
than a public-facing instance with no attached role. Network location is nearly irrelevant once
you have valid credentials.

---

## Attack Surface: Cloud vs On-Prem Comparison

### On-Premises

```
Attack surface:
  - Exposed services (web, SSH, RDP, SMB, etc.)
  - Vulnerable software versions
  - Weak credentials on services
  - Lateral movement: pass-the-hash, Kerberos abuse, pivoting via shared credentials
  - Physical access / supply chain

Defender wins by:
  - Limiting exposed ports
  - Patching
  - Segmentation
  - EDR on endpoints
```

### Cloud

```
Attack surface:
  - All of the above, PLUS:
  - IAM policy misconfigurations (the biggest class)
  - Metadata service (IMDS) exposure via SSRF
  - Public S3 buckets, public snapshots, public AMIs
  - Overpermissioned service accounts / roles
  - Secrets in environment variables, user-data, container images
  - Third-party integrations (OAuth, cross-account access)
  - Supply chain via Lambda layers, container registries
  - Terraform/CDK/CloudFormation templates with hardcoded creds

Defender wins by:
  - Least-privilege IAM (extremely hard to get right at scale)
  - SCPs / permission boundaries
  - CloudTrail + anomaly detection
  - IMDS v2 enforcement
  - Secrets management (SSM Parameter Store, Secrets Manager)
```

Key asymmetry: on-prem attackers need to chain many steps to get domain admin.
Cloud attackers often need a single overpermissioned role assumption to get
equivalent access — and that assumption might look like normal API traffic.

---

## IAM Is the Perimeter

This is not a metaphor. In AWS:

- Every API call is authenticated and authorized by IAM
- Compute instances get credentials via the metadata service (instance profile / role)
- Lambda functions get credentials via environment injection at execution time
- ECS tasks get credentials via task role (different endpoint: 169.254.170.2)
- Cross-account access is mediated entirely by trust policies + assume-role

The credential chain in AWS:

```
Entity (human/service) -> Authenticates with key or web identity
  -> STS issues short-lived token (AssumeRole, AssumeRoleWithWebIdentity)
  -> Token contains permissions defined by the role's policy
  -> API calls are signed with this token
  -> IAM evaluates: Allow? Deny? SCPs? Permission boundaries? Resource policies?
```

An attacker who compromises credentials operates as that principal.
There is no "but they are inside the network" bypass — IAM either allows or denies.

This is why SSRF -> IMDS is so high value: one web vulnerability turns into
full IAM credential access for whatever role is attached to that instance.

---

## Shared Responsibility Model — The Gaps Attackers Exploit

AWS's model: AWS secures the cloud *infrastructure*, you secure what's *in* the cloud.

```
AWS Responsibility:
  - Physical data centers
  - Hypervisor / host OS
  - Managed service internals (RDS engine, Lambda runtime, etc.)
  - Global network infrastructure

Customer Responsibility:
  - IAM policies and role design
  - Security group and NACL configuration
  - Data encryption (at rest and in transit)
  - OS patching on EC2 instances
  - Application-level security
  - Monitoring and incident response
```

Where attackers exploit the gap:

**1. "AWS manages it, so it's secure"**
Customers assume managed services are hardened end-to-end. They are at the infrastructure
level. But a public RDS instance with weak credentials is entirely the customer's problem.

**2. Default configurations**
Many AWS services default to permissive settings. S3 used to default to public-readable.
New accounts get overpermissive default VPC configs. "I just clicked through the wizard"
creates attack surface.

**3. Misconfigured trust policies**
Cross-account roles with `"AWS": "*"` in the principal field. External ID absent on roles
meant to be assumed by third parties. Wildcard actions on sensitive services.

**4. The complexity trap**
IAM has hundreds of actions. Condition keys are poorly understood. Most engineers cannot
correctly predict the effective permissions of a complex policy. Attackers have tooling;
defenders are reading documentation.

**5. Break-glass procedures**
Emergency access patterns (AdministratorAccess attached to rarely-used accounts) become
persistent vulnerabilities because no one audits them.

---

## Key Research Areas

### 1. Metadata Service (IMDS) Exploitation

The AWS instance metadata service runs at `169.254.169.254` (EC2) and `169.254.170.2` (ECS).
Any process on the instance can query it. Any SSRF vulnerability that can reach it gets creds.

IMDSv1: Simple HTTP GET, no auth. One request to:

```
http://169.254.169.254/latest/meta-data/iam/security-credentials/<role-name>
```

Returns AccessKeyId, SecretAccessKey, Token. No session token, no hop-count check, nothing.

IMDSv2: Requires a PUT to get a session token first, then GET with that token.
Defends against simple SSRF (many SSRF bugs cannot do PUT), but not against
SSRF bugs that allow arbitrary headers or full HTTP request control.

Research interest: IMDSv2 bypass scenarios, hop-count bypasses, cases where cloud providers
(GCP, Azure) have equivalent metadata endpoints with different protections.

### 2. SSRF to Cloud Credential Theft

Classic chain:

```
Web app with SSRF
  -> request to 169.254.169.254
  -> role credentials returned in JSON
  -> exfiltrate creds
  -> use from attacker machine
  -> assume further roles
```

Non-obvious variations:
- PDF generators, image processors, webhook handlers as SSRF vectors
- XML parsers (XXE -> SSRF)
- Kubernetes pod with SSRF -> query k8s API server
- Lambda SSRF (creds are in env vars AND metadata endpoint)
- Container SSRF -> task metadata endpoint (different URL than EC2)

### 3. Misconfigured Storage

S3 misconfiguration taxonomy:
- **Public ACL on bucket or object**: World-readable data
- **Public bucket policy**: Allows `s3:GetObject` for `"Principal": "*"`
- **Overpermissioned internal access**: Role can `s3:*` on `arn:aws:s3:::*`
- **Server-side encryption disabled**: Data at rest unencrypted
- **Versioning disabled**: Attackers can overwrite without recovery option
- **Access logging disabled**: No forensic trail

GCS and Azure Blob have equivalent misconfigs with slightly different policy language.

Research notes: S3 bucket enumeration via permutation brute-force, DNS-based discovery,
exposed Terraform state files containing infra topology and sometimes plaintext secrets.

### 4. Lateral Movement via Roles

This is the cloud equivalent of pass-the-hash / Kerberoasting.

Pattern:

```
Compromise role A
  -> enumerate what A can do
  -> find sts:AssumeRole permission targeting role B
  -> assume role B
  -> repeat
  -> reach a privileged role
```

Key difference from on-prem lateral movement:
- No network hops needed — all via API calls
- Much harder to detect (looks like normal automation traffic)
- Cross-account movement possible — one compromised account can pivot to others
  in the same AWS Organization if trust policies are loose

Tools: Pacu (AWS exploitation framework), PMapper (graph-based IAM analysis),
aws-escalate (automated privesc path finding), AWSPX (BloodHound-style for AWS).

---

## Detection and Evasion Notes

What defenders look for:
- CloudTrail: `AssumeRole` from unexpected source IP, `GetCallerIdentity` probing
- GuardDuty: credential use from unusual geo/ASN, instance credentials used outside EC2
- Unusual API patterns: ListBuckets, DescribeInstances, ListRoles shortly after first auth

Evasion considerations:
- Use credentials close to their source region (reduces geo anomaly signals)
- Blend into existing API call patterns
- Avoid credential-enumeration APIs unless necessary
- CloudTrail can be delayed — and if you have sufficient privs — disabled or modified.
  But disabling CloudTrail itself is a loud GuardDuty alert.

---

## References and Further Reading

- Rhino Security Labs AWS Privilege Escalation Research (rhinosecuritylabs.com)
- HackTricks Cloud (cloud.hacktricks.xyz)
- CloudGoat — Vulnerable AWS environment for practice (github.com/RhinoSecurityLabs/cloudgoat)
- Pacu AWS exploitation framework (github.com/RhinoSecurityLabs/pacu)
- PMapper — IAM graph analysis (github.com/nccgroup/PMapper)
- flaws.cloud — AWS misconfiguration challenges
- MITRE ATT&CK Cloud Matrix (attack.mitre.org/matrices/enterprise/cloud/)
