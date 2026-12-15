# Cloud Security Lab

[![CI](https://github.com/jordann6/cloud-security-lab/actions/workflows/security-scan.yml/badge.svg)](https://github.com/jordann6/cloud-security-lab/actions/workflows/security-scan.yml)

End to end threat detection, incident response, and automated remediation across AWS and Kubernetes. This project mirrors a production security operations workflow, covering the full attack and defense lifecycle using real tooling, MITRE ATT&CK mapped kill chains, and measurable detection and response outcomes.

## Architecture

![Cloud Security Lab Architecture](./architecture-diagram.svg)

## Project Outcomes

- Deployed 62 Terraform resources across 7 modules, covering threat surfaces, detection, SIEM, and automated remediation
- Executed a full MITRE ATT&CK mapped kill chain: credential compromise to privilege escalation (1,039 to 15,319 permissions) to S3 data exfiltration to lateral movement via STS role assumption
- Detected 100% of runtime attack scenarios (shell injection, credential theft, container escape, crypto miner simulation) using Falco on K3s
- Enforced preventive controls via OPA Gatekeeper, blocking privileged containers, host namespace access, and root execution across all non system namespaces
- Correlated CloudTrail, VPC Flow Logs, and GuardDuty findings in OpenSearch dashboards for real time kill chain visualization
- Scripted the entire kill chain under `attack/` so it runs identically every time, always under the leaked credential rather than an admin identity
- Unit-tested the Gatekeeper admission policies with `gator` against known-good and known-bad pods, gating them in CI before they ever reach a cluster
- Gated CI so defensive modules must scan clean while the intentionally-vulnerable surface is scanned informationally, with secret scanning blocking everywhere

## System Design

### AWS Threat Surface and Detection

The AWS layer consists of intentionally vulnerable infrastructure deployed via Terraform, paired with a full detection and response pipeline.

**Threat Surface Modules:**
The `threat-surface-vpc` module provisions a VPC with a public subnet, permissive security group, and VPC Flow Logs forwarded to CloudWatch. The `threat-surface-ec2` module deploys an instance in the permissive subnet. The `threat-surface-s3` module creates a sensitive data bucket with customer PII staged under a `confidential/` prefix. The `threat-surface-iam` module provisions an overprivileged IAM user with 1,039 permissions and a pivot role with a trust policy allowing the compromised user to assume it.

**Detection Module:**
CloudTrail captures all API activity with logs delivered to both S3 and CloudWatch Logs. A CloudWatch metric filter monitors for IAM configuration changes, triggering an alarm on unauthorized modifications.

**SIEM Module:**
An OpenSearch domain ingests CloudTrail logs and VPC Flow Logs via CloudWatch Logs subscription filters. Five visualizations and a kill chain correlation dashboard provide real time visibility into attacker activity.

**Remediation Module:**
EventBridge rules monitor GuardDuty findings for IAM related threats. A Lambda function (`disable_iam_keys`) automatically disables compromised access keys when triggered. Additional rules monitor for EC2 and security group related findings.

### Kubernetes Runtime Security

The Kubernetes layer runs on a K3s cluster (k3d) with Falco for runtime threat detection and OPA Gatekeeper for policy enforcement.

**Falco:**
Deployed as a DaemonSet with the `modern_ebpf` driver and Falcosidekick for alert forwarding. Four custom detection rules cover shell spawning, sensitive file reads, unauthorized process execution, and container escape via mount, all tagged with MITRE ATT&CK technique IDs.

**OPA Gatekeeper:**
Three constraint templates enforce preventive controls: deny privileged containers (`K8sDenyPrivileged`), deny host namespace access (`K8sDenyHostNamespace`), and deny containers running as root (`K8sDenyRunAsRoot`). System namespaces (`kube-system`, `gatekeeper-system`, `falco`) are excluded.

## LZ Mode

### Problem

The standalone lab proves detections in a throwaway account. That says little about whether an organization's real controls would catch the same attack. LZ mode runs the attacks in the sandbox account of my AWS landing zone and reads every detection from the security account, the delegated admin, so the test is the organization's own GuardDuty, Config, Security Hub, Macie, Inspector, Access Analyzer and service control policies. Each scenario records the seconds from the attack to each detection, so a gap shows up as a number or as `none`.

### Flow

```
sandbox account (attack)  ->  security account (GuardDuty, Config, Security Hub, Macie, Inspector, Access Analyzer)
                          ->  forensics account (Step Functions runbook)
```

Figure 1. Attacks run only in sandbox. Detections are read from the security account, and the forensics runbook starts from `security-findings`. A diagram with the official AWS icons is still to do.

### Results

| Scenario | Detector | Time to detection | Notes |
|---|---|---|---|
| 01 Leaked instance credentials | GuardDuty | 1,319 s | Runbook reports, sandbox has no target role |
| 05 Unencrypted EBS | Service control policy | 6 s | Denied at the API, nothing created |
| 06 Crypto DNS lookup | GuardDuty | 247 s | Runbook reports |
| 07 Open SSH | Config, Security Hub | 138 s, 172 s | Detective only |
| 08 Public bucket and cross-account role | Access Analyzer | none | Bucket was not blocked, role not flagged in 35 minutes |
| 09 Macie fake PII | Macie | 296 s finding, 703 s job done | Never reached Security Hub |
| 10 Vulnerable image in ECR | Inspector, Security Hub | 186 s, 217 s | 20 findings on an Amazon Linux 2 image from January 2021 |

Every resource is tagged `lz-lab=true`, and `verify-gone.sh` fails the run if anything tagged that way is still live in sandbox.

### Decisions

- Attacks use fabricated data only (the SSA sample SSN, the standard Visa test card) and a private sandbox account, so nothing real is ever exposed.
- Credentials are assumed through the organization role and parsed with `read -r`, never printed.
- The image is copied with `crane` straight from public ECR, so no Docker daemon is needed and the push takes under a minute.
- Detections are measured by polling the security account, not by trusting a service's own console, so the numbers include the delay a responder would actually see.
- The lab passes the shared platform-guardrails gate. The decoy access key is the single narrow exception (NET-5 skips a key only when its user is tagged `lz-lab = "true"`), the deliberately open security group is the second (NET-1 skips a group only when it is tagged `lz-lab = "true"`), and the existing Checkov findings on the intentional threat surface sit in a baseline.

### What broke

- The first Inspector run hung for five minutes because sandbox was never an Inspector member, so the enable call was denied while the script kept waiting. Sandbox is now associated from the security account and ECR scanning is on.
- Security Hub `ResourceId` filters accept `EQUALS` or `PREFIX` only, so my `CONTAINS` match never returned anything until I switched to the exact ARN.
- Scenario 08 showed a real gap. No account has S3 Block Public Access, so a public bucket policy succeeded. The root SCP only denies changing a setting that does not exist yet.
- Access Analyzer did not flag a role trusting an AWS-owned external account in 35 minutes, and the Macie finding never appeared in Security Hub in 30 minutes. Neither is explained yet.

### At production scale

One sandbox account and one run at a time is fine for a lab. A production version would run scenarios on a schedule, alert when any time-to-detection regresses past a budget, and send a missing detection to the owning team as a ticket. Public-bucket prevention would be an account-level Block Public Access setting enforced organization-wide, not a detective control. Inspector, Macie and GuardDuty would be enabled automatically for every new account rather than enrolled by hand.

## Kill Chain: MITRE ATT&CK Mapping

| Phase                | Tactic | Technique                          | Action                                        | Result                                             |
| -------------------- | ------ | ---------------------------------- | --------------------------------------------- | -------------------------------------------------- |
| Initial Access       | TA0001 | T1078.004 Valid Accounts: Cloud    | Obtained leaked IAM credentials               | Active access key for compromised user             |
| Discovery            | TA0007 | T1580, T1087.004                   | Enumerated permissions, users, roles via Pacu | 1,039 permissions, 27 roles, pivot role identified |
| Privilege Escalation | TA0004 | T1098.003 Additional Cloud Roles   | Pacu attached AdministratorAccess policy      | Escalated to 15,319 permissions                    |
| Exfiltration         | TA0010 | T1530 Data from Cloud Storage      | Accessed S3 sensitive data bucket             | Exfiltrated customer PII (names, SSNs, emails)     |
| Lateral Movement     | TA0008 | T1550.001 Application Access Token | Assumed pivot role via sts:AssumeRole         | Obtained temporary credentials under new identity  |

Full kill chain documentation with evidence: [docs/kill-chain-documentation.md](docs/kill-chain-documentation.md)

## Runtime Attack Scenarios (Kubernetes)

| Attack                          | Falco Rule Triggered                     | Priority | MITRE Tag                  |
| ------------------------------- | ---------------------------------------- | -------- | -------------------------- |
| Shell spawn in container        | Terminal Shell in Container              | WARNING  | mitre_execution            |
| Read /etc/shadow, /etc/passwd   | Read Sensitive File in Container         | WARNING  | mitre_credential_access    |
| Unauthorized binary execution   | Unauthorized Process in Container        | NOTICE   | mitre_execution            |
| Binary drop via apt/curl        | Drop and execute new binary in container | WARNING  | mitre_execution            |
| Container escape via host mount | Container Escape via Mount               | CRITICAL | mitre_privilege_escalation |
| Reverse shell attempt           | Terminal Shell in Container              | WARNING  | mitre_execution            |
| Service account token theft     | Read Sensitive File in Container         | WARNING  | mitre_credential_access    |

## Gatekeeper Policy Enforcement

| Constraint           | What It Blocks                             | Test Result |
| -------------------- | ------------------------------------------ | ----------- |
| K8sDenyPrivileged    | Containers with `privileged: true`         | Denied      |
| K8sDenyHostNamespace | Pods with hostNetwork, hostPID, or hostIPC | Denied      |
| K8sDenyRunAsRoot     | Containers without `runAsNonRoot: true`    | Denied      |

Compliant pods (non privileged, non root) are admitted normally.

## Automated Security Gates (CI)

Because the threat-surface modules are vulnerable on purpose, the pipeline gates selectively rather than failing on every intentional finding:

| Job                          | Scope                                              | Blocking |
| ---------------------------- | -------------------------------------------------- | -------- |
| gitleaks                     | Whole repo (fake lab PII allowlisted)              | Yes      |
| Checkov (defensive)          | detection, remediation, siem modules (baselined)   | Yes (blocks new findings) |
| Checkov (threat surface)     | Intentionally-vulnerable modules                   | No (informational) |
| gator                        | Gatekeeper admission policies vs. test pods        | Yes      |
| Trivy IaC                    | All Terraform                                       | No (informational) |

This mirrors how a real security team runs guardrails against a codebase that deliberately contains weak configurations. The defensive modules are held to a Checkov baseline (`terraform/modules/.checkov.baseline`) that records the accepted lab-scope findings, so the gate blocks any new misconfiguration introduced beyond that baseline while the known-vulnerable surface is reported without blocking.

## MITRE ATT&CK Coverage

The kill chain and runtime scenarios are captured as an importable ATT&CK Navigator layer: [docs/mitre-navigator-layer.json](docs/mitre-navigator-layer.json). Load it at [mitre-attack.github.io/attack-navigator](https://mitre-attack.github.io/attack-navigator/) to see the ten techniques exercised across the cloud and Kubernetes layers.

## Tech Stack

| Category               | Tools                                                                                       |
| ---------------------- | ------------------------------------------------------------------------------------------- |
| Infrastructure as Code | Terraform (7 modules, 62 resources)                                                         |
| Cloud Provider         | AWS (IAM, EC2, S3, VPC, CloudTrail, GuardDuty, CloudWatch, Lambda, EventBridge, OpenSearch) |
| Kubernetes             | K3s (k3d), Helm                                                                             |
| Runtime Security       | Falco (modern_ebpf driver), Falcosidekick                                                   |
| Policy Enforcement     | OPA Gatekeeper (Rego)                                                                       |
| Offensive Security     | Pacu (AWS exploitation framework), ScoutSuite (cloud security auditing)                     |
| SIEM                   | OpenSearch with CloudTrail and VPC Flow Log ingestion                                       |
| Framework              | MITRE ATT&CK Cloud Matrix                                                                   |

## Project Structure

```
cloud-security-lab/
  Makefile                        one-command deploy / attack / verify / destroy
  attack/                         scripted MITRE ATT&CK kill chain
    00-setup.sh                   initial access (leaked credential)
    01-enumerate.sh               discovery
    02-privesc.sh                 privilege escalation
    03-exfil.sh                   S3 exfiltration
    04-lateral.sh                 lateral movement via AssumeRole
    run-killchain.sh              runs all stages end to end
  docs/
    kill-chain-documentation.md
    mitre-navigator-layer.json    importable ATT&CK Navigator coverage layer
  k8s/
    falco/
      install.sh
      values.yaml
    gatekeeper/
      install.sh
      policies/
        templates/                three ConstraintTemplates
        constraints/              three Constraints
      tests/                      gator suite + known-good/bad pod cases
    attack-scenarios/
      run-runtime-attacks.sh      drives the runtime attacks against Falco
  terraform/
    main.tf
    variables.tf
    outputs.tf
    providers.tf
    backend.tf
    terraform.tfvars
    modules/
      threat-surface-vpc/
      threat-surface-ec2/
      threat-surface-s3/
      threat-surface-iam/
      detection/
      siem/
      remediation/
```

## Deployment

**Prerequisites:** AWS CLI configured, Terraform installed, Helm installed, Docker running (for k3d)

**AWS Infrastructure:**

```bash
cd terraform
terraform init
terraform plan
terraform apply
```

**Kubernetes (Falco and Gatekeeper):**

```bash
# Create local K3s cluster
k3d cluster create cloud-security-lab --agents 1

# Install Falco
cd k8s/falco && bash install.sh

# Install Gatekeeper
cd k8s/gatekeeper && bash install.sh
kubectl apply -f policies/templates/
kubectl apply -f policies/constraints/
```

**Offensive Testing:**

The kill chain is fully scripted under `attack/`, so it runs the same way every time and always executes under the leaked credential rather than your admin identity:

```bash
# Run the full AWS kill chain (initial access -> discovery -> privesc -> exfil -> lateral)
make attack        # or: bash attack/run-killchain.sh

# Watch the blue-team react (alarms + whether the compromised key was auto-disabled)
make verify

# Drive the Kubernetes runtime attacks against Falco
make runtime-attack

# Pacu / ScoutSuite remain available for deeper manual exploration
pip3 install pacu && scout aws --no-browser
```

**Policy tests (no cluster required):**

The Gatekeeper admission policies are unit-tested with `gator` against known-good and known-bad pods, and this gates CI before any policy reaches a cluster:

```bash
make policy-test   # or: gator verify k8s/gatekeeper/tests/
```

## Teardown

```bash
# Kubernetes
k3d cluster delete cloud-security-lab

# AWS
cd terraform && terraform destroy
```
