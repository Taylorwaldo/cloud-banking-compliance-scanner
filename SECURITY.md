# Security Design

This scanner reads security configuration from an AWS account. It is built so
that it never needs, stores or commits long-lived credentials.

## Principles

- **Read-only access.** The scan role has only the AWS managed `SecurityAudit`
  and `ViewOnlyAccess` policies. It cannot create, change or delete anything.
- **No stored keys.** GitHub Actions authenticates with OIDC and receives
  temporary credentials that expire within 1 hour.
- **Scoped trust.** Only workflow runs from this repository's `main` branch can
  assume the role.
- **No sensitive output in git or CI artifacts.** Raw Prowler output (account
  IDs, ARNs, resource names) is git-ignored and never uploaded. CI uploads only
  the executive summary.
- **Secret scanning on every push.** The `Secret Scan` workflow runs gitleaks
  across the full git history and fails the build if it finds a secret.

## How CI authenticates (OIDC)

1. The workflow requests a signed OIDC token from GitHub
   (`permissions: id-token: write`).
2. `aws-actions/configure-aws-credentials` sends it to AWS STS
   (`AssumeRoleWithWebIdentity`).
3. AWS checks the token's signature, audience (`sts.amazonaws.com`) and subject
   (`repo:<owner>/<repo>:ref:refs/heads/main`) against the role's trust policy.
4. STS returns temporary credentials for the read-only role.

## One-time AWS setup

1. Deploy the role (in the AWS console under CloudFormation, or with the CLI):

   ```bash
   aws cloudformation deploy \
     --template-file infra/github-oidc-role.yaml \
     --stack-name github-compliance-scanner-oidc \
     --capabilities CAPABILITY_NAMED_IAM
   ```

   If the account already has the GitHub OIDC provider, add
   `--parameter-overrides CreateOIDCProvider=false`.

2. Copy the `RoleArn` output:

   ```bash
   aws cloudformation describe-stacks \
     --stack-name github-compliance-scanner-oidc \
     --query "Stacks[0].Outputs[?OutputKey=='RoleArn'].OutputValue" --output text
   ```

3. In GitHub: Settings > Secrets and variables > Actions > Variables, add
   `AWS_ROLE_ARN` with that value.

4. Run the workflow from the Actions tab (Banking Compliance Scan > Run workflow).

## Running locally

Use temporary credentials, not access keys saved with `aws configure`:
`aws sso login` (IAM Identity Center) or a role assumed with
`aws sts assume-role`. Give the identity the same two read-only policies.

## Also recommended (GitHub settings)

Turn on GitHub secret scanning and push protection
(Settings > Code security). They are free for public repositories and block a
known secret format before it reaches GitHub.

## Reporting a vulnerability

Please open a private security advisory on this repository instead of a
public issue.
