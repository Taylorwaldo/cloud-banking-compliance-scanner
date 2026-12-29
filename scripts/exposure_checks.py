#!/usr/bin/env python3
"""
Credential and secret exposure checks.

These are the misconfigurations attackers look for first, because automated
tools can find and use them within minutes of gaining any foothold:

  - Stale or unused credentials: old access keys, unused keys and logins,
    root access keys. A leaked old key is often still valid.
  - Admin access attached directly to users: one stolen user credential
    gives full control of the account.
  - Secrets in plain text in places readable with basic read access:
    Lambda and CodeBuild environment variables, ECS task definitions, EC2
    user data, CloudFormation outputs, Lambda code.

Every check below is an existing Prowler check. This module is the single
list of them: the scanner's "exposure" option runs them, and the summary
script scores them and turns failures into remediation steps.

    python3 scripts/exposure_checks.py --list    # print check IDs, one per line
"""

import sys

# Exposure group -> what failure means and what to do about it
EXPOSURE_GROUPS = {
    'stale_credentials': {
        'label': 'Stale or unused credentials',
        'action': ('Delete root access keys; rotate IAM access keys older than 90 days; '
                   'deactivate access keys and console logins unused for 45+ days'),
        'timeline_critical': 'Within 24 hours',
        'timeline': 'Within 7 days',
    },
    'direct_admin': {
        'label': 'Admin or other policies attached directly to users',
        'action': ('Remove AdministratorAccess from IAM users; grant permissions through '
                   'groups or roles (with MFA for admin roles) instead of directly to users'),
        'timeline_critical': 'Within 24 hours',
        'timeline': 'Within 30 days',
    },
    'exposed_secrets': {
        'label': 'Secrets exposed in plain text',
        'action': ('Rotate every exposed secret, then move secrets into AWS Secrets Manager '
                   'or SSM Parameter Store (SecureString) and reference them at runtime'),
        'timeline_critical': 'Within 24 hours',
        'timeline': 'Within 7 days',
    },
}

# Prowler check ID -> exposure group
EXPOSURE_CHECKS = {
    # Stale or unused credentials
    'iam_rotate_access_key_90_days': 'stale_credentials',
    'iam_user_accesskey_unused': 'stale_credentials',
    'iam_user_console_access_unused': 'stale_credentials',
    'iam_no_root_access_key': 'stale_credentials',
    # Admin or other policies attached directly to users
    'iam_user_administrator_access_policy': 'direct_admin',
    'iam_policy_attached_only_to_group_or_roles': 'direct_admin',
    # Secrets exposed in plain text
    'awslambda_function_no_secrets_in_variables': 'exposed_secrets',
    'awslambda_function_no_secrets_in_code': 'exposed_secrets',
    'ecs_task_definitions_no_environment_secrets': 'exposed_secrets',
    'ec2_instance_secrets_user_data': 'exposed_secrets',
    'cloudformation_stack_outputs_find_secrets': 'exposed_secrets',
    'codebuild_project_no_secrets_in_variables': 'exposed_secrets',
}


def exposure_group(check_id):
    """Return the exposure group key for a check, or None if it is not an exposure check."""
    return EXPOSURE_CHECKS.get(check_id)


if __name__ == '__main__':
    if sys.argv[1:] == ['--list']:
        print('\n'.join(EXPOSURE_CHECKS))
        sys.exit(0)
    print(__doc__)
    sys.exit(0 if not sys.argv[1:] else 2)
