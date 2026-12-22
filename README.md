# MANTRA LIBRARY — EL9 Runtime Audit Harness

This repository contains only isolated, non-secret runtime probes for the MANTRA LIBRARY T-01c.4 preparation work.

## Scope
- Confirm the runner OS and architecture.
- Probe Ruby MRI 3.0.7 Fiddle API availability and native errno capture behavior.
- Probe Perl POSIX ACL/xattr read APIs where available.
- Record tool and library availability without modifying ACLs, ownership, permissions, hosting, or application data.

## Safety
- Manual workflow only (`workflow_dispatch`).
- No repository secrets, credentials, application source, database data, or RumahWeb access.
- The harness creates and removes only temporary files inside the GitHub Actions runner workspace.
- It does not call `setfacl`, `setfattr`, SSH, cPanel, or deployment commands.
- Results are diagnostic evidence from the GitHub-hosted environment, not proof that RumahWeb's restricted account environment is identical.

## Run
Open **Actions → EL9 runtime audit (manual) → Run workflow**.

The workflow is not configured for push, pull request, schedule, or deployment events.
