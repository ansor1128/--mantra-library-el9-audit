# MANTRA LIBRARY — EL9 Runtime Audit Harness

This public repository contains only isolated, non-secret runtime probes for MANTRA LIBRARY T-01c.4 preparation.

## Scope
- Identify the AlmaLinux 9 runner image, kernel, architecture, and package versions.
- Record the installed Ruby version and inspect Fiddle APIs.
- Probe Ruby Fiddle native errno behavior using a temporary local C shared library.
- Probe whether Fiddle::Function#call still works when the last-error accessors are unavailable.
- Create disposable ACL fixtures inside the ephemeral runner and read their POSIX ACL xattrs through Perl Linux x86_64 syscalls.
- Validate ACL xattr headers, entry alignment, tags, ID sentinels, ordering, duplicates, and the ENODATA case.

## Safety
- Workflow is manual only (workflow_dispatch); no push, pull-request, schedule, or deployment trigger.
- It uses no repository secrets, credentials, application source, database data, or RumahWeb access.
- Temporary C and ACL fixtures are created only inside the disposable GitHub-hosted runner.
- setfacl is used only to create disposable test fixtures; no existing user files, hosting paths, or production ACLs are read or modified.
- No SSH, cPanel, production database, deployment, DNS, SSL, or Cron commands are present.
- Results are diagnostic evidence from the GitHub-hosted container. They do not establish that RumahWeb's restricted account namespace/runtime is identical.

## Run
Open Actions → EL9 runtime audit (manual) → Run workflow.

Artifacts are retained for 14 days and contain diagnostic output plus SHA-256 checksums.
