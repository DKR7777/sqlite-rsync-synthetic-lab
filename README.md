# SQLite rsync synthetic lab

Public, synthetic-only Linux preflight. This repository contains no application,
production database, credential, host address or private dataset.

Run the **Synthetic Linux preflight** workflow manually on its default branch,
or explicitly update `.preflight-request` on `main` to request one preflight.
It uses a standard GitHub-hosted Ubuntu 24.04 x64 runner, with no external action,
checkout, dependency installation, cache, artifact upload or secret. The workflow
token has no permissions. Timeout: three minutes. Pushes trigger only when `.preflight-request` changes.

Required reserves: 15 GiB free disk, initially 4 GiB MemAvailable and subsequently
3 GiB. Global memory PSI full avg10 must remain zero; new swap-outs or OOMs refuse
the preflight. cgroup v2 must expose cpu, memory, io and pids controllers.

If the initial checks pass, a temporary systemd unit runs only `sleep`, with
0.25 CPU, 384 MiB memory, zero swap and 8 MiB/s read/write block I/O limits.
The probe reads the actual cgroup files, checks process membership, samples three
times and stops its own unit. A 45-second unit lifetime is a second stop mechanism.
The supervisor remains outside that unit. No existing unit is stopped or changed.

`PREFLIGHT_PASS_ONLY` means resources and kernel configuration were observed for
this disposable runner. It does NOT prove throttling under load, bounded source
page cache, SQLite consistency, recoverability or suitability of another host.
`PREFLIGHT_REFUSED` preserves the thresholds. No cleanup of runner-installed tools
is used to obtain extra disk space. No SQLite copy is performed by this workflow.

The standard public runner compute is documented as free by GitHub; no paid or
larger runner, persistent artifact or cache is requested:
https://docs.github.com/en/billing/concepts/product-billing/github-actions

Kernel reference: https://docs.kernel.org/admin-guide/cgroup-v2.html
systemd reference: https://www.freedesktop.org/software/systemd/man/latest/systemd.resource-control.html

Rollback: cancel the workflow if necessary. Only its temporary runner is affected;
the runner is discarded by GitHub. All logs contain only generic configuration,
numeric host measurements and verdicts. Do not add real data or credentials.
