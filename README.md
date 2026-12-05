# SQLite rsync synthetic lab

This public repository is a synthetic-only test laboratory. Never add real
databases, applications, credentials, production hosts or private datasets.

The standard GitHub-hosted Ubuntu 24.04 runner is used with no paid runner,
cache or artifact upload. The workflow token has no permissions. Public source
fetches use no credentials. Jobs run only manually or by an explicit request
marker on main: `.preflight-request` or `.qualification-request`.

## Preflight

Require >=15 GiB free disk, >=4 GiB MemAvailable initially, >=3 GiB during work,
memory PSI full avg10 equal to zero and cgroup v2 cpu/memory/io/pids controllers.
Read back actual cgroup limits and process membership; stop the temporary probe.

## Small synthetic cache and WAL qualification

Every job repeats the preflight. A supervisor outside the worker cgroup measures
memory/PSI, CPU, block and source cache, WAL size and a loopback synthetic health
witness. Both build and test units have 0.25 CPU, 384 MiB, zero swap, 8 MiB/s block
read/write limits, 16 tasks, a 128 MiB per-file limit and a 900-second lifetime.
A three-second lease watchdog stops the worker if supervision disappears.
Abort on positive memory full avg10 (host or worker), OOM/swap, memory/disk reserve
loss, WAL >64 MiB, source+WAL residence >16 MiB during copying, CPU >80% for >15s,
non-200 witness or two witness latencies >250ms. No production service is probed.

`build.py` downloads official SQLite 3.54.1 source archives over verified HTTPS,
at 1 MiB/s, and verifies pinned published SHA3-256 hashes. It builds a separate
**lab variant**, never presented as the unmodified official utility:

- origin READONLY, pager 1 MiB, source mmap off, temporary data in memory;
- process SQLite heap limit 96 MiB on the origin;
- optional test-only rendezvous after the read snapshot opens;
- `cache_shim.c` intercepts source/WAL pread, advises RANDOM/DONTNEED and paces
  logical reads to 8 MiB/s. It refuses intercepted writes to these two files.

Advice is NOT a hard bound and affects shared inode cache. It is allowed here
only for the fresh synthetic fixtures. A separate observer uses PROT_NONE mmap
and mincore without touching mapped data; warm/cold calibration must pass.
Residence is sampled, not a mathematical guarantee against inter-sample peaks.

The fixture has about 34 MiB of main database (larger than the 16 MiB cache bound)
and initially >4 MiB WAL. Tests cover initial/incremental/unchanged copies, two
writer commits while a source snapshot is open, catch-up, missing/malformed
origins and interruption of a read snapshot before transfer. Check integrity,
schema and hashes of every synthetic row; a replica must contain one complete
generation. The qualification unit has a private network namespace, no SSH and
no service connectors. Main and WAL physical hashes are compared without a
concurrent writer. SHM lock/index changes are not claimed absent.

`LAB_VARIANT_QUALIFIED_ON_SMALL_FIXTURE` is restricted to this variant, fixture,
kernel, filesystem and measured window. It does not qualify production backup,
large databases, SSH transport, mid-write interruption or an unmodified binary.
Refusal stops the lab units. The synthetic directory is then removed. No global
cache eviction, source service change or automatically promoted replica.

Run local guard tests with `python3 -B -m unittest -v test_preflight.py`.
Linux workload code must run only inside the supervised GitHub laboratory.

References:
- https://www.sqlite.org/rsync.html
- https://www.sqlite.org/download.html
- https://www.sqlite.org/wal.html
- https://docs.kernel.org/admin-guide/cgroup-v2.html
- https://man7.org/linux/man-pages/man2/mincore.2.html
- https://man7.org/linux/man-pages/man2/posix_fadvise.2.html
- https://docs.github.com/en/actions/reference/runners/github-hosted-runners
