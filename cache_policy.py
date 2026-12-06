"""Explicit revised source+WAL budget for synthetic opening/transfer only.

64 MiB = ceil(32.314 MiB measured WAL + 16 MiB main working allowance
             + transient margin to a fixed power-of-two budget).
It is a sampled page-residency guard, not a Linux hard cache limit.
384 MiB cgroup memory, 3 GiB host reserve, PSI and all other guards unchanged.
"""
BOUND=64*1024**2
LEGACY_BOUND=16*1024**2

def cache_reasons(main,wal):
    if any(type(x) is not int or x<0 for x in (main,wal)):
        return ['invalid_cache_measurement']
    return ['source_residence_over_64MiB'] if main+wal>BOUND else []

def monitor_source(mode):
    return mode in {'handoff_probe','fixture','fixture_open','opening','copy','stop','verify_copy','verify_stop'} or mode.startswith(('export_', 'import_', 'verify_'))
