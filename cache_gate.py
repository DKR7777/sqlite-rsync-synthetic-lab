"""Pure fail-closed cache guard; no I/O."""
BOUND=16*1024**2

def cache_reasons(main,wal):
    if any(type(x) is not int or x<0 for x in (main,wal)):
        return ["invalid_cache_measurement"]
    return ["source_residence_over_16MiB"] if main+wal>BOUND else []
