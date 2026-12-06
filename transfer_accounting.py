"""Counters prove active instrumentation, never whole-file completeness."""
def check(source,replica):
    assert sum(x['read_bytes'] for x in source)>0 and sum(x['read_calls'] for x in source)>0,'source_instrumentation_missing'
    assert all(x['advice_errors']==0 for x in source),'source_eviction_errors'
    assert sum(x['written_bytes'] for x in replica)>0,'replica_instrumentation_missing'
    assert sum(x['flushes'] for x in replica)>0 and all(x['failures']==0 for x in replica),'replica_cache_control'
