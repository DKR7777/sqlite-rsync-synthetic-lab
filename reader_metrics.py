"""Synthetic reader statistics and unchanged absolute latency guard."""
import math

def describe(values,seconds):
    v=sorted(values)
    def percentile(p): return v[max(0,math.ceil(p*len(v))-1)] if v else None
    return {"queries":len(v),"seconds":seconds,"queries_per_second":len(v)/seconds if seconds>0 else 0,
            "p50_ms":percentile(.5),"p95_ms":percentile(.95),"p99_ms":percentile(.99),"max_ms":v[-1] if v else None}

def reader_reasons(errors,slow_consecutive,heartbeat_age,queries,required=False):
    if any(type(x) is not int or x<0 for x in (errors,slow_consecutive,queries)):
        return ["invalid_reader_observation"]
    if type(heartbeat_age) not in (int,float) or not math.isfinite(heartbeat_age) or heartbeat_age<0:
        return ["invalid_reader_heartbeat"]
    reasons=[]
    if errors: reasons.append("concurrent_reader_error")
    if slow_consecutive>=2: reasons.append("concurrent_reader_two_slow_queries")
    if heartbeat_age>3: reasons.append("concurrent_reader_progress_lost")
    if required and queries<100: reasons.append("insufficient_reader_queries")
    return reasons
