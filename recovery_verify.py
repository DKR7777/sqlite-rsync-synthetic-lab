"""Only synthetic database validation; emits digests/counts, never contents."""
import hashlib
import json
from pathlib import Path
import sqlite3
import sys

def validate(root,mode):
    assert root.name.startswith('sqlite-rsync-fictif-')
    meta=json.loads((root/'fixture.json').read_text())
    path=root/('source.sqlite' if mode=='source' else 'replica.sqlite')
    c=sqlite3.connect('file:'+str(path)+'?mode=ro',uri=True)
    c.executescript('PRAGMA query_only=ON; PRAGMA cache_size=-1024; PRAGMA mmap_size=0')
    assert c.execute('PRAGMA integrity_check').fetchall()==[('ok',)]
    schema=[(x[0],x[1]) for x in c.execute("SELECT name,sql FROM sqlite_master WHERE type='table' ORDER BY name")]
    assert hashlib.sha256(json.dumps(schema).encode()).hexdigest()==meta['schema_sha256']
    assert c.execute('SELECT generation FROM meta').fetchone()==(4,)
    def blob(i,g):return i.to_bytes(4,'big')+g.to_bytes(4,'big')+bytes([g%251])*3800
    h=hashlib.sha256();count=0
    for i,g,b in c.execute('SELECT id,generation,payload FROM hot ORDER BY id'):
        assert g==4 and b==blob(i,4);h.update(i.to_bytes(4,'big'));h.update(b);count+=1
    assert count==256
    result=dict(mode=mode,integrity='ok',generation=4,hot_rows=count,hot_sha256=h.hexdigest(),schema_sha256=meta['schema_sha256'])
    if True:  # Both source and replica must match every deterministic padding row.
        ph=hashlib.sha256();n=0
        for i,b in c.execute('SELECT id,payload FROM padding ORDER BY id'):
            assert b==blob(i,0);ph.update(i.to_bytes(4,'big'));ph.update(b);n+=1
        assert n==meta['padding_rows'] and ph.hexdigest()==meta['padding_sha256']
        result.update(padding_rows=n,padding_sha256=ph.hexdigest())
    c.close()
    return result


if __name__=="__main__":
    print(json.dumps(validate(Path(sys.argv[1]),sys.argv[2]),sort_keys=True))
