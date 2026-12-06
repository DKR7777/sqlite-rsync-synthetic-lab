"""Bounded synthetic-only handoff. No directory archive, credentials or arbitrary paths."""
import gzip
import hashlib
import json
import os
from pathlib import Path
import time

MIB=1024**2
RATE=8*MIB
MAX_FILE=2*1024**3
MAX_COMPRESSED=32*MIB


def canonical(value):
    return (json.dumps(value,sort_keys=True,separators=(',',':'))+'\n').encode()


def require_root(root):
    assert root.name.startswith('sqlite-rsync-fictif-'),'synthetic_root_required'


def pace(total,started):
    time.sleep(max(0,total/RATE-(time.monotonic()-started)))


def digest_file(path):
    h=hashlib.sha256();total=0;started=time.monotonic()
    with path.open('rb') as f:
        while block:=f.read(64*1024):
            h.update(block);total+=len(block);pace(total,started)
    return h.hexdigest()


def compress_one(src,dest):
    assert src.is_file() and not src.is_symlink(),'plain_synthetic_file_required'
    before=src.stat();assert 0<before.st_size<=MAX_FILE,'file_size'
    h=hashlib.sha256();total=0;started=time.monotonic()
    with src.open('rb',buffering=0) as f, dest.open('xb') as raw:
        os.posix_fadvise(f.fileno(),0,0,os.POSIX_FADV_RANDOM)
        with gzip.GzipFile(filename='',mode='wb',fileobj=raw,compresslevel=1,mtime=0) as gz:
            while block:=f.read(MIB):
                h.update(block);gz.write(block);total+=len(block)
                # Whole-inode advice avoids partial folio/range eviction being
                # ignored. Only this allowlisted, immutable fictitious file.
                os.posix_fadvise(f.fileno(),0,0,os.POSIX_FADV_DONTNEED)
                assert raw.tell()<=MAX_COMPRESSED,'compressed_size'
                pace(total,started)
        raw.flush();os.fsync(raw.fileno())
    after=src.stat()
    assert (before.st_size,before.st_mtime_ns,before.st_ctime_ns)==(after.st_size,after.st_mtime_ns,after.st_ctime_ns),'export_changed_file'
    assert total==before.st_size and dest.stat().st_size<=MAX_COMPRESSED,'export_size'
    return dict(name=src.name,bytes=total,sha256=h.hexdigest(),compressed_bytes=dest.stat().st_size,compressed_sha256=digest_file(dest))


def pack(root,kind,case,context):
    require_root(root);assert kind in ('source','replica') and case in ('copy','stop')
    assert not (case=='stop' and kind=='replica'),'partial_export_forbidden'
    base=kind+'.sqlite';names=[base]
    if (root/(base+'-wal')).exists() and (root/(base+'-wal')).stat().st_size:
        assert (root/(base+'-wal')).stat().st_size<=64*MIB,'wal_size'
        names.append(base+'-wal')
    assert not (root/(base+'-journal')).exists(),'unexpected_journal'
    if kind=='source':assert names==[base,base+'-wal'],'representative_wal_required'
    folder=root/('export_'+kind);folder.mkdir()
    entries=[compress_one(root/n,folder/(n+'.gz')) for n in names]
    fixture=json.loads((root/'fixture.json').read_text())
    record=dict(schema=1,scope='fully-synthetic-only',kind=kind,case=case,context=context,files=entries,fixture=fixture)
    data=canonical(record);assert len(data)<64*1024
    (folder/'manifest.json').write_bytes(data)
    return dict(manifest_sha256=hashlib.sha256(data).hexdigest(),kind=kind,files=entries,compressed_total_bytes=sum(x['compressed_bytes'] for x in entries))


def unpack(root,inbox,expected,kind,context):
    require_root(root);assert kind in ('source','replica')
    p=inbox/'manifest.json';assert not p.is_symlink() and p.stat().st_size<64*1024,'manifest_size'
    data=p.read_bytes();assert hashlib.sha256(data).hexdigest()==expected,'manifest_digest'
    record=json.loads(data)
    assert record['schema']==1 and record['scope']=='fully-synthetic-only','synthetic_scope'
    assert record['kind']==kind and record['context']==context,'handoff_context'
    assert record['case'] in ('copy','stop') and not (kind=='replica' and record['case']=='stop'),'handoff_case'
    base=kind+'.sqlite';names=[x['name'] for x in record['files']]
    assert names in ([base],[base,base+'-wal']),'handoff_names'
    if kind=='source':assert names==[base,base+'-wal'],'source_wal_required'
    assert {p.name for p in inbox.iterdir()}=={'manifest.json',*[n+'.gz' for n in names]},'extra_handoff_file'
    for item in record['files']:
        n=item['name'];src=inbox/(n+'.gz');dest=root/n
        assert src.is_file() and not src.is_symlink(),'plain_compressed_file'
        assert 0<item['compressed_bytes']<=MAX_COMPRESSED and src.stat().st_size==item['compressed_bytes'],'compressed_size'
        assert digest_file(src)==item['compressed_sha256'],'compressed_digest'
        assert 0<item['bytes']<=(64*MIB if n.endswith('-wal') else MAX_FILE),'uncompressed_size'
        total=0;h=hashlib.sha256();started=time.monotonic()
        with gzip.open(src,'rb') as gz,dest.open('xb',buffering=0) as out:
            while block:=gz.read(MIB):
                total+=len(block);assert total<=item['bytes'],'decompression_size'
                out.write(block);h.update(block);os.fsync(out.fileno())
                os.posix_fadvise(out.fileno(),0,0,os.POSIX_FADV_DONTNEED)
                pace(total,started)
        assert total==item['bytes'] and h.hexdigest()==item['sha256'],'uncompressed_digest'
    fixture=record['fixture']
    assert fixture['final_generation']==4 and fixture['wal_commits']==32,'fixture_generation'
    (root/'fixture.json').write_bytes(canonical(fixture))
    (root/'validation-metadata.json').write_bytes(canonical({n:{k:getattr((root/n).stat(),k) for k in ('st_size','st_mtime_ns','st_ctime_ns')} for n in names}))
    return dict(manifest_sha256=expected,context=context,kind=kind,case=record['case'],verified_files=record['files'])
