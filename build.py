"""Pinned official sources, lab-only patch. Executed only in a bounded Linux unit."""
import difflib
import hashlib
import io
import json
from pathlib import Path
import subprocess
import time
import urllib.request
import zipfile

SOURCE_ID="2026-10-16 14:45:20 555e07ef33f69a0957d24d8e555b702464a131d6f1607f4c3c1e4551e8e6ca76"

def source_id_valid(value):
    return value == SOURCE_ID

DOWNLOADS = [
    ("sqlite-src-3540100.zip", "877c6f4996ce7adb368686bce21638de9e3d91534832ad3d9d119037d1bc22ad",
     {"sqlite-src-3540100/tool/sqlite3_rsync.c":"sqlite3_rsync.official.c"}),
    ("sqlite-amalgamation-3540100.zip", "92281c86e2957f9b9305890f9ac04204caa7b677cc868dc326d942689df28e30",
     {"sqlite-amalgamation-3540100/sqlite3.c":"sqlite3.c", "sqlite-amalgamation-3540100/sqlite3.h":"sqlite3.h"})]


def build(root, code):
    provenance=[]
    for name, digest, entries in DOWNLOADS:
        url="https://www.sqlite.org/2026/"+name
        data=bytearray(); started=time.monotonic()
        with urllib.request.urlopen(url,timeout=30) as resp:
            if resp.url != url: raise RuntimeError("unexpected_download_redirect")
            while True:
                block=resp.read(65536)
                if not block: break
                data.extend(block)
                if len(data)>20*1024**2: raise RuntimeError("download_size")
                time.sleep(max(0,len(data)/(1024**2)-(time.monotonic()-started)))
        if hashlib.sha3_256(data).hexdigest()!=digest: raise RuntimeError("source_integrity")
        provenance.append({"url":url,"bytes":len(data),"sha3_256":digest,"sha256":hashlib.sha256(data).hexdigest()})
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            for member,dest in entries.items(): (root/dest).write_bytes(z.read(member))
    original=(root/"sqlite3_rsync.official.c").read_text()
    if hashlib.sha256(original.encode()).hexdigest()!="03ec9719d4aad4183195fe999275ecfaf95f0c57c0dafa538a5bcfbe5c6c42ab":
        raise RuntimeError("rsync_source_integrity")
    patched=original.replace("sqlite3_open_v2(p->zOrigin, &p->db, SQLITE_OPEN_READWRITE, 0)",
                             "sqlite3_open_v2(p->zOrigin, &p->db, SQLITE_OPEN_READONLY, 0)")
    old='    hashRegister(p->db);\n    runSql(p, "BEGIN");'
    new='''    hashRegister(p->db);
    sqlite3_hard_heap_limit64(96*1024*1024);
    runSql(p, "PRAGMA cache_size=-1024; PRAGMA mmap_size=0; PRAGMA temp_store=MEMORY");
    runSql(p, "BEGIN");'''
    if patched.count(old)!=1: raise RuntimeError("patch_anchor")
    patched=patched.replace(old,new)
    # Test-only rendezvous AFTER the read snapshot exists; no data is logged.
    old='    runSqlReturnUInt(p, &szPg, "PRAGMA page_size");'
    new=old+'''
    if( getenv("SYNTHETIC_SNAPSHOT") && getenv("SYNTHETIC_RELEASE") ){
      FILE *marker=fopen(getenv("SYNTHETIC_SNAPSHOT"),"w");
      if(!marker) exit(93);
      fputs("snapshot",marker); fclose(marker);
      int ticks=0;
      while(access(getenv("SYNTHETIC_RELEASE"),F_OK)!=0 && ++ticks<1000) usleep(10000);
      if(ticks>=1000) exit(94);
    }'''
    if patched.count(old)!=1: raise RuntimeError("snapshot_anchor")
    patched=patched.replace(old,new)
    (root/"sqlite3_rsync.lab.c").write_text(patched)
    (root/"variant.patch").write_text("".join(difflib.unified_diff(original.splitlines(True),patched.splitlines(True),fromfile="sqlite3_rsync.official.c",tofile="sqlite3_rsync.lab.c")))
    commands=[
        ["cc","-O0","-DSQLITE_ENABLE_DBPAGE_VTAB","-DSQLITE_THREADSAFE=0","-DSQLITE_MAX_MMAP_SIZE=0","-c",str(root/"sqlite3.c"),"-o",str(root/"sqlite3.o")],
        ["cc","-O0",str(root/"sqlite3_rsync.lab.c"),str(root/"sqlite3.o"),"-ldl","-lm","-o",str(root/"rsync-lab")],
        ["cc","-O2","-shared","-fPIC",str(code/"cache_shim.c"),"-ldl","-o",str(root/"cache_shim.so")],
        ["cc","-O2","-shared","-fPIC",str(code/"replica_cache.c"),"-ldl","-o",str(root/"replica_cache.so")]]
    for i,cmd in enumerate(commands):
        r=subprocess.run(cmd,capture_output=True,timeout=300)
        if r.returncode: raise RuntimeError("compile_step_"+str(i))
    version=subprocess.run([str(root/"rsync-lab"),"--version"],capture_output=True,text=True,check=True).stdout.strip()
    if not source_id_valid(version): raise RuntimeError("wrong_source_id")
    return {"downloads":provenance,"version":"3.54.1","source_id":version,"variant_sha256":hashlib.sha256(patched.encode()).hexdigest(),
            "binary_sha256":hashlib.sha256((root/"rsync-lab").read_bytes()).hexdigest(),
            "build_options":"O0, SQLITE_ENABLE_DBPAGE_VTAB, THREADSAFE=0, MAX_MMAP_SIZE=0"}
