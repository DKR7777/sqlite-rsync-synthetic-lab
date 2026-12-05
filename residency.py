"""mincore snapshots without accessing mapped bytes. Linux lab only."""
import ctypes
import os
from pathlib import Path


def resident(path):
    path=Path(path)
    if not path.exists(): return 0
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW)
    try:
        size=os.fstat(fd).st_size
        if not size: return 0
        if size>128*1024**2: raise RuntimeError("oversized_fixture")
        libc=ctypes.CDLL(None,use_errno=True)
        libc.mmap.restype=ctypes.c_void_p
        libc.mmap.argtypes=[ctypes.c_void_p,ctypes.c_size_t,ctypes.c_int,ctypes.c_int,ctypes.c_int,ctypes.c_long]
        libc.mincore.argtypes=[ctypes.c_void_p,ctypes.c_size_t,ctypes.c_void_p]
        libc.munmap.argtypes=[ctypes.c_void_p,ctypes.c_size_t]
        addr=libc.mmap(None,size,0,1,fd,0)  # PROT_NONE, MAP_SHARED, no MAP_POPULATE
        if addr==ctypes.c_void_p(-1).value: raise RuntimeError("mmap_failed")
        try:
            pages=(size+4095)//4096
            vec=(ctypes.c_ubyte*pages)()
            if libc.mincore(addr,size,vec)!=0: raise RuntimeError("mincore_failed")
            return sum(x&1 for x in vec)*4096
        finally: libc.munmap(addr,size)
    finally: os.close(fd)


def evict(path):
    # Fictitious fixtures owned by this lab only. Never global drop_caches.
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW)
    try:
        os.fsync(fd)
        os.posix_fadvise(fd,0,0,os.POSIX_FADV_DONTNEED)
    finally: os.close(fd)
