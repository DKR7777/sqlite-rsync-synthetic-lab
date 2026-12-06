/* Synthetic-only read counter. No eviction, throttling or content logging. */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <unistd.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <stdatomic.h>
#include <errno.h>

static _Atomic uint64_t counts[4]; /* main calls/bytes, WAL calls/bytes */
static int target(int fd){
  char link[64],path[4096]; const char *src=getenv("SYNTHETIC_SOURCE");
  if(!src || !strstr(src,"/sqlite-rsync-fictif-") || !strstr(src,"/source.sqlite"))return -1;
  snprintf(link,sizeof(link),"/proc/self/fd/%d",fd);
  ssize_t n=readlink(link,path,sizeof(path)-1);if(n<0)return -1;path[n]=0;
  if(strcmp(path,src)==0)return 0;
  size_t len=strlen(src);
  return strncmp(path,src,len)==0 && strcmp(path+len,"-wal")==0 ? 2 : -1;
}
ssize_t pread64(int fd,void *buf,size_t count,off64_t offset){
  static ssize_t (*real_pread)(int,void*,size_t,off64_t);
  if(!real_pread)real_pread=dlsym(RTLD_NEXT,"pread64");
  if(!real_pread){errno=EIO;return -1;}
  int kind=target(fd);ssize_t n=real_pread(fd,buf,count,offset);int saved=errno;
  if(kind>=0 && n>0){atomic_fetch_add(&counts[kind],1);atomic_fetch_add(&counts[kind+1],n);}
  errno=saved;return n;
}
ssize_t pread(int fd,void *buf,size_t count,off_t offset){return pread64(fd,buf,count,offset);}
void opening_snapshot(uint64_t *out){for(int i=0;i<4;i++)out[i]=atomic_load(&counts[i]);}
