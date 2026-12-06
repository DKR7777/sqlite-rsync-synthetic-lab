/* Temporary synthetic replica only. Flush at most 1 MiB of accumulated writes
 * then advise eviction. Read verification is paced at 8 MiB/s and evicted.
 * No database contents or paths are logged. Never targets a source database. */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <fcntl.h>
#include <unistd.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <errno.h>
#include <sys/types.h>

static unsigned long long written,readbytes,flushes,failures,dirty[1024];
static struct timespec start;
static int target(int fd){
  char link[64],path[4096];const char *base=getenv("SYNTHETIC_REPLICA");
  if(!base || !strstr(base,"/sqlite-rsync-fictif-"))return 0;
  const char *name=strrchr(base,'/');
  if(!name || (strcmp(name,"/replica.sqlite") && strcmp(name,"/partial.sqlite")))return 0;
  snprintf(link,sizeof(link),"/proc/self/fd/%d",fd);
  ssize_t n=readlink(link,path,sizeof(path)-1);if(n<0)return 0;path[n]=0;
  size_t len=strlen(base);
  return strcmp(path,base)==0 || (strncmp(path,base,len)==0 &&
    (!strcmp(path+len,"-wal") || !strcmp(path+len,"-journal")));
}
ssize_t pwrite64(int fd,const void *buf,size_t count,off64_t off){
  static ssize_t (*real_write)(int,const void*,size_t,off64_t);
  if(!real_write)real_write=dlsym(RTLD_NEXT,"pwrite64");
  if(!real_write){errno=EIO;return -1;}
  int yes=target(fd);ssize_t n=real_write(fd,buf,count,off);int saved=errno;
  if(yes && n>0){
    if(fd<0 || fd>=1024)_exit(89);
    written+=n;dirty[fd]+=n;
    if(dirty[fd]>=1024*1024){
      int rc;do{rc=fdatasync(fd);}while(rc && errno==EINTR);
      if(rc || posix_fadvise(fd,0,0,POSIX_FADV_DONTNEED)){failures++;_exit(88);}
      dirty[fd]=0;flushes++;
    }
  }
  errno=saved;return n;
}
ssize_t pwrite(int fd,const void *buf,size_t count,off_t off){return pwrite64(fd,buf,count,off);}
ssize_t pread64(int fd,void *buf,size_t count,off64_t off){
  static ssize_t (*real_read)(int,void*,size_t,off64_t);
  if(!real_read)real_read=dlsym(RTLD_NEXT,"pread64");
  if(!real_read){errno=EIO;return -1;}
  int yes=target(fd);
  if(yes){if(!readbytes)clock_gettime(CLOCK_MONOTONIC,&start);if(posix_fadvise(fd,0,0,POSIX_FADV_RANDOM))_exit(87);}
  ssize_t n=real_read(fd,buf,count,off);int saved=errno;
  if(yes && n>0){
    long page=sysconf(_SC_PAGESIZE);off_t lo=off/page*page,hi=(off+n+page-1)/page*page;
    if(posix_fadvise(fd,lo,hi-lo,POSIX_FADV_DONTNEED))_exit(86);
    readbytes+=n;unsigned long long ns=readbytes*1000000000ULL/(8*1024*1024);
    struct timespec due={start.tv_sec+(time_t)(ns/1000000000ULL),start.tv_nsec+(long)(ns%1000000000ULL)};
    if(due.tv_nsec>=1000000000L){due.tv_sec++;due.tv_nsec-=1000000000L;}
    while(clock_nanosleep(CLOCK_MONOTONIC,TIMER_ABSTIME,&due,0)==EINTR){}
  }
  errno=saved;return n;
}
ssize_t pread(int fd,void *buf,size_t count,off_t off){return pread64(fd,buf,count,off);}
__attribute__((destructor)) static void evidence(void){
  const char *p=getenv("REPLICA_COUNTERS");if(!p || !strstr(p,"/sqlite-rsync-fictif-") || (!written && !readbytes))return;
  int fd=open(p,O_WRONLY|O_CREAT|O_APPEND|O_CLOEXEC,0600);if(fd<0)return;
  dprintf(fd,"{\"written_bytes\":%llu,\"read_bytes\":%llu,\"flushes\":%llu,\"failures\":%llu}\n",written,readbytes,flushes,failures);close(fd);
}
