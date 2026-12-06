/* Lab-only Linux preload: advise eviction of reads of two synthetic files.
 * Advice is NOT a hard bound. The current recovery observer refuses source+WAL >64 MiB.
 * Do not use against a production database shared with another service. */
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

static unsigned long long bytes_read, calls, advice_failures;
static struct timespec start;
static int target(int fd){
  char link[64], path[4096];
  const char *src=getenv("SYNTHETIC_SOURCE");
  if(!src || !strstr(src,"/sqlite-rsync-fictif-") || !strstr(src,"/source.sqlite")) return 0;
  snprintf(link,sizeof(link),"/proc/self/fd/%d",fd);
  ssize_t n=readlink(link,path,sizeof(path)-1);
  if(n<0) return 0;
  path[n]=0;
  size_t len=strlen(src);
  return strcmp(path,src)==0 || (strncmp(path,src,len)==0 && strcmp(path+len,"-wal")==0);
}
ssize_t pread64(int fd, void *buf, size_t count, off64_t offset){
  static ssize_t (*real_pread)(int,void*,size_t,off64_t);
  if(!real_pread) real_pread=dlsym(RTLD_NEXT,"pread64");
  if(!real_pread){ errno=EIO; return -1; }
  int yes=target(fd);
  if(yes){
    if(!calls) clock_gettime(CLOCK_MONOTONIC,&start);
    if(posix_fadvise(fd,0,0,POSIX_FADV_RANDOM)) advice_failures++;
  }
  ssize_t n=real_pread(fd,buf,count,offset);
  int saved=errno;
  if(yes && n>0){
    long page=sysconf(_SC_PAGESIZE);
    off_t lo=(offset/page)*page, hi=((offset+n+page-1)/page)*page;
    calls++; bytes_read+=(unsigned long long)n;
    if(posix_fadvise(fd,lo,hi-lo,POSIX_FADV_DONTNEED)) advice_failures++;
    /* Also cap logical source reads (cached reads escape block io.max). */
    unsigned long long ns=bytes_read*1000000000ULL/(8*1024*1024);
    struct timespec due={start.tv_sec+(time_t)(ns/1000000000ULL),start.tv_nsec+(long)(ns%1000000000ULL)};
    if(due.tv_nsec>=1000000000L){due.tv_sec++;due.tv_nsec-=1000000000L;}
    while(clock_nanosleep(CLOCK_MONOTONIC,TIMER_ABSTIME,&due,0)==EINTR){}
  }
  errno=saved;
  return n;
}
ssize_t pread(int fd, void *buf, size_t count, off_t off){return pread64(fd,buf,count,off);}
ssize_t pwrite64(int fd,const void *buf,size_t count,off64_t off){
  static ssize_t (*real_write)(int,const void*,size_t,off64_t);
  if(target(fd)) _exit(92);
  if(!real_write) real_write=dlsym(RTLD_NEXT,"pwrite64");
  if(!real_write){errno=EIO;return -1;}
  return real_write(fd,buf,count,off);
}
ssize_t pwrite(int fd,const void *buf,size_t count,off_t off){return pwrite64(fd,buf,count,off);}
__attribute__((destructor)) static void evidence(void){
  const char *p=getenv("SYNTHETIC_COUNTERS");
  if(!calls || !p || !strstr(p,"/sqlite-rsync-fictif-")) return;
  int fd=open(p,O_WRONLY|O_CREAT|O_APPEND|O_CLOEXEC,0600);
  if(fd<0) return;
  dprintf(fd,"{\"read_calls\":%llu,\"read_bytes\":%llu,\"advice_errors\":%llu}\n",calls,bytes_read,advice_failures);
  close(fd);
}
