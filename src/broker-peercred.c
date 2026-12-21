/* peercred helper: print the peer pid, uid, gid of the Unix socket inherited as fd 3.
 * Stand-alone executable (like src/set-nondumpable.c): no Node native addon, no npm package, no privilege.
 * The Broker passes the ACCEPTED connection's fd as fd 3; on Linux getsockopt(SO_PEERCRED) and on macOS
 * getpeereid() + getsockopt(SOL_LOCAL, LOCAL_PEERPID) return the peer's kernel-captured credentials
 * (race-free, not spoofable short of root/CAP_SETUID).
 * Output: "<pid> <uid> <gid>\n"; exit 0 on success, non-zero otherwise. */
#ifdef __APPLE__
#include <stdio.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/ucred.h>
#include <unistd.h>
#ifndef SOL_LOCAL
#define SOL_LOCAL 0
#endif
int main(void){
  uid_t euid = 0;
  gid_t egid = 0;
  pid_t pid = 0;
  socklen_t len = (socklen_t)sizeof(pid);
  if(getpeereid(3, &euid, &egid) != 0) return 2;
  if(getsockopt(3, SOL_LOCAL, LOCAL_PEERPID, &pid, &len) != 0 || len != (socklen_t)sizeof(pid)) return 3;
  printf("%ld %lu %lu\n", (long)pid, (unsigned long)euid, (unsigned long)egid);
  return 0;
}
#else
#define _GNU_SOURCE
#include <stdio.h>
#include <sys/socket.h>
int main(void){
  struct ucred cr; socklen_t len=sizeof(cr);
  if(getsockopt(3,SOL_SOCKET,SO_PEERCRED,&cr,&len)!=0)return 2;
  if(len!=sizeof(cr))return 3;
  printf("%d %d %d\n",(int)cr.pid,(int)cr.uid,(int)cr.gid);
  return 0;
}
#endif
