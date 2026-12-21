/* Constructor + exported symbols.
 * On Linux: loaded into the Broker process (LD_PRELOAD or explicit load) so RLIMIT_CORE=0 and
 * PR_SET_DUMPABLE=0 are set in THIS process.
 * On macOS (light profile): compiled as a dylib setting RLIMIT_CORE=0 (PR_SET_DUMPABLE is Linux-only). */
#ifdef __APPLE__
#include <sys/resource.h>
int set_nocore(void){struct rlimit z={0,0};return setrlimit(RLIMIT_CORE,&z);}
int set_nondumpable(void){return set_nocore();}
__attribute__((constructor)) static void init(void){set_nocore();}
#else
#define _GNU_SOURCE
#include <sys/prctl.h>
#include <sys/resource.h>
#ifndef PR_SET_DUMPABLE
#define PR_SET_DUMPABLE 4
#endif
int set_nondumpable(void){return prctl(PR_SET_DUMPABLE, 0, 0, 0, 0);}
/* also no core file at all (soft and hard RLIMIT_CORE 0), set before PR_SET_DUMPABLE */
int set_nocore(void){struct rlimit z={0,0};return setrlimit(RLIMIT_CORE,&z);}
__attribute__((constructor)) static void init(void){set_nocore();set_nondumpable();}
#endif
