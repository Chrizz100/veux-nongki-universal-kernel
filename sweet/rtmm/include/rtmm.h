#ifndef __RTMM_H__
#define __RTMM_H__

#include <linux/types.h>

extern bool rtmm_reclaim(const char *name);
extern int rtmm_reclaim_swappiness(void);
extern unsigned long reclaim_global(unsigned long nr_to_reclaim);

#endif
