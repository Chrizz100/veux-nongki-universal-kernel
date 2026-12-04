#ifndef __MV_H__
#define __MV_H__

#define MV_NAME					"mv"

struct mv_ufs {
	u16 vendor_id;
	u64 density;
	char product_name[16];
	char product_revision[4];
};

int add_proc_mv_node(void);
int remove_proc_mv_node(void);

#endif
