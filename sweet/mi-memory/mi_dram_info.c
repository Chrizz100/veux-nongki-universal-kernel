// SPDX-License-Identifier: GPL-2.0-only
/*
 * mi_dram_info.c - exposes basic DRAM size info via sysfs.
 *
 * Ported from the Xiaomi sm6150 vendor tree (riarumoda/android_kernel_xiaomi_sm6150,
 * lineage-24.0). The sweet-r-oss release shipped mem_interface.c/mi_ufs_info.c but not
 * this file or the sysfs wiring; only the active (non-#if 0) code path is kept, since the
 * disabled SMEM-based ddr-vendor lookup depends on APIs not present in this tree.
 */
#include <linux/string.h>
#include <linux/device.h>
#include "mi_memory_sysfs.h"
#include "mem_interface.h"

/* memblock_mem_size_in_gb() (mem_interface.c) gives the raw GB count; bin it
 * to the nearest standard DDR density, matching the vendor reference. */
u8 get_ddr_size(void)
{
	u8 ddr_size_in_GB = memblock_mem_size_in_gb();

	if (ddr_size_in_GB > 16 && ddr_size_in_GB <= 18)
		ddr_size_in_GB = 18;
	else if (ddr_size_in_GB > 12)
		ddr_size_in_GB = 16;
	else if (ddr_size_in_GB > 10)
		ddr_size_in_GB = 12;
	else if (ddr_size_in_GB > 8)
		ddr_size_in_GB = 10;
	else if (ddr_size_in_GB > 6)
		ddr_size_in_GB = 8;
	else if (ddr_size_in_GB > 4)
		ddr_size_in_GB = 6;
	else if (ddr_size_in_GB > 3)
		ddr_size_in_GB = 4;
	else if (ddr_size_in_GB > 2)
		ddr_size_in_GB = 3;
	else if (ddr_size_in_GB > 1)
		ddr_size_in_GB = 2;
	else
		ddr_size_in_GB = 0;

	return ddr_size_in_GB;
}

static ssize_t ddr_size_show(struct device *dev, struct device_attribute *attr, char *buf)
{
	return snprintf(buf, PAGE_SIZE, "%d\n", get_ddr_size());
}

static DEVICE_ATTR_RO(ddr_size);

static struct attribute *dram_sysfs[] = {
	&dev_attr_ddr_size.attr,
	NULL,
};

const struct attribute_group dram_sysfs_group = {
	.name = "ddr",
	.attrs = dram_sysfs,
};
