# SPDX-License-Identifier: GPL-2.0-or-later
obj-$(CONFIG_KHUSH) += khush_intree.o core/policy.o core/binder.o core/ctl.o
ccflags-y += -I$(src)/core -std=gnu11 -Wno-declaration-after-statement
ccflags-$(CONFIG_KHUSH_DEBUG) += -DKHUSH_DEBUG=1
