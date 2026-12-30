#!/bin/busybox sh
# First process of the test system. Every line starting with VEUXTEST is read by veux_emulator_boot.py.
B=/bin/busybox
$B mount -t proc proc /proc; $B mount -t sysfs sys /sys; $B mount -t tmpfs t /tmp
say() { echo "<5>VEUXTEST $*" > /dev/kmsg; }
t() { n=$1; shift; if "$@" >/tmp/o 2>&1; then say "PASS $n"; else say "FAIL $n: $($B tail -c 120 /tmp/o | $B tr '\n' ' ')"; fi; }
say "START $($B uname -r)"
fork() { i=0; while [ $i -lt 200 ]; do $B true || return 1; i=$((i+1)); done; }
mem() { $B dd if=/dev/urandom of=/tmp/a bs=1M count=32 && $B cp /tmp/a /tmp/b && $B cmp /tmp/a /tmp/b && $B rm /tmp/a /tmp/b; }
par() { for j in 1 2 3 4; do (i=0; while [ $i -lt 60 ]; do $B sh -c true; i=$((i+1)); done) & done; wait; }
cpus() { [ "$($B grep -c ^processor /proc/cpuinfo)" = 2 ]; }
hot() { echo 0 > /sys/devices/system/cpu/cpu1/online && $B sleep 1 && echo 1 > /sys/devices/system/cpu/cpu1/online && cpus; }
fsys() { $B grep -qw "$1" /proc/filesystems; }
mnt() { $B mkdir -p /m/$1; $B mount -t $1 none /m/$1; }
ext4() { $B dd if=/dev/zero of=/tmp/d bs=1M count=16 && $B mke2fs -F /tmp/d && $B losetup /dev/l0 /tmp/d && $B mkdir -p /m/x && $B mount -t ext4 /dev/l0 /m/x && echo hi > /m/x/f && $B umount /m/x && $B mount -t ext4 /dev/l0 /m/x && [ "$($B cat /m/x/f)" = hi ]; }
ovl() { $B mkdir -p /tmp/lo /tmp/up /tmp/wo /m/o; echo a > /tmp/lo/a; $B mount -t overlay o -o lowerdir=/tmp/lo,upperdir=/tmp/up,workdir=/tmp/wo /m/o && echo b > /m/o/a && [ "$($B cat /tmp/up/a)" = b ]; }
net() { $B ifconfig lo 127.0.0.1 up && $B ping -c 2 127.0.0.1; }
t programs_32bit fork; t programs_parallel par; t memory mem; t two_cpus cpus; t cpu_off_and_on hot
t programs_64bit /bin/probe basic
for f in ext4 f2fs erofs fuse overlay incremental-fs vfat; do t filesystem_$f fsys $f; done
t ext4_write ext4; t overlay_write ovl; t network_loopback net
for f in binder selinuxfs cgroup2 bpf configfs pstore; do t mount_$f mnt $f; done
t binder_control [ -e /m/binder/binder-control ]
t memory_pressure_psi [ -e /proc/pressure/memory ]
t bakasu_answers /bin/probe bakasu
say "INFO $($B cat /tmp/o)"
t susfs_answers /bin/probe susfs
say "INFO $($B cat /tmp/o)"
t khush_answers /bin/probe khush
say "INFO $($B cat /tmp/o)"
t app_gets_no_root /bin/probe app
$B sleep 10   # late kernel work (deferred probes, timers) has to stay quiet as well
say END
while :; do $B sleep 60; done
