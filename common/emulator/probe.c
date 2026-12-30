// 64-bit test program without a C library: syscalls, BakaSU and SUSFS interface.
typedef unsigned long u64; typedef unsigned int u32;
static long sc(long n, long a, long b, long c, long d, long e, long f)
{
	register long x8 asm("x8") = n, x0 asm("x0") = a, x1 asm("x1") = b, x2 asm("x2") = c;
	register long x3 asm("x3") = d, x4 asm("x4") = e, x5 asm("x5") = f;
	asm volatile("svc 0" : "+r"(x0) : "r"(x8), "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x5) : "memory", "cc");
	return x0;
}
enum { IOCTL = 29, WRITE = 64, EXIT = 93, REBOOT = 142, SETUID = 146, GETUID = 174, CLONE = 220, MMAP = 222, MUNMAP = 215, PRCTL = 167, WAIT4 = 260 };
static void put(const char *s) { long n = 0; while (s[n]) n++; sc(WRITE, 1, (long)s, n, 0, 0, 0); }
static void num(u32 v) { char b[12]; int i = 11; b[11] = 0; do b[--i] = '0' + v % 10; while (v /= 10); put(b + i); }
static int same(const char *a, const char *b) { while (*a && *a == *b) a++, b++; return *a == *b; }

static int basic(void)
{
	for (int i = 0; i < 100; i++) {
		int status = -1;
		volatile u32 *p = (void *)sc(MMAP, 0, 1 << 20, 3, 0x22, -1, 0);
		if ((long)p < 0) return 1;
		for (int j = 0; j < (1 << 18); j += 1024) p[j] = i;
		long pid = sc(CLONE, 17, 0, 0, 0, 0, 0);
		if (pid == 0) { p[0] = 7; sc(EXIT, p[1024] == i ? 5 : 6, 0, 0, 0, 0, 0); }
		if (sc(WAIT4, pid, (long)&status, 0, 0, 0, 0) != pid || status != 5 << 8 || p[0] != i) return 2;
		sc(MUNMAP, (long)p, 1 << 20, 0, 0, 0, 0);
	}
	return 0;
}
static int driver(void) { int fd = -1; sc(REBOOT, 0xDEADBEEF, 0xCAFEBABE, 0, (long)&fd, 0, 0); return fd; }
static int bakasu(void)
{
	u32 info[4] = {0};
	int fd = driver();
	if (fd < 0 || sc(IOCTL, fd, 0x80104b02, (long)info, 0, 0, 0)) return 1;
	put("bakasu="); num(info[0]); put(" uapi="); num(info[3]); put("\n");
	return info[0] == 0;
}
static int susfs(void)
{
	struct { char version[16]; int err; } v = {{0}, -1};
	sc(REBOOT, 0xDEADBEEF, 0xFAFAFAFA, 0x555e1, (long)&v, 0, 0);
	if (v.err) return 1;
	put("susfs="); put(v.version); put("\n");
	return 0;
}
static int khush(void)
{
	static char reply[512];
	if (sc(PRCTL, 0x4B485331, (long)"status", (long)reply, sizeof(reply), 0, 0) < 0) return 1;
	for (int i = 0; reply[i]; i++) if (reply[i] == ' ') { reply[i] = 0; break; }	// "ver=0.2-beta.4 backend=..."
	put("khush_"); put(reply); put("\n");
	return reply[0] != 'v';
}
static int app(void)	// an app without permission asks for root
{
	if (sc(SETUID, 10123, 0, 0, 0, 0, 0)) return 1;
	int fd = driver();
	if (fd >= 0) sc(IOCTL, fd, 0x4b01, 0, 0, 0, 0);
	return sc(GETUID, 0, 0, 0, 0, 0, 0) != 10123;
}
__attribute__((used)) void run(long *sp)
{
	const char *a = sp[0] > 1 ? (const char *)sp[2] : "";
	int r = same(a, "basic") ? basic() : same(a, "bakasu") ? bakasu() : same(a, "susfs") ? susfs() : same(a, "khush") ? khush() : same(a, "app") ? app() : 99;
	if (r) { put("code "); num(r); put("\n"); }
	sc(EXIT, r, 0, 0, 0, 0, 0);
}
__attribute__((naked, used)) void _start(void) { asm("mov x0, sp\n bl run\n"); }
