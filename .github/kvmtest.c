// SPDX-License-Identifier: MIT
/*
 * kvmtest - arm64 KVM smoke test that needs no QEMU.
 *
 * For one CPU of every core type (big.LITTLE): create a VM and one vCPU, run
 * a tiny bare-metal guest, check what it reports through MMIO, and wait for it
 * to power itself off through PSCI. Run it as root.
 *
 *   kvmtest               one pass
 *   kvmtest stress 60     repeat for 60 seconds, idling in between
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/kvm.h>
#include <sched.h>
#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/utsname.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define GUEST_BASE	0x40000000UL
#define GUEST_SIZE	0x10000UL
#define MMIO_BASE	0x09000000UL
#define GIC_DIST	0x08000000ULL
#define GIC_REDIST	0x080A0000ULL
#define TIMEOUT_SEC	5
#define MAX_CPUS	64

#define CORE_REG(x)	(KVM_REG_ARM64 | KVM_REG_SIZE_U64 | KVM_REG_ARM_CORE | \
			 KVM_REG_ARM_CORE_REG(x))

/* The guest runs with its MMU off, so every access below is a plain one. */
asm(".pushsection .rodata\n"
    ".balign 16\n"
    "guest_start:\n"
    "	mov	x10, #0x09000000\n"
    "	mrs	x1, CurrentEL\n"
    "	lsr	x1, x1, #2\n"
    "	str	w1, [x10]\n"		/* 0x00: exception level */
    "	mov	w2, #0\n"
    "	mov	w3, #100\n"
    "1:	add	w2, w2, w3\n"
    "	subs	w3, w3, #1\n"
    "	b.ne	1b\n"
    "	str	w2, [x10, #4]\n"	/* 0x04: 1 + 2 + ... + 100 */
    "	adr	x4, guest_start\n"
    "	mov	w5, #0x5a5a\n"
    "	str	w5, [x4, #0x1000]\n"
    "	ldr	w6, [x4, #0x1000]\n"
    "	str	w6, [x10, #8]\n"	/* 0x08: RAM readback */
    "	ldr	w7, [x10, #12]\n"	/* 0x0c: value from the host */
    "	add	w7, w7, #1\n"
    "	str	w7, [x10, #16]\n"	/* 0x10: that value + 1 */
    "	isb\n"
    "	mrs	x8, cntvct_el0\n"
    "	isb\n"
    "	mrs	x9, cntvct_el0\n"
    "	cmp	x9, x8\n"
    "	cset	w8, hs\n"
    "	str	w8, [x10, #20]\n"	/* 0x14: timer did not go backwards */
    "	movz	w0, #0x0008\n"		/* PSCI SYSTEM_OFF */
    "	movk	w0, #0x8400, lsl #16\n"
    "	hvc	#0\n"
    "2:	b	2b\n"
    "guest_end:\n"
    ".popsection\n");
extern const char guest_start[], guest_end[];

static const struct { uint32_t off, want; const char *what; } expect[] = {
	{ 0x00, 1,      "客户机运行在 EL1" },
	{ 0x04, 5050,   "客户机计算 1+..+100" },
	{ 0x08, 0x5a5a, "客户机读写内存" },
	{ 0x10, 0x1234, "客户机读到宿主给的数" },
	{ 0x14, 1,      "客户机虚拟计时器" },
};
#define N_EXPECT (sizeof(expect) / sizeof(expect[0]))
#define HOST_VALUE 0x1233

static int quiet;
static volatile sig_atomic_t timed_out;

static void on_alarm(int sig) { (void)sig; timed_out = 1; }

static int fail(const char *what)
{
	printf("    [失败] %s: %s\n", what, errno ? strerror(errno) : "结果不对");
	return -1;
}

static void good(const char *what)
{
	if (!quiet)
		printf("    [通过] %s\n", what);
}

static int set_attr(int dev, uint32_t group, uint64_t attr, void *val)
{
	struct kvm_device_attr a = {
		.group = group, .attr = attr, .addr = (uint64_t)(uintptr_t)val,
	};

	return ioctl(dev, KVM_SET_DEVICE_ATTR, &a);
}

static int setup_vgic(int vm)
{
	struct kvm_create_device cd = { .type = KVM_DEV_TYPE_ARM_VGIC_V3 };
	uint64_t dist = GIC_DIST, redist = GIC_REDIST;
	uint32_t irqs = 64;

	if (ioctl(vm, KVM_CREATE_DEVICE, &cd) < 0)
		return fail("创建虚拟 GICv3");
	if (set_attr(cd.fd, KVM_DEV_ARM_VGIC_GRP_NR_IRQS, 0, &irqs) < 0 ||
	    set_attr(cd.fd, KVM_DEV_ARM_VGIC_GRP_ADDR,
		     KVM_VGIC_V3_ADDR_TYPE_DIST, &dist) < 0 ||
	    set_attr(cd.fd, KVM_DEV_ARM_VGIC_GRP_ADDR,
		     KVM_VGIC_V3_ADDR_TYPE_REDIST, &redist) < 0 ||
	    set_attr(cd.fd, KVM_DEV_ARM_VGIC_GRP_CTRL,
		     KVM_DEV_ARM_VGIC_CTRL_INIT, NULL) < 0)
		return fail("配置虚拟 GICv3");
	good("虚拟 GICv3");
	return 0;
}

static int run_loop(int vcpu, struct kvm_run *run)
{
	uint32_t got[N_EXPECT];
	unsigned int seen = 0, i;
	int exits;

	for (exits = 0; exits < 64; exits++) {
		errno = 0;
		if (ioctl(vcpu, KVM_RUN, 0) < 0) {
			if (errno == EINTR && timed_out) {
				errno = ETIMEDOUT;
				return fail("客户机没有在时限内结束");
			}
			if (errno == EINTR)
				continue;
			return fail("KVM_RUN");
		}

		if (run->exit_reason == KVM_EXIT_MMIO) {
			uint64_t off = run->mmio.phys_addr - MMIO_BASE;
			uint32_t v = 0;

			if (!run->mmio.is_write) {
				v = HOST_VALUE;
				memcpy(run->mmio.data, &v, sizeof(v));
				continue;
			}
			memcpy(&v, run->mmio.data, sizeof(v));
			for (i = 0; i < N_EXPECT; i++) {
				if (expect[i].off != off)
					continue;
				got[i] = v;
				seen |= 1u << i;
			}
			continue;
		}

		if (run->exit_reason == KVM_EXIT_SYSTEM_EVENT) {
			errno = 0;
			for (i = 0; i < N_EXPECT; i++) {
				if (!(seen & (1u << i)) || got[i] != expect[i].want) {
					printf("    得到 0x%x，应为 0x%x\n",
					       seen & (1u << i) ? got[i] : 0,
					       expect[i].want);
					return fail(expect[i].what);
				}
				good(expect[i].what);
			}
			if (run->system_event.type != KVM_SYSTEM_EVENT_SHUTDOWN)
				return fail("客户机关机事件");
			good("客户机正常关机");
			return 0;
		}

		printf("    意外退出: exit_reason=%u\n", run->exit_reason);
		errno = 0;
		return fail("KVM_RUN");
	}
	errno = 0;
	return fail("退出次数过多");
}

static int run_guest(int use_vgic)
{
	struct kvm_userspace_memory_region mem = {
		.guest_phys_addr = GUEST_BASE, .memory_size = GUEST_SIZE,
	};
	struct sigaction sa = { .sa_handler = on_alarm };
	struct kvm_vcpu_init init;
	struct kvm_one_reg reg;
	struct kvm_run *run;
	uint64_t pc = GUEST_BASE;
	int kvm, vm, vcpu;
	long run_size;
	void *ram;

	sigaction(SIGALRM, &sa, NULL);	/* no SA_RESTART, so KVM_RUN returns */

	errno = 0;
	kvm = open("/dev/kvm", O_RDWR | O_CLOEXEC);
	if (kvm < 0)
		return fail("打开 /dev/kvm");
	vm = ioctl(kvm, KVM_CREATE_VM, 0);
	if (vm < 0)
		return fail("KVM_CREATE_VM");
	good("创建虚拟机");

	ram = mmap(NULL, GUEST_SIZE, PROT_READ | PROT_WRITE,
		   MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	if (ram == MAP_FAILED)
		return fail("mmap 客户机内存");
	memcpy(ram, guest_start, guest_end - guest_start);
	__builtin___clear_cache((char *)ram, (char *)ram + GUEST_SIZE);
	mem.userspace_addr = (uint64_t)(uintptr_t)ram;
	if (ioctl(vm, KVM_SET_USER_MEMORY_REGION, &mem) < 0)
		return fail("KVM_SET_USER_MEMORY_REGION");

	vcpu = ioctl(vm, KVM_CREATE_VCPU, 0);
	if (vcpu < 0)
		return fail("KVM_CREATE_VCPU");
	if (ioctl(vm, KVM_ARM_PREFERRED_TARGET, &init) < 0)
		return fail("KVM_ARM_PREFERRED_TARGET");
	init.features[0] |= 1u << KVM_ARM_VCPU_PSCI_0_2;
	if (ioctl(vcpu, KVM_ARM_VCPU_INIT, &init) < 0)
		return fail("KVM_ARM_VCPU_INIT");
	good("创建并初始化 vCPU");

	if (use_vgic && setup_vgic(vm) < 0)
		return -1;

	run_size = ioctl(kvm, KVM_GET_VCPU_MMAP_SIZE, 0);
	if (run_size < (long)sizeof(*run))
		return fail("KVM_GET_VCPU_MMAP_SIZE");
	run = mmap(NULL, run_size, PROT_READ | PROT_WRITE, MAP_SHARED, vcpu, 0);
	if (run == MAP_FAILED)
		return fail("mmap kvm_run");

	reg.id = CORE_REG(regs.pc);
	reg.addr = (uint64_t)(uintptr_t)&pc;
	if (ioctl(vcpu, KVM_SET_ONE_REG, &reg) < 0)
		return fail("设置客户机 PC");

	alarm(TIMEOUT_SEC);
	return run_loop(vcpu, run);
}

/* Run in a child so that a hang or crash cannot take the whole test down. */
static int run_on_cpu(int cpu, int use_vgic)
{
	int status;
	pid_t pid;

	pid = fork();
	if (pid < 0)
		return fail("fork");
	if (pid == 0) {
		cpu_set_t set;

		CPU_ZERO(&set);
		CPU_SET(cpu, &set);
		errno = 0;
		if (sched_setaffinity(0, sizeof(set), &set) < 0) {
			fail("绑核");
			_exit(1);
		}
		_exit(run_guest(use_vgic) < 0);
	}
	if (waitpid(pid, &status, 0) < 0)
		return fail("waitpid");
	if (WIFSIGNALED(status))
		printf("    [失败] 测试进程被信号 %d 杀死\n", WTERMSIG(status));
	return WIFEXITED(status) && WEXITSTATUS(status) == 0 ? 0 : -1;
}

static uint64_t read_midr(int cpu)
{
	char path[96], buf[32] = "";
	ssize_t n;
	int fd;

	snprintf(path, sizeof(path),
		 "/sys/devices/system/cpu/cpu%d/regs/identification/midr_el1", cpu);
	fd = open(path, O_RDONLY);
	if (fd < 0)
		return 0;
	n = read(fd, buf, sizeof(buf) - 1);
	close(fd);
	return n > 0 ? strtoull(buf, NULL, 16) : 0;
}

/* Pick the first allowed CPU of every distinct core type. */
static int pick_cpus(int *cpus, uint64_t *midrs)
{
	int cpu, i, n = 0;
	cpu_set_t set;

	CPU_ZERO(&set);
	sched_getaffinity(0, sizeof(set), &set);
	for (cpu = 0; cpu < MAX_CPUS; cpu++) {
		uint64_t midr;

		if (!CPU_ISSET(cpu, &set))
			continue;
		midr = read_midr(cpu);
		for (i = 0; i < n && midrs[i] != midr; i++)
			;
		if (i == n) {
			cpus[n] = cpu;
			midrs[n++] = midr;
		}
	}
	return n;
}

static const char *core_name(uint64_t midr)
{
	switch ((midr >> 4) & 0xfff) {
	case 0xd05: return "Cortex-A55";
	case 0xd0b: return "Cortex-A76";
	default:    return "未知核心";
	}
}

static int one_pass(int n, const int *cpus, const uint64_t *midrs)
{
	int i, vgic, bad = 0;

	for (i = 0; i < n; i++) {
		for (vgic = 0; vgic < 2; vgic++) {
			if (!quiet)
				printf("[%s] cpu%d，%s虚拟 GIC\n",
				       core_name(midrs[i]), cpus[i],
				       vgic ? "带" : "不带");
			if (run_on_cpu(cpus[i], vgic) < 0) {
				printf("  ==> cpu%d vgic=%d 失败\n", cpus[i], vgic);
				bad++;
			}
		}
	}
	return bad;
}

int main(int argc, char **argv)
{
	static const struct { int cap; const char *name; } caps[] = {
		{ KVM_CAP_USER_MEMORY, "USER_MEMORY" },
		{ KVM_CAP_ONE_REG, "ONE_REG" },
		{ KVM_CAP_IRQCHIP, "IRQCHIP" },
		{ KVM_CAP_DEVICE_CTRL, "DEVICE_CTRL" },
		{ KVM_CAP_ARM_PSCI_0_2, "ARM_PSCI_0_2" },
		{ KVM_CAP_ARM_EL1_32BIT, "ARM_EL1_32BIT" },
		{ KVM_CAP_ARM_PMU_V3, "ARM_PMU_V3" },
		{ KVM_CAP_NR_VCPUS, "NR_VCPUS" },
		{ KVM_CAP_MAX_VCPUS, "MAX_VCPUS" },
	};
	uint64_t midrs[MAX_CPUS];
	int cpus[MAX_CPUS], kvm, version, n, bad;
	struct utsname u;
	unsigned int i;

	setvbuf(stdout, NULL, _IONBF, 0);
	if (uname(&u) == 0)
		printf("内核: %s，uid=%d\n", u.release, (int)getuid());

	kvm = open("/dev/kvm", O_RDWR | O_CLOEXEC);
	if (kvm < 0) {
		printf("[失败] 打开 /dev/kvm: %s\n", strerror(errno));
		if (errno == ENOENT)
			puts("  内核没编进 KVM，或 KVM 初始化失败：看 dmesg | grep -i kvm");
		else if (errno == EACCES || errno == EPERM)
			puts("  需要用 root 运行（su）");
		return 2;
	}
	version = ioctl(kvm, KVM_GET_API_VERSION, 0);
	printf("[%s] KVM API 版本 %d（应为 12）\n",
	       version == 12 ? "通过" : "失败", version);
	if (version != 12)
		return 2;
	printf("扩展:");
	for (i = 0; i < sizeof(caps) / sizeof(caps[0]); i++)
		printf(" %s=%d", caps[i].name,
		       ioctl(kvm, KVM_CHECK_EXTENSION, caps[i].cap));
	printf("\n");
	close(kvm);

	n = pick_cpus(cpus, midrs);
	if (argc >= 2 && !strcmp(argv[1], "stress")) {
		time_t end = time(NULL) + (argc >= 3 ? atoi(argv[2]) : 60);
		int rounds = 0;

		quiet = 1;
		for (bad = 0; !bad && time(NULL) < end; rounds++) {
			bad = one_pass(n, cpus, midrs);
			sleep(1);	/* let the CPUs power down and lose EL2 state */
		}
		printf("压力测试跑了 %d 轮\n", rounds);
	} else {
		bad = one_pass(n, cpus, midrs);
	}

	puts(bad ? "\n结论: KVM 有问题，见上面的失败项" : "\n结论: KVM 可用，全部通过");
	return bad ? 1 : 0;
}
