// lootless-nosocket: start a sandbox process that cannot create sockets.
//
//   lootless-nosocket /usr/local/bin/node [node args...]
//
// Why: a container started with --network none still has a loopback interface, and the sandbox host's control socket
// is reachable by any process running as the same user. Node's permission model does not restrict the network. Found by
// an internal audit (2026-12-18): a payload in one sandbox sent a victim's data over 127.0.0.1 to another sandbox, and
// sandboxes could ask the host to spawn more sandboxes.
//
// The filter makes socket() fail with EACCES (no new TCP, UDP, or Unix sockets) and io_uring_setup fail with ENOSYS
// (io_uring can create sockets without socket()). Descriptors inherited from the host, such as the IPC socketpair,
// keep working. The filter is inherited by every thread and child and cannot be removed.
#define _GNU_SOURCE
#include <errno.h>
#include <stddef.h>
#include <stdio.h>
#include <unistd.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/seccomp.h>

#if defined(__x86_64__)
#define LJ_ARCH AUDIT_ARCH_X86_64
#elif defined(__aarch64__)
#define LJ_ARCH AUDIT_ARCH_AARCH64
#else
#error "unsupported architecture"
#endif

#define DENY(nr, err) \
  BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (nr), 0, 1), BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | ((err) & SECCOMP_RET_DATA))

int main(int argc, char **argv) {
  if (argc < 2 || argv[1][0] != '/') {
    fputs("usage: lootless-nosocket /absolute/path/to/node [args...]\n", stderr);
    return 2;
  }
  struct sock_filter filter[] = {
    // wrong architecture (e.g. 32-bit syscalls on x86_64): kill
    BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, arch)),
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, LJ_ARCH, 1, 0),
    BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS),
    BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),
#if defined(__x86_64__)
    // x32 ABI syscall numbers alias the native ones: kill
    BPF_JUMP(BPF_JMP | BPF_JGE | BPF_K, 0x40000000, 0, 1),
    BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS),
#endif
    DENY(__NR_socket, EACCES),
    DENY(__NR_io_uring_setup, ENOSYS),
    BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
  };
  struct sock_fprog prog = { .len = sizeof(filter) / sizeof(filter[0]), .filter = filter };
  if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) {
    perror("lootless-nosocket: no_new_privs");
    return 126;
  }
  if (syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER, SECCOMP_FILTER_FLAG_TSYNC, &prog) != 0) {
    perror("lootless-nosocket: seccomp");
    return 126;
  }
  execv(argv[1], argv + 1);
  perror("lootless-nosocket: exec");
  return 127;
}
