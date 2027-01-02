// lootless-nosocket: start a sandbox process that cannot create sockets, nor signal or read other processes.
//
//   lootless-nosocket /usr/local/bin/node [node args...]
//
// Why: a container started with --network none still has a loopback interface, and the sandbox host's control socket
// is reachable by any process running as the same user. Node's permission model does not restrict the network. Found by
// an internal audit (2026-12-18): a payload in one sandbox sent a victim's data over 127.0.0.1 to another sandbox, and
// sandboxes could ask the host to spawn more sandboxes.
//
// The filter makes socket() and socketpair() fail with EACCES (no new TCP, UDP, or Unix sockets), and so the calls that
// give a socket an address or a peer, System V shared memory, message queues, and semaphores, and POSIX message queues.
// io_uring_setup fails with ENOSYS (io_uring can create sockets without socket()). Signals reach only the process itself: every sandbox and the host run
// as the same user, so a sandbox could end the host. ptrace, process_vm_readv, and
// process_vm_writev, which read and write another process's memory, fail with EPERM, and so do the ways to have the
// kernel signal, limit, compare, measure, or slow down another process. Descriptors inherited from the host, such as the pipe to it, keep
// working. The filter is inherited by every thread and child and cannot be removed.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stddef.h>
#include <stdio.h>
#include <sys/types.h>
#include <unistd.h>
#include <sys/prctl.h>
#include <asm/sockios.h>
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

// allowed only when the first argument is this process (its number stays the same through execv)
#define SELF_ONLY(nr, pid) \
  BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (nr), 0, 4), \
  BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[0])), \
  BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (pid), 0, 1), BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW), \
  BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | (EPERM & SECCOMP_RET_DATA))

// refused when the second argument is this command
#define DENY_COMMAND(number, cmd) \
  BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (number), 0, 4), \
  BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[1])), \
  BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (cmd), 0, 1), BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | (EPERM & SECCOMP_RET_DATA)), \
  BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr))

// allowed only when the first argument is this process, or 0, which also means it
#define SELF_OR_ZERO(nr, pid) \
  BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (nr), 0, 5), \
  BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[0])), \
  BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0, 1, 0), \
  BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (pid), 0, 1), BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW), \
  BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | (EPERM & SECCOMP_RET_DATA))

int main(int argc, char **argv) {
  if (argc < 2 || argv[1][0] != '/') {
    fputs("usage: lootless-nosocket /absolute/path/to/node [args...]\n", stderr);
    return 2;
  }
  const unsigned int self = (unsigned int)getpid();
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
    // a pair can be taken apart, and one end given a name that another sandbox sends to
    DENY(__NR_socketpair, EACCES),
    DENY(__NR_bind, EACCES),
    DENY(__NR_connect, EACCES),
    DENY(__NR_listen, EACCES),
    DENY(__NR_accept, EACCES),
    DENY(__NR_accept4, EACCES),
    // memory, queues, and semaphores that processes find by a number or a name
    DENY(__NR_shmget, EACCES),
    DENY(__NR_shmat, EACCES),
    DENY(__NR_shmctl, EACCES),
    DENY(__NR_msgget, EACCES),
    DENY(__NR_msgsnd, EACCES),
    DENY(__NR_msgrcv, EACCES),
    DENY(__NR_msgctl, EACCES),
    DENY(__NR_semget, EACCES),
    DENY(__NR_semop, EACCES),
    DENY(__NR_semtimedop, EACCES),
    DENY(__NR_semctl, EACCES),
    DENY(__NR_mq_open, EACCES),
    DENY(__NR_mq_unlink, EACCES),
    // the kernel's key store, which processes of one user share
    DENY(__NR_add_key, EACCES),
    DENY(__NR_request_key, EACCES),
    DENY(__NR_keyctl, EACCES),
    DENY(__NR_io_uring_setup, ENOSYS),
    DENY(__NR_tkill, EPERM),
    DENY(__NR_rt_sigqueueinfo, EPERM),
    DENY(__NR_rt_tgsigqueueinfo, EPERM),
    DENY(__NR_pidfd_open, EPERM),
    DENY(__NR_pidfd_send_signal, EPERM),
    DENY(__NR_ptrace, EPERM),
    DENY(__NR_process_vm_readv, EPERM),
    DENY(__NR_process_vm_writev, EPERM),
    // what another process shares, where its memory lies and how it runs
    DENY(__NR_kcmp, EPERM),
    DENY(__NR_move_pages, EPERM),
    DENY(__NR_migrate_pages, EPERM),
    DENY(__NR_perf_event_open, EPERM),
    DENY(__NR_get_robust_list, EPERM),
    // signals by way of a descriptor: its owner is sent one when it can be read
    DENY_COMMAND(__NR_fcntl, F_SETOWN),
    DENY_COMMAND(__NR_fcntl, F_SETOWN_EX),
    DENY_COMMAND(__NR_fcntl, F_SETSIG),
    DENY_COMMAND(__NR_ioctl, FIOSETOWN),
    DENY_COMMAND(__NR_ioctl, SIOCSPGRP),
    // limits (a CPU limit of 0 ends a process) and priorities of other processes
    DENY(__NR_setpriority, EPERM),
    DENY(__NR_ioprio_set, EPERM),
    SELF_OR_ZERO(__NR_prlimit64, self),
    SELF_OR_ZERO(__NR_sched_setaffinity, self),
    SELF_OR_ZERO(__NR_sched_setscheduler, self),
    SELF_OR_ZERO(__NR_sched_setparam, self),
    SELF_OR_ZERO(__NR_sched_setattr, self),
    SELF_ONLY(__NR_kill, self),
    SELF_ONLY(__NR_tgkill, self),
    BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
  };
  struct sock_fprog prog = { .len = sizeof(filter) / sizeof(filter[0]), .filter = filter };
  // it ends with the host, also when it is busy and does not see its pipe close
  if (prctl(PR_SET_PDEATHSIG, SIGKILL, 0, 0, 0) != 0) {
    perror("lootless-nosocket: pdeathsig");
    return 126;
  }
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
