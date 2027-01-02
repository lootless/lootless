// Tries each call that the sandbox launcher (deploy/sandbox/nosocket.c) denies, with arguments that do nothing: every
// one is -1, which no call takes. "denied": all must be answered by the filter; "open", without it: none may be, so that
// an answer of the kernel's is not taken for the filter's. Exits 1 and names those that differ.
#define _GNU_SOURCE
#include <asm/ioctls.h>
#include <asm/sockios.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/syscall.h>
#include <unistd.h>

static int denied, wrong;

static void check(const char *name, int expected, long result) {
  const int filtered = result == -1 && errno == expected;
  if (filtered != denied) {
    printf("%s: %s (%s)\n", name, denied ? "not refused" : "refused without the launcher", result == -1 ? strerror(errno) : "done");
    wrong = 1;
  }
}
#define TRY(nr, code) check(#nr, code, syscall(nr, -1L, -1L, -1L, -1L, -1L, -1L))
#define TRY_COMMAND(nr, command) check(#nr " " #command, EPERM, syscall(nr, -1L, (long)(command), -1L))

int main(int argc, char **argv) {
  if (argc != 2) return 2;
  denied = strcmp(argv[1], "denied") == 0;
  TRY(__NR_socket, EACCES);
  TRY(__NR_socketpair, EACCES);
  TRY(__NR_bind, EACCES);
  TRY(__NR_connect, EACCES);
  TRY(__NR_listen, EACCES);
  TRY(__NR_accept, EACCES);
  TRY(__NR_accept4, EACCES);
  TRY(__NR_shmget, EACCES);
  TRY(__NR_shmat, EACCES);
  TRY(__NR_shmctl, EACCES);
  TRY(__NR_msgget, EACCES);
  TRY(__NR_msgsnd, EACCES);
  TRY(__NR_msgrcv, EACCES);
  TRY(__NR_msgctl, EACCES);
  TRY(__NR_semget, EACCES);
  TRY(__NR_semop, EACCES);
  TRY(__NR_semtimedop, EACCES);
  TRY(__NR_semctl, EACCES);
  TRY(__NR_mq_open, EACCES);
  TRY(__NR_mq_unlink, EACCES);
  TRY(__NR_add_key, EACCES);
  TRY(__NR_request_key, EACCES);
  TRY(__NR_keyctl, EACCES);
  TRY(__NR_io_uring_setup, ENOSYS);
  TRY(__NR_tkill, EPERM);
  TRY(__NR_rt_sigqueueinfo, EPERM);
  TRY(__NR_rt_tgsigqueueinfo, EPERM);
  TRY(__NR_pidfd_open, EPERM);
  TRY(__NR_pidfd_send_signal, EPERM);
  TRY(__NR_ptrace, EPERM);
  TRY(__NR_process_vm_readv, EPERM);
  TRY(__NR_process_vm_writev, EPERM);
  TRY(__NR_kcmp, EPERM);
  TRY(__NR_move_pages, EPERM);
  TRY(__NR_migrate_pages, EPERM);
  TRY(__NR_perf_event_open, EPERM);
  TRY(__NR_get_robust_list, EPERM);
  TRY_COMMAND(__NR_fcntl, F_SETOWN);
  TRY_COMMAND(__NR_fcntl, F_SETOWN_EX);
  TRY_COMMAND(__NR_fcntl, F_SETSIG);
  TRY_COMMAND(__NR_ioctl, FIOSETOWN);
  TRY_COMMAND(__NR_ioctl, SIOCSPGRP);
  TRY(__NR_setpriority, EPERM);
  TRY(__NR_ioprio_set, EPERM);
  return wrong;
}
