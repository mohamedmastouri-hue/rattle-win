#ifndef RATTLE_WIN_SYS_H
#define RATTLE_WIN_SYS_H

#include "elf64.h"
#include "x86_scan.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    bool trace_syscalls;
    bool strict_syscalls; /* If true, print unimplemented syscall numbers to stderr */
} RwRunOptions;

/* Map a parsed static-PIE/static ELF64 x86-64 image into Windows virtual memory,
 * patch all genuine SYSCALL (0F 05) sites to UD2 (0F 0B), install the VEH
 * syscall + demand-commit handler, build the Linux initial stack, and execute it.
 *
 * Returns the guest exit code on exit/exit_group, or a negative value on loader failure. */
int rw_run_elf(
    const uint8_t *elf_bytes,
    size_t elf_size,
    const char *exec_path,
    int guest_argc,
    const char *const *guest_argv,
    const char *const *guest_envp,
    const RwRunOptions *opts
);

/* Exposed for unit testing path/errno/mapping helpers. */
int rw_winerr_to_errno(uint32_t win_err);
bool rw_translate_linux_path(const char *linux_path, const char *self_exe, char *out_buf, size_t out_cap);

#ifdef __cplusplus
}
#endif

#endif
