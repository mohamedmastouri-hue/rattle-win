#ifndef RATTLE_WIN_X86_SCAN_H
#define RATTLE_WIN_X86_SCAN_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    uint8_t length;         /* Total decoded instruction length (1..15) */
    uint8_t opcode_offset;  /* Byte offset of the primary opcode byte (or 0F/0F38/0F3A start) */
    bool    is_syscall;     /* True iff genuine x86-64 SYSCALL (0F 05) instruction */
} RwX86Insn;

typedef struct {
    uint64_t addr;          /* Virtual address of instruction start (including any prefix) */
    uint8_t  total_len;     /* Total instruction length to skip after handling #UD (2 for bare 0F 05) */
    uint8_t  orig[2];       /* Original opcode bytes (0x0F, 0x05) */
} RwSyscallSite;

typedef struct {
    RwSyscallSite *sites;
    size_t count;
    size_t cap;
} RwSyscallTable;

/* Decode a single x86-64 (64-bit mode) instruction. Returns false on truncated or invalid encoding. */
bool rw_x86_decode_len(const uint8_t *code, size_t max_len, RwX86Insn *out);

/* Scan [code, code + len) starting at base_vaddr for genuine SYSCALL (0F 05) instructions.
 * Records each site's instruction start RIP (including any legacy/REX prefix, matching
 * where #UD is delivered). When patch_ud2 is true, rewrites the 0F 05 opcode bytes in place
 * to 0F 0B (ud2, 2 bytes). On undecodable bytes (e.g., embedded jump tables in STT_FUNC),
 * counts the error and advances 1 byte to resync. Returns false only on null args or OOM. */
bool rw_x86_scan_and_patch(
    uint8_t *code,
    size_t len,
    uint64_t base_vaddr,
    bool patch_ud2,
    RwSyscallTable *table,
    size_t *out_decode_errors
);

void rw_syscall_table_sort(RwSyscallTable *table);
const RwSyscallSite *rw_syscall_table_find(const RwSyscallTable *table, uint64_t addr);
void rw_syscall_table_free(RwSyscallTable *table);

#ifdef __cplusplus
}
#endif

#endif
