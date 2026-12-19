#include "../src/elf64.h"
#include "../src/win_sys.h"

#include <windows.h>
#include <stdint.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Linux x86-64 syscall & errno constants used in regression tests. */
enum {
    S_read         = 0,
    S_write        = 1,
    S_open         = 2,
    S_close        = 3,
    S_lseek        = 8,
    S_mmap         = 9,
    S_mprotect     = 10,
    S_munmap       = 11,
    S_rt_sigprocmask = 14,
    S_pread64      = 17,
    S_pwrite64     = 18,
    S_readv        = 19,
    S_writev       = 20,
    S_nanosleep    = 35,
    S_clone        = 56,
    S_exit         = 60,
    S_readlink     = 89,
    S_arch_prctl   = 158,
    S_futex        = 202,
    S_exit_group   = 231,

    ARCH_SET_FS_L  = 0x1002,

    E_EAGAIN       = 11,
    E_ENOMEM       = 12,
    E_EFAULT       = 14,
    E_EEXIST       = 17,
    E_EINVAL       = 22,
    E_ESPIPE       = 29,

    O_RDONLY_L     = 0,
    O_WRONLY_L     = 1,
    O_RDWR_L       = 2,
    O_CREAT_L      = 0x40,
    O_TRUNC_L      = 0x200,

    PROT_NONE_L    = 0,
    PROT_READ_L    = 1,
    PROT_WRITE_L   = 2,

    MAP_PRIVATE_L         = 0x2,
    MAP_FIXED_L           = 0x10,
    MAP_ANONYMOUS_L       = 0x20,
    MAP_FIXED_NOREPLACE_L = 0x100000,

    CLONE_VM_L             = 0x00000100,
    CLONE_THREAD_L         = 0x00010000,
    CLONE_PARENT_SETTID_L  = 0x00100000,
    CLONE_CHILD_CLEARTID_L = 0x00200000,
    CLONE_CHILD_SETTID_L   = 0x01000000,
    FUTEX_WAIT_L           = 0,
    FUTEX_WAKE_L           = 1,
};

static int g_passed = 0;
static int g_failed = 0;

#define CHECK(name, cond, got) do { \
    if (cond) { \
        printf("PASS: %s\n", (name)); \
        g_passed++; \
    } else { \
        printf("FAIL: %s (got=%d, line %d)\n", (name), (int)(got), __LINE__); \
        g_failed++; \
    } \
} while (0)

/* Tiny x86-64 code emitter so tests stay readable and jump offsets are exact. */
typedef struct {
    uint8_t buf[1024];
    size_t  len;
} Emit;

static void em1(Emit *e, uint8_t a) { e->buf[e->len++] = a; }
static void em2(Emit *e, uint8_t a, uint8_t b) { em1(e, a); em1(e, b); }
static void em4(Emit *e, uint8_t a, uint8_t b, uint8_t c, uint8_t d) { em2(e, a, b); em2(e, c, d); }
static void em_u32(Emit *e, uint32_t v) { memcpy(e->buf + e->len, &v, 4); e->len += 4; }
static void em_u64(Emit *e, uint64_t v) { memcpy(e->buf + e->len, &v, 8); e->len += 8; }

static void em_mov_rax_imm64(Emit *e, uint64_t v) { em2(e, 0x48, 0xb8); em_u64(e, v); }
static void em_mov_rdi_imm64(Emit *e, uint64_t v) { em2(e, 0x48, 0xbf); em_u64(e, v); }
static void em_mov_rsi_imm64(Emit *e, uint64_t v) { em2(e, 0x48, 0xbe); em_u64(e, v); }
static void em_mov_rdx_imm64(Emit *e, uint64_t v) { em2(e, 0x48, 0xba); em_u64(e, v); }
static void em_mov_r10_imm64(Emit *e, uint64_t v) { em2(e, 0x49, 0xba); em_u64(e, v); }
static void em_mov_r8_imm64(Emit *e, uint64_t v)  { em2(e, 0x49, 0xb8); em_u64(e, v); }
static void em_mov_r9_imm64(Emit *e, uint64_t v)  { em2(e, 0x49, 0xb9); em_u64(e, v); }
static void em_syscall(Emit *e) { em2(e, 0x0f, 0x05); }

static void em_exit_group_imm(Emit *e, uint32_t code) {
    em1(e, 0xbf); em_u32(e, code);          /* mov edi, code */
    em1(e, 0xb8); em_u32(e, S_exit_group);  /* mov eax, 231 */
    em_syscall(e);
}

static void em_exit_group_neg_rax(Emit *e) {
    em2(e, 0xf7, 0xd8);                     /* neg eax */
    em2(e, 0x89, 0xc7);                     /* mov edi, eax */
    em1(e, 0xb8); em_u32(e, S_exit_group);
    em_syscall(e);
}

static void em_exit_group_eax(Emit *e) {
    em2(e, 0x89, 0xc7);                     /* mov edi, eax */
    em1(e, 0xb8); em_u32(e, S_exit_group);
    em_syscall(e);
}

/* Build a static-PIE ELF64 with:
 *   seg 0 (RX) @ vaddr 0x1000: code
 *   seg 1 (RW) @ vaddr 0x2000: 0x1000 initialized data + optional large BSS
 */
static uint8_t *build_elf(
    const uint8_t *code, size_t code_len,
    const uint8_t *data, size_t data_len,
    size_t bss_memsz,
    size_t *out_len
) {
    const size_t code_off = 0x1000;
    const size_t data_off = 0x2000;
    size_t total = data_off + 0x1000;
    uint8_t *img = (uint8_t *)calloc(1, total);
    if (!img) return NULL;

    RwElf64Ehdr eh;
    memset(&eh, 0, sizeof(eh));
    eh.e_ident[0] = RW_ELF_MAGIC0;
    eh.e_ident[1] = RW_ELF_MAGIC1;
    eh.e_ident[2] = RW_ELF_MAGIC2;
    eh.e_ident[3] = RW_ELF_MAGIC3;
    eh.e_ident[4] = RW_ELFCLASS64;
    eh.e_ident[5] = RW_ELFDATA2LSB;
    eh.e_ident[6] = RW_EV_CURRENT;
    eh.e_type = RW_ET_DYN;
    eh.e_machine = RW_EM_X86_64;
    eh.e_version = RW_EV_CURRENT;
    eh.e_entry = code_off;
    eh.e_phoff = sizeof(RwElf64Ehdr);
    eh.e_ehsize = sizeof(RwElf64Ehdr);
    eh.e_phentsize = sizeof(RwElf64Phdr);
    eh.e_phnum = 2;
    memcpy(img, &eh, sizeof(eh));

    RwElf64Phdr ph[2];
    memset(ph, 0, sizeof(ph));
    ph[0].p_type = RW_PT_LOAD;
    ph[0].p_flags = RW_PF_R | RW_PF_X;
    ph[0].p_offset = code_off;
    ph[0].p_vaddr = code_off;
    ph[0].p_filesz = code_len;
    ph[0].p_memsz = code_len;
    ph[0].p_align = RW_PAGE_SIZE;

    ph[1].p_type = RW_PT_LOAD;
    ph[1].p_flags = RW_PF_R | RW_PF_W;
    ph[1].p_offset = data_off;
    ph[1].p_vaddr = data_off;
    ph[1].p_filesz = 0x1000;
    ph[1].p_memsz = 0x1000 + bss_memsz;
    ph[1].p_align = RW_PAGE_SIZE;

    memcpy(img + sizeof(RwElf64Ehdr), ph, sizeof(ph));
    memcpy(img + code_off, code, code_len);
    if (data && data_len > 0) {
        size_t copy = data_len > 0x1000 ? 0x1000 : data_len;
        memcpy(img + data_off, data, copy);
    }
    *out_len = total;
    return img;
}

static int run_emit(const Emit *e, const uint8_t *data, size_t data_len, size_t bss_memsz) {
    size_t elen = 0;
    uint8_t *elf = build_elf(e->buf, e->len, data, data_len, bss_memsz, &elen);
    if (!elf) return -999;
    const char *argv[] = { "regress.elf", NULL };
    const char *envp[] = { NULL };
    RwRunOptions opts = { .trace_syscalls = false, .strict_syscalls = false };
    int rc = rw_run_elf(elf, elen, "regress.elf", 1, argv, envp, &opts);
    free(elf);
    return rc;
}

/* 1. MAP_FIXED over committed page with PROT_READ and PROT_NONE, then mprotect(PROT_READ) reads zeros. */
static void test_map_fixed_zeroing_and_prot(void) {
    /* PROT_READ replacement */
    {
        Emit e = {0};
        /* r12 = mmap(0, 0x1000, RW, PRIV|ANON, -1, 0) */
        em_mov_rax_imm64(&e, S_mmap);
        em_mov_rdi_imm64(&e, 0);
        em_mov_rsi_imm64(&e, 0x1000);
        em_mov_rdx_imm64(&e, PROT_READ_L | PROT_WRITE_L);
        em_mov_r10_imm64(&e, MAP_PRIVATE_L | MAP_ANONYMOUS_L);
        em_mov_r8_imm64(&e, (uint64_t)-1);
        em_mov_r9_imm64(&e, 0);
        em_syscall(&e);
        em2(&e, 0x49, 0x89); em1(&e, 0xc4);             /* mov r12, rax */
        /* Fill first 8 bytes with 0x5555555555555555 */
        em_mov_rax_imm64(&e, 0x5555555555555555ULL);
        em2(&e, 0x49, 0x89); em2(&e, 0x04, 0x24);       /* mov [r12], rax */
        /* MAP_FIXED with PROT_READ over r12 */
        em_mov_rax_imm64(&e, S_mmap);
        em2(&e, 0x4c, 0x89); em1(&e, 0xe7);             /* mov rdi, r12 */
        em_mov_rsi_imm64(&e, 0x1000);
        em_mov_rdx_imm64(&e, PROT_READ_L);
        em_mov_r10_imm64(&e, MAP_PRIVATE_L | MAP_ANONYMOUS_L | MAP_FIXED_L);
        em_mov_r8_imm64(&e, (uint64_t)-1);
        em_mov_r9_imm64(&e, 0);
        em_syscall(&e);
        /* Fail if rax != r12 */
        em2(&e, 0x49, 0x39); em1(&e, 0xc4);             /* cmp r12, rax */
        em2(&e, 0x74, 0x0c);                            /* je +12 */
        em_exit_group_imm(&e, 201);
        /* Read [r12] + [r12+4088] and exit with non-zero byte count (expect 0) */
        em2(&e, 0x49, 0x8b); em2(&e, 0x04, 0x24);       /* mov rax, [r12] */
        em2(&e, 0x49, 0x0b); em2(&e, 0x84, 0x24); em_u32(&e, 0xff8); /* or rax, [r12+0xff8] */
        em2(&e, 0x48, 0x85); em1(&e, 0xc0);             /* test rax, rax */
        em2(&e, 0x0f, 0x95); em1(&e, 0xc7);             /* setne dil */
        em2(&e, 0x0f, 0xb6); em1(&e, 0xff);             /* movzx edi, dil */
        em1(&e, 0xb8); em_u32(&e, S_exit_group);
        em_syscall(&e);
        int rc = run_emit(&e, NULL, 0, 0);
        CHECK("MAP_FIXED PROT_READ over committed RW page reads zeros", rc == 0, rc);
    }

    /* PROT_NONE replacement, then mprotect(PROT_READ) reads zeros */
    {
        Emit e = {0};
        em_mov_rax_imm64(&e, S_mmap);
        em_mov_rdi_imm64(&e, 0);
        em_mov_rsi_imm64(&e, 0x1000);
        em_mov_rdx_imm64(&e, PROT_READ_L | PROT_WRITE_L);
        em_mov_r10_imm64(&e, MAP_PRIVATE_L | MAP_ANONYMOUS_L);
        em_mov_r8_imm64(&e, (uint64_t)-1);
        em_mov_r9_imm64(&e, 0);
        em_syscall(&e);
        em2(&e, 0x49, 0x89); em1(&e, 0xc4);             /* mov r12, rax */
        em_mov_rax_imm64(&e, 0xDEADBEEFCAFEBABEULL);
        em2(&e, 0x49, 0x89); em2(&e, 0x04, 0x24);       /* mov [r12], rax */
        em2(&e, 0x49, 0x89); em2(&e, 0x84, 0x24); em_u32(&e, 0xff8);
        /* MAP_FIXED with PROT_NONE over r12 */
        em_mov_rax_imm64(&e, S_mmap);
        em2(&e, 0x4c, 0x89); em1(&e, 0xe7);
        em_mov_rsi_imm64(&e, 0x1000);
        em_mov_rdx_imm64(&e, PROT_NONE_L);
        em_mov_r10_imm64(&e, MAP_PRIVATE_L | MAP_ANONYMOUS_L | MAP_FIXED_L);
        em_mov_r8_imm64(&e, (uint64_t)-1);
        em_mov_r9_imm64(&e, 0);
        em_syscall(&e);
        em2(&e, 0x49, 0x39); em1(&e, 0xc4);
        em2(&e, 0x74, 0x0c);
        em_exit_group_imm(&e, 202);
        /* mprotect(r12, 0x1000, PROT_READ) */
        em_mov_rax_imm64(&e, S_mprotect);
        em2(&e, 0x4c, 0x89); em1(&e, 0xe7);
        em_mov_rsi_imm64(&e, 0x1000);
        em_mov_rdx_imm64(&e, PROT_READ_L);
        em_syscall(&e);
        em2(&e, 0x48, 0x85); em1(&e, 0xc0);
        em2(&e, 0x74, 0x0c);
        em_exit_group_imm(&e, 203);
        /* Check both qwords are zero */
        em2(&e, 0x49, 0x8b); em2(&e, 0x04, 0x24);
        em2(&e, 0x49, 0x0b); em2(&e, 0x84, 0x24); em_u32(&e, 0xff8);
        em2(&e, 0x48, 0x85); em1(&e, 0xc0);
        em2(&e, 0x0f, 0x95); em1(&e, 0xc7);
        em2(&e, 0x0f, 0xb6); em1(&e, 0xff);
        em1(&e, 0xb8); em_u32(&e, S_exit_group);
        em_syscall(&e);
        int rc = run_emit(&e, NULL, 0, 0);
        CHECK("MAP_FIXED PROT_NONE then mprotect(PROT_READ) reads zeros", rc == 0, rc);
    }
}

/* 2. MAP_FIXED_NOREPLACE over MEM_COMMIT page, untouched BSS reservation, and stack reservation -> -EEXIST. */
static void test_map_fixed_noreplace(void) {
    /* Over existing MEM_COMMIT anonymous page */
    {
        Emit e = {0};
        em_mov_rax_imm64(&e, S_mmap);
        em_mov_rdi_imm64(&e, 0);
        em_mov_rsi_imm64(&e, 0x1000);
        em_mov_rdx_imm64(&e, PROT_READ_L | PROT_WRITE_L);
        em_mov_r10_imm64(&e, MAP_PRIVATE_L | MAP_ANONYMOUS_L);
        em_mov_r8_imm64(&e, (uint64_t)-1);
        em_mov_r9_imm64(&e, 0);
        em_syscall(&e);
        em2(&e, 0x49, 0x89); em1(&e, 0xc4);
        /* Try MAP_FIXED_NOREPLACE at r12 */
        em_mov_rax_imm64(&e, S_mmap);
        em2(&e, 0x4c, 0x89); em1(&e, 0xe7);
        em_mov_rsi_imm64(&e, 0x1000);
        em_mov_rdx_imm64(&e, PROT_READ_L | PROT_WRITE_L);
        em_mov_r10_imm64(&e, MAP_PRIVATE_L | MAP_ANONYMOUS_L | MAP_FIXED_NOREPLACE_L);
        em_mov_r8_imm64(&e, (uint64_t)-1);
        em_mov_r9_imm64(&e, 0);
        em_syscall(&e);
        em_exit_group_neg_rax(&e);
        int rc = run_emit(&e, NULL, 0, 0);
        CHECK("MAP_FIXED_NOREPLACE over MEM_COMMIT -> -EEXIST", rc == E_EEXIST, rc);
    }

    /* Over demand-commit .bss reservation (beyond 1 MiB eager commit) */
    {
        Emit e = {0};
        /* rdi = &bss_page_past_1MiB (runtime data page is at rip-relative +0x1000 from 0x1000 = 0x2000;
         * BSS starts at 0x3000, eager commit covers 1 MiB [0x3000, 0x103000), so 0x103000 is MEM_RESERVE). */
        em2(&e, 0x48, 0x8d); em1(&e, 0x3d);
        /* disp32 from next RIP (0x1000 + e.len + 4) to 0x103000 */
        uint32_t disp = (uint32_t)(0x103000ULL - (0x1000ULL + e.len + 4));
        em_u32(&e, disp);
        em_mov_rax_imm64(&e, S_mmap);
        em_mov_rsi_imm64(&e, 0x1000);
        em_mov_rdx_imm64(&e, PROT_READ_L | PROT_WRITE_L);
        em_mov_r10_imm64(&e, MAP_PRIVATE_L | MAP_ANONYMOUS_L | MAP_FIXED_NOREPLACE_L);
        em_mov_r8_imm64(&e, (uint64_t)-1);
        em_mov_r9_imm64(&e, 0);
        em_syscall(&e);
        em_exit_group_neg_rax(&e);
        int rc = run_emit(&e, NULL, 0, 2ULL * 1024ULL * 1024ULL);
        CHECK("MAP_FIXED_NOREPLACE over .bss MEM_RESERVE -> -EEXIST", rc == E_EEXIST, rc);
    }

    /* Over untouched stack reservation (rsp - 2 MiB, page-aligned) */
    {
        Emit e = {0};
        /* rdi = (rsp - 0x200000) & ~0xfff */
        em2(&e, 0x48, 0x89); em1(&e, 0xe7);             /* mov rdi, rsp */
        em2(&e, 0x48, 0x81); em1(&e, 0xef); em_u32(&e, 0x200000); /* sub rdi, 0x200000 */
        em2(&e, 0x48, 0x81); em1(&e, 0xe7); em_u32(&e, 0xfffff000u); /* and rdi, ~0xfff */
        em_mov_rax_imm64(&e, S_mmap);
        em_mov_rsi_imm64(&e, 0x1000);
        em_mov_rdx_imm64(&e, PROT_READ_L | PROT_WRITE_L);
        em_mov_r10_imm64(&e, MAP_PRIVATE_L | MAP_ANONYMOUS_L | MAP_FIXED_NOREPLACE_L);
        em_mov_r8_imm64(&e, (uint64_t)-1);
        em_mov_r9_imm64(&e, 0);
        em_syscall(&e);
        em_exit_group_neg_rax(&e);
        int rc = run_emit(&e, NULL, 0, 0);
        CHECK("MAP_FIXED_NOREPLACE over stack MEM_RESERVE -> -EEXIST", rc == E_EEXIST, rc);
    }
}

/* 3. pread64 preserves lseek(fd, 0, SEEK_CUR) and rejects negative offset with -EINVAL. */
static void test_pread64_semantics(void) {
    char tmp_dir[MAX_PATH], tmp_file[MAX_PATH];
    GetTempPathA(sizeof(tmp_dir), tmp_dir);
    GetTempFileNameA(tmp_dir, "rwg", 0, tmp_file);
    HANDLE h = CreateFileA(tmp_file, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    const char *content = "0123456789ABCDEF";
    DWORD wr = 0;
    WriteFile(h, content, 16, &wr, NULL);
    CloseHandle(h);

    uint8_t data[256];
    memset(data, 0, sizeof(data));
    memcpy(data, tmp_file, strlen(tmp_file) + 1);

    /* Open, lseek to 3, pread64(fd, buf, 4, 10) -> "ABCD", then verify SEEK_CUR == 3 */
    {
        Emit e = {0};
        /* rdi = &data[0] (rip + disp to 0x2000) */
        em2(&e, 0x48, 0x8d); em1(&e, 0x3d);
        em_u32(&e, (uint32_t)(0x2000ULL - (0x1000ULL + e.len + 4)));
        em_mov_rax_imm64(&e, S_open);
        em_mov_rsi_imm64(&e, O_RDONLY_L);
        em_mov_rdx_imm64(&e, 0);
        em_syscall(&e);
        em2(&e, 0x49, 0x89); em1(&e, 0xc4);             /* r12 = fd */
        /* lseek(fd, 3, SEEK_SET) */
        em_mov_rax_imm64(&e, S_lseek);
        em2(&e, 0x4c, 0x89); em1(&e, 0xe7);
        em_mov_rsi_imm64(&e, 3);
        em_mov_rdx_imm64(&e, 0);
        em_syscall(&e);
        /* rsi = &data[0xc0] (0x20c0) */
        em2(&e, 0x48, 0x8d); em1(&e, 0x35);
        em_u32(&e, (uint32_t)(0x20c0ULL - (0x1000ULL + e.len + 4)));
        em_mov_rax_imm64(&e, S_pread64);
        em2(&e, 0x4c, 0x89); em1(&e, 0xe7);
        em_mov_rdx_imm64(&e, 4);
        em_mov_r10_imm64(&e, 10);
        em_syscall(&e);
        em2(&e, 0x48, 0x83); em2(&e, 0xf8, 0x04);       /* cmp rax, 4 */
        em2(&e, 0x74, 0x0c);
        em_exit_group_imm(&e, 210);
        /* Check buf == "ABCD" (0x44434241) */
        em2(&e, 0x48, 0x8d); em1(&e, 0x35);
        em_u32(&e, (uint32_t)(0x20c0ULL - (0x1000ULL + e.len + 4)));
        em2(&e, 0x81, 0x3e); em_u32(&e, 0x44434241u);
        em2(&e, 0x74, 0x0c);
        em_exit_group_imm(&e, 211);
        /* lseek(fd, 0, SEEK_CUR) must still be 3 */
        em_mov_rax_imm64(&e, S_lseek);
        em2(&e, 0x4c, 0x89); em1(&e, 0xe7);
        em_mov_rsi_imm64(&e, 0);
        em_mov_rdx_imm64(&e, 1);
        em_syscall(&e);
        em2(&e, 0x49, 0x89); em1(&e, 0xc5);             /* r13 = cur_off */
        /* close(fd) */
        em_mov_rax_imm64(&e, S_close);
        em2(&e, 0x4c, 0x89); em1(&e, 0xe7);
        em_syscall(&e);
        em2(&e, 0x4c, 0x89); em1(&e, 0xe8);             /* mov rax, r13 */
        em_exit_group_eax(&e);
        int rc = run_emit(&e, data, sizeof(data), 0);
        CHECK("pread64 reads right bytes and preserves SEEK_CUR==3", rc == 3, rc);
    }

    /* pread64 with negative offset -> -EINVAL */
    {
        Emit e = {0};
        em2(&e, 0x48, 0x8d); em1(&e, 0x3d);
        em_u32(&e, (uint32_t)(0x2000ULL - (0x1000ULL + e.len + 4)));
        em_mov_rax_imm64(&e, S_open);
        em_mov_rsi_imm64(&e, O_RDONLY_L);
        em_mov_rdx_imm64(&e, 0);
        em_syscall(&e);
        em2(&e, 0x49, 0x89); em1(&e, 0xc4);
        em2(&e, 0x48, 0x8d); em1(&e, 0x35);
        em_u32(&e, (uint32_t)(0x20c0ULL - (0x1000ULL + e.len + 4)));
        em_mov_rax_imm64(&e, S_pread64);
        em2(&e, 0x4c, 0x89); em1(&e, 0xe7);
        em_mov_rdx_imm64(&e, 4);
        em_mov_r10_imm64(&e, (uint64_t)-1);
        em_syscall(&e);
        em2(&e, 0x49, 0x89); em1(&e, 0xc5);
        em_mov_rax_imm64(&e, S_close);
        em2(&e, 0x4c, 0x89); em1(&e, 0xe7);
        em_syscall(&e);
        em2(&e, 0x4c, 0x89); em1(&e, 0xe8);
        em_exit_group_neg_rax(&e);
        int rc = run_emit(&e, data, sizeof(data), 0);
        CHECK("pread64 negative offset -> -EINVAL", rc == E_EINVAL, rc);
    }

    DeleteFileA(tmp_file);
}

/* 4. open(dir, O_RDONLY) without O_DIRECTORY succeeds on an existing directory. */
static void test_open_dir_rdonly(void) {
    char tmp_dir[MAX_PATH];
    GetTempPathA(sizeof(tmp_dir), tmp_dir);
    uint8_t data[256];
    memset(data, 0, sizeof(data));
    memcpy(data, tmp_dir, strlen(tmp_dir) + 1);

    Emit e = {0};
    em2(&e, 0x48, 0x8d); em1(&e, 0x3d);
    em_u32(&e, (uint32_t)(0x2000ULL - (0x1000ULL + e.len + 4)));
    em_mov_rax_imm64(&e, S_open);
    em_mov_rsi_imm64(&e, O_RDONLY_L);
    em_mov_rdx_imm64(&e, 0);
    em_syscall(&e);
    em2(&e, 0x49, 0x89); em1(&e, 0xc4);             /* r12 = fd */
    em_mov_rax_imm64(&e, S_close);
    em2(&e, 0x4c, 0x89); em1(&e, 0xe7);
    em_syscall(&e);
    em2(&e, 0x4d, 0x85); em1(&e, 0xe4);             /* test r12, r12 */
    em2(&e, 0x0f, 0x98); em1(&e, 0xc7);             /* sets dil (1 if fd < 0, 0 if fd >= 0) */
    em2(&e, 0x0f, 0xb6); em1(&e, 0xff);             /* movzx edi, dil */
    em1(&e, 0xb8); em_u32(&e, S_exit_group);
    em_syscall(&e);
    int rc = run_emit(&e, data, sizeof(data), 0);
    CHECK("open(dir, O_RDONLY) without O_DIRECTORY succeeds", rc == 0, rc);
}

/* 5. readlink(NULL, buf, 64) -> -EFAULT (no crash). */
static void test_readlink_null(void) {
    Emit e = {0};
    em_mov_rax_imm64(&e, S_readlink);
    em_mov_rdi_imm64(&e, 0);
    em2(&e, 0x48, 0x8d); em1(&e, 0x35);
    em_u32(&e, (uint32_t)(0x2000ULL - (0x1000ULL + e.len + 4)));
    em_mov_rdx_imm64(&e, 64);
    em_syscall(&e);
    em_exit_group_neg_rax(&e);
    int rc = run_emit(&e, NULL, 0, 0);
    CHECK("readlink(NULL, buf, 64) -> -EFAULT", rc == E_EFAULT, rc);
}

/* 6. rt_sigprocmask(0, NULL, rx_page, 8) -> -EFAULT (no crash). */
static void test_sigprocmask_rx_oldset(void) {
    Emit e = {0};
    /* rdx = 0x1000 (the RX code page itself!) */
    em_mov_rax_imm64(&e, S_rt_sigprocmask);
    em_mov_rdi_imm64(&e, 0);
    em_mov_rsi_imm64(&e, 0);
    em_mov_rdx_imm64(&e, 0);
    em2(&e, 0x48, 0x8d); em1(&e, 0x15);
    em_u32(&e, (uint32_t)(0x1000ULL - (0x1000ULL + e.len + 4)));
    em_mov_r10_imm64(&e, 8);
    em_syscall(&e);
    em_exit_group_neg_rax(&e);
    int rc = run_emit(&e, NULL, 0, 0);
    CHECK("rt_sigprocmask(0, NULL, rx_page, 8) -> -EFAULT", rc == E_EFAULT, rc);
}

/* 7. readv/writev negative iovcnt -> -EINVAL, NULL iov -> -EFAULT. */
static void test_iov_validation(void) {
    const uint64_t ops[2] = { S_readv, S_writev };
    const char *names[2] = { "readv", "writev" };
    for (int k = 0; k < 2; k++) {
        char label[64];
        /* Negative iovcnt */
        {
            Emit e = {0};
            em_mov_rax_imm64(&e, ops[k]);
            em_mov_rdi_imm64(&e, 1);
            em2(&e, 0x48, 0x8d); em1(&e, 0x35);
            em_u32(&e, (uint32_t)(0x2000ULL - (0x1000ULL + e.len + 4)));
            em_mov_rdx_imm64(&e, (uint64_t)-1);
            em_syscall(&e);
            em_exit_group_neg_rax(&e);
            int rc = run_emit(&e, NULL, 0, 0);
            snprintf(label, sizeof(label), "%s negative iovcnt -> -EINVAL", names[k]);
            CHECK(label, rc == E_EINVAL, rc);
        }
        /* NULL iov with iovcnt = 1 */
        {
            Emit e = {0};
            em_mov_rax_imm64(&e, ops[k]);
            em_mov_rdi_imm64(&e, 1);
            em_mov_rsi_imm64(&e, 0);
            em_mov_rdx_imm64(&e, 1);
            em_syscall(&e);
            em_exit_group_neg_rax(&e);
            int rc = run_emit(&e, NULL, 0, 0);
            snprintf(label, sizeof(label), "%s NULL iov -> -EFAULT", names[k]);
            CHECK(label, rc == E_EFAULT, rc);
        }
    }
}

/* 8. nanosleep / futex with negative tv_nsec -> -EINVAL. */
static void test_negative_tv_nsec(void) {
    struct { int64_t tv_sec, tv_nsec; } ts = { 0, -1 };
    uint8_t data[32];
    memset(data, 0, sizeof(data));
    memcpy(data, &ts, sizeof(ts));

    {
        Emit e = {0};
        em_mov_rax_imm64(&e, S_nanosleep);
        em2(&e, 0x48, 0x8d); em1(&e, 0x3d);
        em_u32(&e, (uint32_t)(0x2000ULL - (0x1000ULL + e.len + 4)));
        em_mov_rsi_imm64(&e, 0);
        em_syscall(&e);
        em_exit_group_neg_rax(&e);
        int rc = run_emit(&e, data, sizeof(data), 0);
        CHECK("nanosleep negative tv_nsec -> -EINVAL", rc == E_EINVAL, rc);
    }
    {
        Emit e = {0};
        /* futex(&data[16], FUTEX_WAIT, 0, &data[0]) */
        em_mov_rax_imm64(&e, S_futex);
        em2(&e, 0x48, 0x8d); em1(&e, 0x3d);
        em_u32(&e, (uint32_t)(0x2010ULL - (0x1000ULL + e.len + 4)));
        em_mov_rsi_imm64(&e, FUTEX_WAIT_L);
        em_mov_rdx_imm64(&e, 0);
        em2(&e, 0x4c, 0x8d); em1(&e, 0x15);
        em_u32(&e, (uint32_t)(0x2000ULL - (0x1000ULL + e.len + 4)));
        em_syscall(&e);
        em_exit_group_neg_rax(&e);
        int rc = run_emit(&e, data, sizeof(data), 0);
        CHECK("futex WAIT negative tv_nsec -> -EINVAL", rc == E_EINVAL, rc);
    }
}

/* 9. SYS_clone + futex + deferred self-stack munmap + SYS_exit stress (20 sequential threads).
 *    Each thread allocates a 64 KiB stack via mmap, runs a worker that increments an atomic
 *    counter, signals `done` + FUTEX_WAKE, unmaps its own guest stack (deferred!), and calls
 *    SYS_exit(0). Because the guest runs inside a child process for exit_group safety, spawn
 *    our own exe with a flag or run directly in a fresh subprocess? Wait: in-process rw_run_elf
 *    with ever_threaded != 0 calls ExitProcess! So re-exec self with "--child-clone-stress". */
static int run_clone_stress_child(void) {
    /* Data page layout @ 0x2000:
     *   [0x00]: uint32_t done (0 -> 1 by child)
     *   [0x04]: uint32_t counter (incremented atomically by child)
     *   [0x08]: uint64_t stack_base
     *   [0x10]: uint64_t stack_size (0x10000)
     */
    Emit e = {0};
    /* r15 = &data[0] (0x2000) */
    em2(&e, 0x4c, 0x8d); em1(&e, 0x3d);
    em_u32(&e, (uint32_t)(0x2000ULL - (0x1000ULL + e.len + 4)));
    /* r14d = 20 iterations */
    em2(&e, 0x41, 0xbe); em_u32(&e, 20);

    /* loop_top: */
    size_t loop_top = e.len;
    /* mmap(0, 0x10000, RW, PRIV|ANON, -1, 0) */
    em_mov_rax_imm64(&e, S_mmap);
    em_mov_rdi_imm64(&e, 0);
    em_mov_rsi_imm64(&e, 0x10000);
    em_mov_rdx_imm64(&e, PROT_READ_L | PROT_WRITE_L);
    em_mov_r10_imm64(&e, MAP_PRIVATE_L | MAP_ANONYMOUS_L);
    em_mov_r8_imm64(&e, (uint64_t)-1);
    em_mov_r9_imm64(&e, 0);
    em_syscall(&e);
    /* save stack base in r12 and [r15+8] */
    em2(&e, 0x49, 0x89); em1(&e, 0xc4);             /* mov r12, rax */
    em4(&e, 0x49, 0x89, 0x47, 0x08);                /* mov [r15+8], rax */
    /* done = 0 */
    em4(&e, 0x41, 0xc7, 0x07, 0x00); em1(&e, 0x00); em2(&e, 0x00, 0x00); /* mov dword [r15], 0 */
    /* clone(CLONE_VM|CLONE_THREAD, r12 + 0xff00, 0, 0, 0) */
    em_mov_rax_imm64(&e, S_clone);
    em_mov_rdi_imm64(&e, CLONE_VM_L | CLONE_THREAD_L);
    em2(&e, 0x49, 0x8d); em2(&e, 0xb4, 0x24); em_u32(&e, 0xff00); /* lea rsi, [r12+0xff00] */
    em_mov_rdx_imm64(&e, 0);
    em_mov_r10_imm64(&e, 0);
    em_mov_r8_imm64(&e, 0);
    em_syscall(&e);
    /* test rax, rax; jz child_branch */
    em2(&e, 0x48, 0x85); em1(&e, 0xc0);
    em2(&e, 0x0f, 0x84); size_t jz_child_disp = e.len; em_u32(&e, 0);
    /* parent: if rax < 0, exit_group(220) */
    em2(&e, 0x48, 0x85); em1(&e, 0xc0);
    em2(&e, 0x79, 0x0c);
    em_exit_group_imm(&e, 220);
    /* parent_wait: while (done == 0) futex(r15, FUTEX_WAIT, 0, 0) */
    size_t parent_wait = e.len;
    em4(&e, 0x41, 0x83, 0x3f, 0x00);                /* cmp dword [r15], 0 */
    em2(&e, 0x0f, 0x85); size_t jnz_parent_done = e.len; em_u32(&e, 0);
    em_mov_rax_imm64(&e, S_futex);
    em2(&e, 0x4c, 0x89); em1(&e, 0xff);             /* mov rdi, r15 */
    em_mov_rsi_imm64(&e, FUTEX_WAIT_L);
    em_mov_rdx_imm64(&e, 0);
    em_mov_r10_imm64(&e, 0);
    em_syscall(&e);
    em1(&e, 0xe9); em_u32(&e, (uint32_t)((int32_t)(parent_wait - (e.len + 4))));
    /* parent_done: dec r14d; jnz loop_top */
    int32_t pd_rel = (int32_t)(e.len - (jnz_parent_done + 4));
    memcpy(e.buf + jnz_parent_done, &pd_rel, 4);
    em2(&e, 0x41, 0xff); em1(&e, 0xce);             /* dec r14d */
    em2(&e, 0x0f, 0x85);
    int32_t lt_rel = (int32_t)(loop_top - (e.len + 4));
    em_u32(&e, (uint32_t)lt_rel);
    /* exit_group(counter) -> expect 20 */
    em4(&e, 0x41, 0x8b, 0x7f, 0x04);                /* mov edi, [r15+4] */
    em1(&e, 0xb8); em_u32(&e, S_exit_group);
    em_syscall(&e);

    /* child_branch: (running on guest stack r12..r12+0x10000!) */
    int32_t ch_rel = (int32_t)(e.len - (jz_child_disp + 4));
    memcpy(e.buf + jz_child_disp, &ch_rel, 4);
    /* lock inc dword [r15+4] */
    em1(&e, 0xf0); em4(&e, 0x41, 0xff, 0x47, 0x04);
    /* munmap(r12, 0x10000) -> self-stack deferred unmap! */
    em_mov_rax_imm64(&e, S_munmap);
    em2(&e, 0x4c, 0x89); em1(&e, 0xe7);             /* mov rdi, r12 */
    em_mov_rsi_imm64(&e, 0x10000);
    em_syscall(&e);
    /* done = 1; futex(r15, FUTEX_WAKE, 1, 0) */
    em4(&e, 0x41, 0xc7, 0x07, 0x01); em1(&e, 0x00); em2(&e, 0x00, 0x00);
    em_mov_rax_imm64(&e, S_futex);
    em2(&e, 0x4c, 0x89); em1(&e, 0xff);
    em_mov_rsi_imm64(&e, FUTEX_WAKE_L);
    em_mov_rdx_imm64(&e, 1);
    em_mov_r10_imm64(&e, 0);
    em_syscall(&e);
    /* SYS_exit(0) */
    em_mov_rax_imm64(&e, S_exit);
    em_mov_rdi_imm64(&e, 0);
    em_syscall(&e);

    uint8_t data[32];
    memset(data, 0, sizeof(data));
    return run_emit(&e, data, sizeof(data), 0);
}

static int run_subprocess_flag(const char *flag, DWORD timeout_ms) {
    char self[MAX_PATH];
    DWORD n = GetModuleFileNameA(NULL, self, sizeof(self));
    if (n == 0 || n >= sizeof(self)) return -1;
    char cmd[MAX_PATH + 64];
    snprintf(cmd, sizeof(cmd), "\"%s\" %s", self, flag);
    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof(si));
    si.cb = sizeof(si);
    memset(&pi, 0, sizeof(pi));
    if (!CreateProcessA(self, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) {
        return -2;
    }
    DWORD wait = WaitForSingleObject(pi.hProcess, timeout_ms);
    DWORD exit_code = 999;
    if (wait == WAIT_OBJECT_0) {
        GetExitCodeProcess(pi.hProcess, &exit_code);
    } else {
        TerminateProcess(pi.hProcess, 124);
        exit_code = 124;
    }
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return (int)exit_code;
}

static void test_clone_futex_defer_unmap_stress(void) {
    int rc = run_subprocess_flag("--child-clone-stress", 15000);
    CHECK("clone+futex+defer_unmap+SYS_exit stress (20 threads)", rc == 20, rc);
}

/* 10. REPRO1: MAP_FIXED overlap over partially decommitted block must not double-decrement
 *     ref_pages or prematurely MEM_RELEASE surviving pages. */
static void test_map_fixed_overlap_no_premature_release(void) {
    Emit e = {0};
    /* r12 = mmap(0, 0x3000, RW, PRIV|ANON, -1, 0) */
    em_mov_rax_imm64(&e, S_mmap);
    em_mov_rdi_imm64(&e, 0);
    em_mov_rsi_imm64(&e, 0x3000);
    em_mov_rdx_imm64(&e, PROT_READ_L | PROT_WRITE_L);
    em_mov_r10_imm64(&e, MAP_PRIVATE_L | MAP_ANONYMOUS_L);
    em_mov_r8_imm64(&e, (uint64_t)-1);
    em_mov_r9_imm64(&e, 0);
    em_syscall(&e);
    em2(&e, 0x49, 0x89); em1(&e, 0xc4); /* r12 = p */
    /* Write sentinel 0x5A into surviving page [r12+0x2000] */
    em_mov_rax_imm64(&e, 0x5A5A5A5A5A5A5A5AULL);
    em2(&e, 0x49, 0x89); em2(&e, 0x84, 0x24); em_u32(&e, 0x2000);
    /* munmap(r12, 0x1000) */
    em_mov_rax_imm64(&e, S_munmap);
    em2(&e, 0x4c, 0x89); em1(&e, 0xe7);
    em_mov_rsi_imm64(&e, 0x1000);
    em_syscall(&e);
    /* MAP_FIXED(r12, 0x2000, RW) over decommitted page 0 + committed page 1 */
    em_mov_rax_imm64(&e, S_mmap);
    em2(&e, 0x4c, 0x89); em1(&e, 0xe7);
    em_mov_rsi_imm64(&e, 0x2000);
    em_mov_rdx_imm64(&e, PROT_READ_L | PROT_WRITE_L);
    em_mov_r10_imm64(&e, MAP_PRIVATE_L | MAP_ANONYMOUS_L | MAP_FIXED_L);
    em_mov_r8_imm64(&e, (uint64_t)-1);
    em_mov_r9_imm64(&e, 0);
    em_syscall(&e);
    /* munmap(r12, 0x2000) */
    em_mov_rax_imm64(&e, S_munmap);
    em2(&e, 0x4c, 0x89); em1(&e, 0xe7);
    em_mov_rsi_imm64(&e, 0x2000);
    em_syscall(&e);
    /* mprotect(r12+0x2000, 0x1000, PROT_READ) must return 0 */
    em_mov_rax_imm64(&e, S_mprotect);
    em2(&e, 0x49, 0x8d); em2(&e, 0xbc, 0x24); em_u32(&e, 0x2000);
    em_mov_rsi_imm64(&e, 0x1000);
    em_mov_rdx_imm64(&e, PROT_READ_L);
    em_syscall(&e);
    em2(&e, 0x48, 0x85); em1(&e, 0xc0);
    em2(&e, 0x74, 0x0c);
    em_exit_group_imm(&e, 230);
    /* Verify sentinel byte at [r12+0x2000] is still 0x5A */
    em2(&e, 0x41, 0x0f); em2(&e, 0xb6, 0xbc); em1(&e, 0x24); em_u32(&e, 0x2000);
    em1(&e, 0xb8); em_u32(&e, S_exit_group);
    em_syscall(&e);
    int rc = run_emit(&e, NULL, 0, 0);
    CHECK("REPRO1 MAP_FIXED overlap preserves surviving page & sentinel", rc == 0x5A, rc);
}

/* 11. REPRO2a/2b: RO segment >1 MiB BSS and 32 RW segments each >1 MiB BSS. */
static void test_ro_and_32_bss_segments(void) {
    Emit e = {0};
    em_exit_group_imm(&e, 0);
    /* 2a: RO segment with 2 MiB BSS */
    {
        size_t total = 0x3000;
        uint8_t *img = (uint8_t *)calloc(1, total);
        RwElf64Ehdr eh = {0};
        eh.e_ident[0] = RW_ELF_MAGIC0; eh.e_ident[1] = RW_ELF_MAGIC1;
        eh.e_ident[2] = RW_ELF_MAGIC2; eh.e_ident[3] = RW_ELF_MAGIC3;
        eh.e_ident[4] = RW_ELFCLASS64; eh.e_ident[5] = RW_ELFDATA2LSB; eh.e_ident[6] = RW_EV_CURRENT;
        eh.e_type = RW_ET_DYN; eh.e_machine = RW_EM_X86_64; eh.e_version = RW_EV_CURRENT;
        eh.e_entry = 0x1000; eh.e_phoff = sizeof(eh); eh.e_ehsize = sizeof(eh);
        eh.e_phentsize = sizeof(RwElf64Phdr); eh.e_phnum = 2;
        RwElf64Phdr ph[2] = {0};
        ph[0].p_type = RW_PT_LOAD; ph[0].p_flags = RW_PF_R | RW_PF_X;
        ph[0].p_offset = 0x1000; ph[0].p_vaddr = 0x1000;
        ph[0].p_filesz = e.len; ph[0].p_memsz = e.len; ph[0].p_align = RW_PAGE_SIZE;
        ph[1].p_type = RW_PT_LOAD; ph[1].p_flags = RW_PF_R;
        ph[1].p_offset = 0x2000; ph[1].p_vaddr = 0x2000;
        ph[1].p_filesz = 0x1000; ph[1].p_memsz = 0x1000 + 2ULL * 1024ULL * 1024ULL;
        ph[1].p_align = RW_PAGE_SIZE;
        memcpy(img, &eh, sizeof(eh));
        memcpy(img + sizeof(eh), ph, sizeof(ph));
        memcpy(img + 0x1000, e.buf, e.len);
        const char *argv[] = { "ro_bss.elf", NULL };
        const char *envp[] = { NULL };
        RwRunOptions opts = {0};
        int rc = rw_run_elf(img, total, "ro_bss.elf", 1, argv, envp, &opts);
        free(img);
        CHECK("REPRO2a RO segment >1 MiB BSS loads cleanly", rc == 0, rc);
    }
    /* 2b: 32 RW segments each with 2 MiB BSS (hits RW_MAX_BSS_RANGES == 32) */
    {
        size_t total = 0x3000;
        uint8_t *img = (uint8_t *)calloc(1, total);
        RwElf64Ehdr eh = {0};
        eh.e_ident[0] = RW_ELF_MAGIC0; eh.e_ident[1] = RW_ELF_MAGIC1;
        eh.e_ident[2] = RW_ELF_MAGIC2; eh.e_ident[3] = RW_ELF_MAGIC3;
        eh.e_ident[4] = RW_ELFCLASS64; eh.e_ident[5] = RW_ELFDATA2LSB; eh.e_ident[6] = RW_EV_CURRENT;
        eh.e_type = RW_ET_DYN; eh.e_machine = RW_EM_X86_64; eh.e_version = RW_EV_CURRENT;
        eh.e_entry = 0x1000; eh.e_phoff = sizeof(eh); eh.e_ehsize = sizeof(eh);
        eh.e_phentsize = sizeof(RwElf64Phdr); eh.e_phnum = 33;
        memcpy(img, &eh, sizeof(eh));
        RwElf64Phdr ph0 = {0};
        ph0.p_type = RW_PT_LOAD; ph0.p_flags = RW_PF_R | RW_PF_X;
        ph0.p_offset = 0x1000; ph0.p_vaddr = 0x1000;
        ph0.p_filesz = e.len; ph0.p_memsz = e.len; ph0.p_align = RW_PAGE_SIZE;
        memcpy(img + sizeof(eh), &ph0, sizeof(ph0));
        for (size_t i = 0; i < 32; i++) {
            RwElf64Phdr ph = {0};
            ph.p_type = RW_PT_LOAD; ph.p_flags = RW_PF_R | RW_PF_W;
            ph.p_offset = 0x2000;
            ph.p_vaddr = 0x2000 + i * 0x300000ULL;
            ph.p_filesz = 0x1000;
            ph.p_memsz = 0x200000ULL;
            ph.p_align = RW_PAGE_SIZE;
            memcpy(img + sizeof(eh) + (i + 1) * sizeof(ph), &ph, sizeof(ph));
        }
        memcpy(img + 0x1000, e.buf, e.len);
        const char *argv[] = { "bss32.elf", NULL };
        const char *envp[] = { NULL };
        RwRunOptions opts = {0};
        int rc = rw_run_elf(img, total, "bss32.elf", 1, argv, envp, &opts);
        free(img);
        CHECK("REPRO2b 32 RW >1 MiB BSS segments load cleanly", rc == 0, rc);
    }
}

/* 12. REPRO3: rt_sigprocmask(SIG_SETMASK, p, p, 8) aliasing preserves new mask. */
static void test_sigprocmask_alias(void) {
    uint64_t val = 0x1234;
    Emit e = {0};
    em2(&e, 0x48, 0x8d); em1(&e, 0x35);
    em_u32(&e, (uint32_t)(0x2000ULL - (0x1000ULL + e.len + 4)));
    em2(&e, 0x48, 0x89); em1(&e, 0xf2); /* rdx = rsi */
    em_mov_rax_imm64(&e, S_rt_sigprocmask);
    em_mov_rdi_imm64(&e, 2); /* SIG_SETMASK */
    em_mov_r10_imm64(&e, 8);
    em_syscall(&e);
    /* Query mask into [0x2010] */
    em_mov_rax_imm64(&e, S_rt_sigprocmask);
    em_mov_rdi_imm64(&e, 0);
    em_mov_rsi_imm64(&e, 0);
    em2(&e, 0x48, 0x8d); em1(&e, 0x15);
    em_u32(&e, (uint32_t)(0x2010ULL - (0x1000ULL + e.len + 4)));
    em_mov_r10_imm64(&e, 8);
    em_syscall(&e);
    em2(&e, 0x48, 0x8d); em1(&e, 0x15);
    em_u32(&e, (uint32_t)(0x2010ULL - (0x1000ULL + e.len + 4)));
    em2(&e, 0x48, 0x8b); em1(&e, 0x02); /* mov rax, [rdx] */
    em2(&e, 0x48, 0x3d); em_u32(&e, 0x1234);
    em2(&e, 0x0f, 0x95); em1(&e, 0xc7);
    em2(&e, 0x0f, 0xb6); em1(&e, 0xff);
    em1(&e, 0xb8); em_u32(&e, S_exit_group);
    em_syscall(&e);
    int rc = run_emit(&e, (const uint8_t *)&val, sizeof(val), 0);
    CHECK("REPRO3 rt_sigprocmask set==oldset preserves mask", rc == 0, rc);
}

/* 13. FUTEX_WAKE with val == 0 returns 0. */
static void test_futex_wake_zero(void) {
    Emit e = {0};
    em_mov_rax_imm64(&e, S_futex);
    em2(&e, 0x48, 0x8d); em1(&e, 0x3d);
    em_u32(&e, (uint32_t)(0x2000ULL - (0x1000ULL + e.len + 4)));
    em_mov_rsi_imm64(&e, FUTEX_WAKE_L);
    em_mov_rdx_imm64(&e, 0);
    em_mov_r10_imm64(&e, 0);
    em_syscall(&e);
    em_exit_group_eax(&e);
    int rc = run_emit(&e, NULL, 0, 0);
    CHECK("FUTEX_WAKE(0) returns 0", rc == 0, rc);
}

/* 14. arch_prctl(ARCH_SET_FS, non_canonical) -> -EINVAL (no #GP crash). */
static void test_arch_set_fs_non_canonical(void) {
    const uint64_t bad_addrs[2] = { 0x0000800000000000ULL, 0xFFFF7FFFFFFFFFFFULL };
    for (int i = 0; i < 2; i++) {
        Emit e = {0};
        em_mov_rax_imm64(&e, S_arch_prctl);
        em_mov_rdi_imm64(&e, ARCH_SET_FS_L);
        em_mov_rsi_imm64(&e, bad_addrs[i]);
        em_syscall(&e);
        em_exit_group_neg_rax(&e);
        int rc = run_emit(&e, NULL, 0, 0);
        char label[64];
        snprintf(label, sizeof(label), "ARCH_SET_FS non-canonical [%d] -> -EINVAL", i);
        CHECK(label, rc == E_EINVAL, rc);
    }
}

/* 15. CLONE_PARENT_SETTID + CLONE_CHILD_SETTID + CLONE_CHILD_CLEARTID zero + wake. */
static int run_cleartid_child(void) {
    /* Data page @ 0x2000:
     *   [0x00]: uint32_t parent_tid
     *   [0x04]: uint32_t child_tid (cleared to 0 and woken by kernel on child SYS_exit)
     *   [0x08]: uint32_t child_ran
     *   [0x0c]: uint32_t child_saw_tids_match
     */
    Emit e = {0};
    em2(&e, 0x4c, 0x8d); em1(&e, 0x3d);
    em_u32(&e, (uint32_t)(0x2000ULL - (0x1000ULL + e.len + 4))); /* r15 = 0x2000 */
    /* r12 = mmap(0, 0x10000, RW, PRIV|ANON, -1, 0) */
    em_mov_rax_imm64(&e, S_mmap);
    em_mov_rdi_imm64(&e, 0);
    em_mov_rsi_imm64(&e, 0x10000);
    em_mov_rdx_imm64(&e, PROT_READ_L | PROT_WRITE_L);
    em_mov_r10_imm64(&e, MAP_PRIVATE_L | MAP_ANONYMOUS_L);
    em_mov_r8_imm64(&e, (uint64_t)-1);
    em_mov_r9_imm64(&e, 0);
    em_syscall(&e);
    em2(&e, 0x49, 0x89); em1(&e, 0xc4);
    /* clone(VM|THREAD|PARENT_SETTID|CHILD_SETTID|CHILD_CLEARTID, r12+0xff00, r15, r15+4, 0) */
    em_mov_rax_imm64(&e, S_clone);
    em_mov_rdi_imm64(&e, CLONE_VM_L | CLONE_THREAD_L | CLONE_PARENT_SETTID_L | CLONE_CHILD_SETTID_L | CLONE_CHILD_CLEARTID_L);
    em2(&e, 0x49, 0x8d); em2(&e, 0xb4, 0x24); em_u32(&e, 0xff00);
    em2(&e, 0x4c, 0x89); em1(&e, 0xfa);                         /* rdx = r15 (parent_tid) */
    em4(&e, 0x4d, 0x8d, 0x57, 0x04);                            /* r10 = r15 + 4 (child_tid) */
    em_mov_r8_imm64(&e, 0);
    em_syscall(&e);
    em2(&e, 0x48, 0x85); em1(&e, 0xc0);
    em2(&e, 0x0f, 0x84); size_t jz_child = e.len; em_u32(&e, 0);
    /* parent: verify rax > 0 && parent_tid == rax */
    em2(&e, 0x48, 0x85); em1(&e, 0xc0);
    em2(&e, 0x7f, 0x0c);
    em_exit_group_imm(&e, 240);
    em4(&e, 0x41, 0x3b, 0x07, 0x74);                            /* cmp eax, [r15]; je +12 */
    em1(&e, 0x0c);
    em_exit_group_imm(&e, 241);
    em2(&e, 0x41, 0x89); em1(&e, 0xc5);                         /* r13d = tid */
    /* Wait while [r15+4] != 0 using futex(r15+4, FUTEX_WAIT, r13d, 0) */
    size_t wait_loop = e.len;
    em4(&e, 0x41, 0x8b, 0x57, 0x04);                            /* mov edx, [r15+4] */
    em2(&e, 0x85, 0xd2);                                        /* test edx, edx */
    em2(&e, 0x0f, 0x84); size_t jz_done = e.len; em_u32(&e, 0);
    em_mov_rax_imm64(&e, S_futex);
    em4(&e, 0x49, 0x8d, 0x7f, 0x04);                            /* lea rdi, [r15+4] */
    em_mov_rsi_imm64(&e, FUTEX_WAIT_L);
    em_mov_r10_imm64(&e, 0);
    em_syscall(&e);
    em1(&e, 0xe9); em_u32(&e, (uint32_t)((int32_t)(wait_loop - (e.len + 4))));
    /* done: check child_ran == 1 && child_saw_tids_match == 1 && child_tid == 0 */
    int32_t done_rel = (int32_t)(e.len - (jz_done + 4));
    memcpy(e.buf + jz_done, &done_rel, 4);
    em4(&e, 0x41, 0x8b, 0x47, 0x08);                            /* eax = child_ran */
    em4(&e, 0x41, 0x03, 0x47, 0x0c);                            /* eax += child_saw_tids_match */
    em_exit_group_eax(&e);                                      /* expect 2 */

    /* child: verify [r15] != 0 && [r15] == [r15+4] (populated before ResumeThread!) */
    int32_t child_rel = (int32_t)(e.len - (jz_child + 4));
    memcpy(e.buf + jz_child, &child_rel, 4);
    em2(&e, 0x41, 0x8b); em1(&e, 0x07);                         /* mov eax, [r15] */
    em4(&e, 0x41, 0x3b, 0x47, 0x04);                            /* cmp eax, [r15+4] */
    em2(&e, 0x0f, 0x94); em1(&e, 0xc1);                         /* sete cl */
    em2(&e, 0x0f, 0xb6); em1(&e, 0xc9);                         /* movzx ecx, cl */
    em2(&e, 0x85, 0xc0);                                        /* test eax, eax */
    em2(&e, 0x0f, 0x95); em1(&e, 0xc0);                         /* setne al */
    em2(&e, 0x0f, 0xb6); em1(&e, 0xc0);                         /* movzx eax, al */
    em2(&e, 0x21, 0xc1);                                        /* and ecx, eax */
    em4(&e, 0x41, 0x89, 0x4f, 0x0c);                            /* mov [r15+0xc], ecx */
    em4(&e, 0x41, 0xc7, 0x47, 0x08); em_u32(&e, 1);             /* child_ran = 1 */
    /* Exit thread -> kernel must zero [r15+4] and WakeByAddressAll! */
    em_mov_rax_imm64(&e, S_exit);
    em_mov_rdi_imm64(&e, 0);
    em_syscall(&e);

    uint8_t data[32];
    memset(data, 0, sizeof(data));
    return run_emit(&e, data, sizeof(data), 0);
}

static void test_clone_child_cleartid(void) {
    int rc = run_subprocess_flag("--child-cleartid", 10000);
    CHECK("CLONE_PARENT_SETTID+CHILD_SETTID+CHILD_CLEARTID zero+wake", rc == 2, rc);
}

int main(int argc, char **argv) {
    if (argc >= 2 && strcmp(argv[1], "--child-clone-stress") == 0) {
        return run_clone_stress_child();
    }
    if (argc >= 2 && strcmp(argv[1], "--child-cleartid") == 0) {
        return run_cleartid_child();
    }
    test_map_fixed_zeroing_and_prot();
    test_map_fixed_noreplace();
    test_pread64_semantics();
    test_open_dir_rdonly();
    test_readlink_null();
    test_sigprocmask_rx_oldset();
    test_iov_validation();
    test_negative_tv_nsec();
    test_clone_futex_defer_unmap_stress();
    test_map_fixed_overlap_no_premature_release();
    test_ro_and_32_bss_segments();
    test_sigprocmask_alias();
    test_futex_wake_zero();
    test_arch_set_fs_non_canonical();
    test_clone_child_cleartid();
    printf("\nTOTAL: %d passed, %d failed\n", g_passed, g_failed);
    return g_failed == 0 ? 0 : 1;
}
