#include "../src/bundle_fmt.h"
#include "../src/elf64.h"
#include "../src/win_sys.h"

#include <windows.h>
#include <stdint.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

extern void rw_enter_guest(uint64_t entry_rip, uint64_t guest_rsp, uint64_t *saved_host_rsp);
extern void rw_return_to_host(uint64_t saved_host_rsp, int exit_code) __attribute__((noreturn));

/* Linux x86-64 errno values used in assertions. */
enum {
    T_ENOENT    = 2,
    T_EIO       = 5,
    T_EBADF     = 9,
    T_ENOMEM    = 12,
    T_EACCES    = 13,
    T_EFAULT    = 14,
    T_EEXIST    = 17,
    T_ENOTDIR   = 20,
    T_EINVAL    = 22,
    T_ESPIPE    = 29,
    T_EPIPE     = 32,
    T_ERANGE    = 34,
    T_ENOSYS    = 38,
    T_ENOTEMPTY = 39,
};

static int g_passed = 0;
static int g_failed = 0;

#define CHECK(name, cond) do { \
    if (cond) { \
        printf("PASS: %s\n", (name)); \
        g_passed++; \
    } else { \
        printf("FAIL: %s (line %d)\n", (name), __LINE__); \
        g_failed++; \
    } \
} while (0)

static void test_winerr_to_errno(void) {
    struct {
        uint32_t win_err;
        int expected;
        const char *name;
    } cases[] = {
        { ERROR_FILE_NOT_FOUND,     T_ENOENT,    "ERROR_FILE_NOT_FOUND -> ENOENT" },
        { ERROR_PATH_NOT_FOUND,     T_ENOENT,    "ERROR_PATH_NOT_FOUND -> ENOENT" },
        { ERROR_INVALID_DRIVE,      T_ENOENT,    "ERROR_INVALID_DRIVE -> ENOENT" },
        { ERROR_ACCESS_DENIED,      T_EACCES,    "ERROR_ACCESS_DENIED -> EACCES" },
        { ERROR_SHARING_VIOLATION,  T_EACCES,    "ERROR_SHARING_VIOLATION -> EACCES" },
        { ERROR_FILE_EXISTS,        T_EEXIST,    "ERROR_FILE_EXISTS -> EEXIST" },
        { ERROR_ALREADY_EXISTS,     T_EEXIST,    "ERROR_ALREADY_EXISTS -> EEXIST" },
        { ERROR_INVALID_HANDLE,     T_EBADF,     "ERROR_INVALID_HANDLE -> EBADF" },
        { ERROR_BROKEN_PIPE,        T_EPIPE,     "ERROR_BROKEN_PIPE -> EPIPE" },
        { ERROR_NO_DATA,            T_EPIPE,     "ERROR_NO_DATA -> EPIPE" },
        { ERROR_PIPE_NOT_CONNECTED, T_EPIPE,     "ERROR_PIPE_NOT_CONNECTED -> EPIPE" },
        { ERROR_DIR_NOT_EMPTY,      T_ENOTEMPTY, "ERROR_DIR_NOT_EMPTY -> ENOTEMPTY" },
        { ERROR_DIRECTORY,          T_ENOTDIR,   "ERROR_DIRECTORY -> ENOTDIR" },
        { ERROR_NOT_ENOUGH_MEMORY,  T_ENOMEM,    "ERROR_NOT_ENOUGH_MEMORY -> ENOMEM" },
        { ERROR_OUTOFMEMORY,        T_ENOMEM,    "ERROR_OUTOFMEMORY -> ENOMEM" },
        { ERROR_DISK_FULL,          28,          "ERROR_DISK_FULL -> ENOSPC" },
        { ERROR_HANDLE_DISK_FULL,   28,          "ERROR_HANDLE_DISK_FULL -> ENOSPC" },
        { ERROR_SEEK,               T_EINVAL,    "ERROR_SEEK -> EINVAL" },
        { ERROR_NEGATIVE_SEEK,      T_EINVAL,    "ERROR_NEGATIVE_SEEK -> EINVAL" },
        { ERROR_INVALID_PARAMETER,  T_EINVAL,    "ERROR_INVALID_PARAMETER -> EINVAL" },
        { ERROR_INVALID_NAME,       T_EINVAL,    "ERROR_INVALID_NAME -> EINVAL" },
        { 0u,                       T_EIO,       "unknown 0 -> EIO" },
        { 0x12345678u,              T_EIO,       "unknown 0x12345678 -> EIO" },
        { 0xFFFFFFFFu,              T_EIO,       "unknown 0xFFFFFFFF -> EIO" },
    };
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        int got = rw_winerr_to_errno(cases[i].win_err);
        if (got != cases[i].expected) {
            printf("FAIL: %s (got %d, expected %d)\n", cases[i].name, got, cases[i].expected);
            g_failed++;
        } else {
            printf("PASS: %s\n", cases[i].name);
            g_passed++;
        }
    }
}

static void test_translate_linux_path(void) {
    char buf[1024];
    const char *self = "C:\\Program Files\\rattle-win\\app.exe";

    /* Null & zero-capacity guards */
    memset(buf, 0xCC, sizeof(buf));
    CHECK("translate NULL path", !rw_translate_linux_path(NULL, self, buf, sizeof(buf)));
    CHECK("translate NULL out", !rw_translate_linux_path("a/b", self, NULL, sizeof(buf)));
    CHECK("translate cap=0", !rw_translate_linux_path("a/b", self, buf, 0) && (unsigned char)buf[0] == 0xCC);

    /* /dev/null exact boundary & canary */
    memset(buf, 0xAA, sizeof(buf));
    CHECK("translate /dev/null cap=3 fails", !rw_translate_linux_path("/dev/null", self, buf, 3));
    CHECK("translate /dev/null canary untouched on fail", (unsigned char)buf[3] == 0xAA);
    memset(buf, 0xAA, sizeof(buf));
    CHECK("translate /dev/null cap=4 exact", rw_translate_linux_path("/dev/null", self, buf, 4) && strcmp(buf, "NUL") == 0);
    CHECK("translate /dev/null canary untouched on pass", (unsigned char)buf[4] == 0xAA);
    CHECK("translate /dev/null/extra not NUL", rw_translate_linux_path("/dev/null/extra", self, buf, sizeof(buf)) && strcmp(buf, "\\dev\\null\\extra") == 0);

    /* /proc/self/exe */
    size_t slen = strlen(self);
    memset(buf, 0xBB, sizeof(buf));
    CHECK("translate /proc/self/exe short cap fails", !rw_translate_linux_path("/proc/self/exe", self, buf, slen));
    CHECK("translate /proc/self/exe exact cap succeeds", rw_translate_linux_path("/proc/self/exe", self, buf, slen + 1) && strcmp(buf, self) == 0);
    CHECK("translate /proc/self/exe canary untouched", (unsigned char)buf[slen + 1] == 0xBB);
    CHECK("translate /proc/self/exe NULL self fallback", rw_translate_linux_path("/proc/self/exe", NULL, buf, sizeof(buf)) && strcmp(buf, "\\proc\\self\\exe") == 0);
    CHECK("translate /proc/self/exe empty self fallback", rw_translate_linux_path("/proc/self/exe", "", buf, sizeof(buf)) && strcmp(buf, "\\proc\\self\\exe") == 0);
    CHECK("translate /proc/self/exe/sub no substitute", rw_translate_linux_path("/proc/self/exe/sub", self, buf, sizeof(buf)) && strcmp(buf, "\\proc\\self\\exe\\sub") == 0);

    /* Empty string */
    memset(buf, 0xDD, sizeof(buf));
    CHECK("translate empty cap=1", rw_translate_linux_path("", self, buf, 1) && buf[0] == '\0' && (unsigned char)buf[1] == 0xDD);

    /* Slash conversions, spaces, quotes, UTF-8 */
    CHECK("translate relative slashes", rw_translate_linux_path("a/b/c.txt", self, buf, sizeof(buf)) && strcmp(buf, "a\\b\\c.txt") == 0);
    CHECK("translate drive path slashes", rw_translate_linux_path("C:/Users/test/file.txt", self, buf, sizeof(buf)) && strcmp(buf, "C:\\Users\\test\\file.txt") == 0);
    CHECK("translate root slash", rw_translate_linux_path("/", self, buf, sizeof(buf)) && strcmp(buf, "\\") == 0);
    CHECK("translate UNC double slash", rw_translate_linux_path("//srv/share/x", self, buf, sizeof(buf)) && strcmp(buf, "\\\\srv\\share\\x") == 0);
    CHECK("translate trailing slash", rw_translate_linux_path("dir/sub/", self, buf, sizeof(buf)) && strcmp(buf, "dir\\sub\\") == 0);
    CHECK("translate backslashes preserved", rw_translate_linux_path("C:\\already\\win", self, buf, sizeof(buf)) && strcmp(buf, "C:\\already\\win") == 0);
    const char *utf8 = "dir/caf\xc3\xa9/a \"b\".txt";
    const char *utf8_exp = "dir\\caf\xc3\xa9\\a \"b\".txt";
    CHECK("translate utf8 + quotes + space", rw_translate_linux_path(utf8, self, buf, sizeof(buf)) && strcmp(buf, utf8_exp) == 0);

    /* Exact boundary on regular path */
    memset(buf, 0xEE, sizeof(buf));
    CHECK("translate regular short cap fails", !rw_translate_linux_path("a/b/c", self, buf, 5));
    CHECK("translate regular exact cap passes", rw_translate_linux_path("a/b/c", self, buf, 6) && strcmp(buf, "a\\b\\c") == 0 && (unsigned char)buf[6] == 0xEE);

    /* Long path (> MAX_PATH) */
    char long_in[601];
    memset(long_in, 'x', 600);
    long_in[100] = '/';
    long_in[300] = '/';
    long_in[600] = '\0';
    CHECK("translate 600-byte path cap=600 fails", !rw_translate_linux_path(long_in, self, buf, 600));
    CHECK("translate 600-byte path cap=601 passes", rw_translate_linux_path(long_in, self, buf, 601) && buf[100] == '\\' && buf[300] == '\\' && buf[600] == '\0');

    /* In-place aliasing for slash translation */
    char alias[] = "one/two/three";
    CHECK("translate in-place alias", rw_translate_linux_path(alias, self, alias, sizeof(alias)) && strcmp(alias, "one\\two\\three") == 0);
}

static void test_bundle_fmt_helpers(void) {
    CHECK("sizeof(RwBundleFooter) == 40", sizeof(RwBundleFooter) == 40);
    CHECK("fnv1a64 empty", rw_fnv1a64((const uint8_t *)"", 0) == 14695981039346656037ULL);
    CHECK("fnv1a64 'a'", rw_fnv1a64((const uint8_t *)"a", 1) == 0xaf63dc4c8601ec8cULL);
    CHECK("fnv1a64 'foobar'", rw_fnv1a64((const uint8_t *)"foobar", 6) == 0x85944171f73967e8ULL);
    const uint8_t bin[] = { 0x00, 0xFF, 0x00, 0x01 };
    uint64_t h1 = rw_fnv1a64(bin, sizeof(bin));
    uint64_t h2 = rw_fnv1a64(bin, sizeof(bin) - 1);
    CHECK("fnv1a64 binary bytes differ", h1 != h2);
}

/* Direct test of trampoline.S ABI contract (MS x64 -> SysV entry -> rw_return_to_host). */
static uint64_t g_saved_rsp_slot __attribute__((used)) = 0;
static uint64_t g_seen_guest_rsp __attribute__((used)) = 0;
static uint64_t g_seen_gpr_or __attribute__((used)) = 0;
static uint64_t g_tramp_entry __attribute__((used)) = 0;
static uint64_t g_tramp_guest_rsp __attribute__((used)) = 0;
static uint64_t g_tramp_fn __attribute__((used)) = 0;
static int g_tramp_ret __attribute__((used)) = -1;
static uint64_t g_gprs_before[8] __attribute__((used));
static uint64_t g_gprs_after[8] __attribute__((used));
static uint64_t g_xmm_before[20] __attribute__((used));
static uint64_t g_xmm_after[20] __attribute__((used));

static void __attribute__((naked)) fake_guest_entry(void) {
    __asm__ volatile(
        /* Record guest RSP and OR of all regs required to be zero (except rax). */
        "movq %%rsp, g_seen_guest_rsp(%%rip)\n\t"
        "xorq %%rax, %%rax\n\t"
        "orq  %%rbx, %%rax\n\t"
        "orq  %%rcx, %%rax\n\t"
        "orq  %%rdx, %%rax\n\t"
        "orq  %%rsi, %%rax\n\t"
        "orq  %%rdi, %%rax\n\t"
        "orq  %%rbp, %%rax\n\t"
        "orq  %%r8,  %%rax\n\t"
        "orq  %%r9,  %%rax\n\t"
        "orq  %%r10, %%rax\n\t"
        "orq  %%r11, %%rax\n\t"
        "orq  %%r12, %%rax\n\t"
        "orq  %%r13, %%rax\n\t"
        "orq  %%r14, %%rax\n\t"
        "orq  %%r15, %%rax\n\t"
        "movq %%rax, g_seen_gpr_or(%%rip)\n\t"
        /* Clobber every MS x64 callee-saved GPR and XMM6..XMM15. */
        "movq $0x1111111111111111, %%rbx\n\t"
        "movq $0x2222222222222222, %%rbp\n\t"
        "movq $0x3333333333333333, %%rdi\n\t"
        "movq $0x4444444444444444, %%rsi\n\t"
        "movq $0x5555555555555555, %%r12\n\t"
        "movq $0x6666666666666666, %%r13\n\t"
        "movq $0x7777777777777777, %%r14\n\t"
        "movq $0x8888888888888888, %%r15\n\t"
        "pcmpeqd %%xmm6,  %%xmm6\n\t"
        "pcmpeqd %%xmm7,  %%xmm7\n\t"
        "pcmpeqd %%xmm8,  %%xmm8\n\t"
        "pcmpeqd %%xmm9,  %%xmm9\n\t"
        "pcmpeqd %%xmm10, %%xmm10\n\t"
        "pcmpeqd %%xmm11, %%xmm11\n\t"
        "pcmpeqd %%xmm12, %%xmm12\n\t"
        "pcmpeqd %%xmm13, %%xmm13\n\t"
        "pcmpeqd %%xmm14, %%xmm14\n\t"
        "pcmpeqd %%xmm15, %%xmm15\n\t"
        /* Return to host via rw_return_to_host(g_saved_rsp_slot, 77). */
        "movq g_saved_rsp_slot(%%rip), %%rcx\n\t"
        "movl $77, %%edx\n\t"
        "jmp  rw_return_to_host\n\t"
        ::: "memory"
    );
}

static void test_trampoline_abi(void) {
    static uint8_t fake_stack[4096] __attribute__((aligned(16)));
    uint64_t guest_rsp = (uint64_t)(uintptr_t)(fake_stack + sizeof(fake_stack) - 64);

    static const uint64_t gprs_init[8] = {
        0xA1A2A3A4A5A6A7A8ULL, 0xB1B2B3B4B5B6B7B8ULL,
        0xC1C2C3C4C5C6C7C8ULL, 0xD1D2D3D4D5D6D7D8ULL,
        0xE1E2E3E4E5E6E7E8ULL, 0xF1F2F3F4F5F6F7F8ULL,
        0x0123456789ABCDEFULL, 0xFEDCBA9876543210ULL
    };
    memcpy(g_gprs_before, gprs_init, sizeof(gprs_init));
    memset(g_gprs_after, 0, sizeof(g_gprs_after));
    for (int i = 0; i < 20; i++) {
        g_xmm_before[i] = 0xCAFEBABE00000000ULL ^ (uint64_t)i * 0x11111111ULL;
    }
    memset(g_xmm_after, 0, sizeof(g_xmm_after));

    g_tramp_entry = (uint64_t)(uintptr_t)&fake_guest_entry;
    g_tramp_guest_rsp = guest_rsp;
    g_tramp_fn = (uint64_t)(uintptr_t)&rw_enter_guest;
    g_tramp_ret = -1;

    __asm__ volatile(
        /* Save host's own callee-saved regs around the sentinel clobber. */
        "pushq %%rbx\n\t"
        "pushq %%rbp\n\t"
        "pushq %%rdi\n\t"
        "pushq %%rsi\n\t"
        "pushq %%r12\n\t"
        "pushq %%r13\n\t"
        "pushq %%r14\n\t"
        "pushq %%r15\n\t"
        "subq  $168, %%rsp\n\t"
        "movdqu %%xmm6,   0(%%rsp)\n\t"
        "movdqu %%xmm7,  16(%%rsp)\n\t"
        "movdqu %%xmm8,  32(%%rsp)\n\t"
        "movdqu %%xmm9,  48(%%rsp)\n\t"
        "movdqu %%xmm10, 64(%%rsp)\n\t"
        "movdqu %%xmm11, 80(%%rsp)\n\t"
        "movdqu %%xmm12, 96(%%rsp)\n\t"
        "movdqu %%xmm13, 112(%%rsp)\n\t"
        "movdqu %%xmm14, 128(%%rsp)\n\t"
        "movdqu %%xmm15, 144(%%rsp)\n\t"
        /* Load sentinel values into callee-saved regs + XMM6..15. */
        "leaq   g_gprs_before(%%rip), %%rax\n\t"
        "movq   0(%%rax), %%rbx\n\t"
        "movq   8(%%rax), %%rbp\n\t"
        "movq  16(%%rax), %%rdi\n\t"
        "movq  24(%%rax), %%rsi\n\t"
        "movq  32(%%rax), %%r12\n\t"
        "movq  40(%%rax), %%r13\n\t"
        "movq  48(%%rax), %%r14\n\t"
        "movq  56(%%rax), %%r15\n\t"
        "leaq   g_xmm_before(%%rip), %%rax\n\t"
        "movdqu   0(%%rax), %%xmm6\n\t"
        "movdqu  16(%%rax), %%xmm7\n\t"
        "movdqu  32(%%rax), %%xmm8\n\t"
        "movdqu  48(%%rax), %%xmm9\n\t"
        "movdqu  64(%%rax), %%xmm10\n\t"
        "movdqu  80(%%rax), %%xmm11\n\t"
        "movdqu  96(%%rax), %%xmm12\n\t"
        "movdqu 112(%%rax), %%xmm13\n\t"
        "movdqu 128(%%rax), %%xmm14\n\t"
        "movdqu 144(%%rax), %%xmm15\n\t"
        /* Call rw_enter_guest(fake_guest_entry, guest_rsp, &g_saved_rsp_slot) with 32B shadow space. */
        "subq  $32, %%rsp\n\t"
        "movq  g_tramp_entry(%%rip), %%rcx\n\t"
        "movq  g_tramp_guest_rsp(%%rip), %%rdx\n\t"
        "leaq  g_saved_rsp_slot(%%rip), %%r8\n\t"
        "movq  g_tramp_fn(%%rip), %%rax\n\t"
        "call  *%%rax\n\t"
        "addq  $32, %%rsp\n\t"
        "movl  %%eax, g_tramp_ret(%%rip)\n\t"
        /* Capture callee-saved regs + XMM6..15 after rw_return_to_host. */
        "leaq   g_gprs_after(%%rip), %%rax\n\t"
        "movq   %%rbx,  0(%%rax)\n\t"
        "movq   %%rbp,  8(%%rax)\n\t"
        "movq   %%rdi, 16(%%rax)\n\t"
        "movq   %%rsi, 24(%%rax)\n\t"
        "movq   %%r12, 32(%%rax)\n\t"
        "movq   %%r13, 40(%%rax)\n\t"
        "movq   %%r14, 48(%%rax)\n\t"
        "movq   %%r15, 56(%%rax)\n\t"
        "leaq   g_xmm_after(%%rip), %%rax\n\t"
        "movdqu %%xmm6,   0(%%rax)\n\t"
        "movdqu %%xmm7,  16(%%rax)\n\t"
        "movdqu %%xmm8,  32(%%rax)\n\t"
        "movdqu %%xmm9,  48(%%rax)\n\t"
        "movdqu %%xmm10, 64(%%rax)\n\t"
        "movdqu %%xmm11, 80(%%rax)\n\t"
        "movdqu %%xmm12, 96(%%rax)\n\t"
        "movdqu %%xmm13, 112(%%rax)\n\t"
        "movdqu %%xmm14, 128(%%rax)\n\t"
        "movdqu %%xmm15, 144(%%rax)\n\t"
        /* Restore host callee-saved regs. */
        "movdqu   0(%%rsp), %%xmm6\n\t"
        "movdqu  16(%%rsp), %%xmm7\n\t"
        "movdqu  32(%%rsp), %%xmm8\n\t"
        "movdqu  48(%%rsp), %%xmm9\n\t"
        "movdqu  64(%%rsp), %%xmm10\n\t"
        "movdqu  80(%%rsp), %%xmm11\n\t"
        "movdqu  96(%%rsp), %%xmm12\n\t"
        "movdqu 112(%%rsp), %%xmm13\n\t"
        "movdqu 128(%%rsp), %%xmm14\n\t"
        "movdqu 144(%%rsp), %%xmm15\n\t"
        "addq  $168, %%rsp\n\t"
        "popq  %%r15\n\t"
        "popq  %%r14\n\t"
        "popq  %%r13\n\t"
        "popq  %%r12\n\t"
        "popq  %%rsi\n\t"
        "popq  %%rdi\n\t"
        "popq  %%rbp\n\t"
        "popq  %%rbx\n\t"
        ::: "rax", "rcx", "rdx", "r8", "r9", "r10", "r11", "cc", "memory"
    );

    CHECK("trampoline return code == 77", g_tramp_ret == 77);
    CHECK("trampoline guest RSP exact & 16B aligned", g_seen_guest_rsp == guest_rsp && (g_seen_guest_rsp % 16) == 0);
    CHECK("trampoline guest GPRs zeroed", g_seen_gpr_or == 0);
    CHECK("trampoline MS x64 callee-saved GPRs preserved", memcmp(g_gprs_before, g_gprs_after, sizeof(g_gprs_before)) == 0);
    CHECK("trampoline XMM6..XMM15 preserved", memcmp(g_xmm_before, g_xmm_after, sizeof(g_xmm_before)) == 0);
}

/* Build a minimal valid static-PIE ELF64 x86-64 image around arbitrary code bytes. */
static uint8_t *build_min_elf(const uint8_t *code, size_t code_len, size_t *out_len) {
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
    /* Segment 0: RX code at vaddr 0x1000 */
    ph[0].p_type = RW_PT_LOAD;
    ph[0].p_flags = RW_PF_R | RW_PF_X;
    ph[0].p_offset = code_off;
    ph[0].p_vaddr = code_off;
    ph[0].p_filesz = code_len;
    ph[0].p_memsz = code_len;
    ph[0].p_align = RW_PAGE_SIZE;
    /* Segment 1: RW scratch page at vaddr 0x2000 */
    ph[1].p_type = RW_PT_LOAD;
    ph[1].p_flags = RW_PF_R | RW_PF_W;
    ph[1].p_offset = data_off;
    ph[1].p_vaddr = data_off;
    ph[1].p_filesz = 0x1000;
    ph[1].p_memsz = 0x1000;
    ph[1].p_align = RW_PAGE_SIZE;
    memcpy(img + sizeof(RwElf64Ehdr), ph, sizeof(ph));
    memcpy(img + code_off, code, code_len);

    *out_len = total;
    return img;
}

static int run_code_elf(const uint8_t *code, size_t code_len) {
    size_t elen = 0;
    uint8_t *elf = build_min_elf(code, code_len, &elen);
    if (!elf) return -999;
    const char *argv[] = { "mem.elf", NULL };
    const char *envp[] = { NULL };
    RwRunOptions opts = { .trace_syscalls = false, .strict_syscalls = false };
    int rc = rw_run_elf(elf, elen, "mem.elf", 1, argv, envp, &opts);
    free(elf);
    return rc;
}

static void test_runtime_adversarial_syscalls(void) {
    /* 1. rt_sigprocmask(3, stack_addr, NULL, 8) must return -EINVAL (-22).
     *    Code: mov eax, 14; mov edi, 3; mov rsi, rsp; xor edx, edx; mov r10d, 8; syscall;
     *          neg eax; mov edi, eax; mov eax, 231; syscall */
    const uint8_t sig_valid_probe[] = {
        0xb8, 0x0e, 0x00, 0x00, 0x00,             /* mov eax, 14 (rt_sigprocmask) */
        0xbf, 0x03, 0x00, 0x00, 0x00,             /* mov edi, 3 (invalid how) */
        0x48, 0x89, 0xe6,                         /* mov rsi, rsp */
        0x31, 0xd2,                               /* xor edx, edx */
        0x41, 0xba, 0x08, 0x00, 0x00, 0x00,       /* mov r10d, 8 */
        0x0f, 0x05,                               /* syscall */
        0xf7, 0xd8,                               /* neg eax */
        0x89, 0xc7,                               /* mov edi, eax */
        0xb8, 0xe7, 0x00, 0x00, 0x00,             /* mov eax, 231 (exit_group) */
        0x0f, 0x05                                /* syscall */
    };
    CHECK("rt_sigprocmask probe on valid stack -> -EINVAL", run_code_elf(sig_valid_probe, sizeof(sig_valid_probe)) == T_EINVAL);

    /* 2. rt_sigprocmask(3, 0xdeadbeef0000, NULL, 8) must return -EFAULT (-14). */
    const uint8_t sig_bad_probe[] = {
        0xb8, 0x0e, 0x00, 0x00, 0x00,
        0xbf, 0x03, 0x00, 0x00, 0x00,
        0x48, 0xbe, 0x00, 0x00, 0xef, 0xbe, 0xad, 0xde, 0x00, 0x00, /* movabs rsi, 0xdeadbeef0000 */
        0x31, 0xd2,
        0x41, 0xba, 0x08, 0x00, 0x00, 0x00,
        0x0f, 0x05,
        0xf7, 0xd8,
        0x89, 0xc7,
        0xb8, 0xe7, 0x00, 0x00, 0x00,
        0x0f, 0x05
    };
    CHECK("rt_sigprocmask probe on unmapped addr -> -EFAULT", run_code_elf(sig_bad_probe, sizeof(sig_bad_probe)) == T_EFAULT);

    /* 3. rt_sigprocmask(0, NULL, 0xdeadbeef0000, 8) must return -EFAULT (-14). */
    const uint8_t sig_bad_oldset[] = {
        0xb8, 0x0e, 0x00, 0x00, 0x00,
        0x31, 0xff,
        0x31, 0xf6,
        0x48, 0xba, 0x00, 0x00, 0xef, 0xbe, 0xad, 0xde, 0x00, 0x00, /* movabs rdx, 0xdeadbeef0000 */
        0x41, 0xba, 0x08, 0x00, 0x00, 0x00,
        0x0f, 0x05,
        0xf7, 0xd8,
        0x89, 0xc7,
        0xb8, 0xe7, 0x00, 0x00, 0x00,
        0x0f, 0x05
    };
    CHECK("rt_sigprocmask invalid oldset -> -EFAULT", run_code_elf(sig_bad_oldset, sizeof(sig_bad_oldset)) == T_EFAULT);

    /* 4. mmap overflow len = UINT64_MAX - 10 -> -ENOMEM (-12). */
    const uint8_t mmap_ovf[] = {
        0xb8, 0x09, 0x00, 0x00, 0x00,             /* mov eax, 9 (mmap) */
        0x31, 0xff,                               /* xor edi, edi */
        0x48, 0xc7, 0xc6, 0xf5, 0xff, 0xff, 0xff, /* mov rsi, -11 */
        0xba, 0x03, 0x00, 0x00, 0x00,             /* mov edx, 3 (RW) */
        0x41, 0xba, 0x22, 0x00, 0x00, 0x00,       /* mov r10d, 0x22 (PRIV|ANON) */
        0x49, 0xc7, 0xc0, 0xff, 0xff, 0xff, 0xff, /* mov r8, -1 */
        0x45, 0x31, 0xc9,                         /* xor r9d, r9d */
        0x0f, 0x05,
        0xf7, 0xd8,
        0x89, 0xc7,
        0xb8, 0xe7, 0x00, 0x00, 0x00,
        0x0f, 0x05
    };
    CHECK("mmap len overflow -> -ENOMEM", run_code_elf(mmap_ovf, sizeof(mmap_ovf)) == T_ENOMEM);

    /* 5. munmap len overflow -> -EINVAL (-22). */
    const uint8_t munmap_ovf[] = {
        0xb8, 0x0b, 0x00, 0x00, 0x00,             /* mov eax, 11 (munmap) */
        0xbf, 0x00, 0x10, 0x00, 0x00,             /* mov edi, 0x1000 */
        0x48, 0xc7, 0xc6, 0xff, 0xff, 0xff, 0xff, /* mov rsi, -1 */
        0x0f, 0x05,
        0xf7, 0xd8,
        0x89, 0xc7,
        0xb8, 0xe7, 0x00, 0x00, 0x00,
        0x0f, 0x05
    };
    CHECK("munmap len overflow -> -EINVAL", run_code_elf(munmap_ovf, sizeof(munmap_ovf)) == T_EINVAL);

    /* 6. mmap(3 * 4096) + middle-page munmap split + verify outer pages survive. */
    const uint8_t mmap_split[] = {
        /* mmap(0, 12288, RW, PRIV|ANON, -1, 0) */
        0xb8, 0x09, 0x00, 0x00, 0x00,
        0x31, 0xff,
        0xbe, 0x00, 0x30, 0x00, 0x00,             /* rsi = 0x3000 */
        0xba, 0x03, 0x00, 0x00, 0x00,
        0x41, 0xba, 0x22, 0x00, 0x00, 0x00,
        0x49, 0xc7, 0xc0, 0xff, 0xff, 0xff, 0xff,
        0x45, 0x31, 0xc9,
        0x0f, 0x05,
        0x49, 0x89, 0xc4,                         /* mov r12, rax */
        /* Write markers to page 0 and page 2 */
        0x41, 0xc6, 0x04, 0x24, 0x55,             /* mov byte ptr [r12], 0x55 */
        0x41, 0xc6, 0x84, 0x24, 0x00, 0x20, 0x00, 0x00, 0xaa, /* mov byte ptr [r12+0x2000], 0xaa */
        /* munmap(r12 + 0x1000, 0x1000) */
        0xb8, 0x0b, 0x00, 0x00, 0x00,
        0x49, 0x8d, 0xbc, 0x24, 0x00, 0x10, 0x00, 0x00, /* lea rdi, [r12+0x1000] */
        0xbe, 0x00, 0x10, 0x00, 0x00,
        0x0f, 0x05,
        /* Verify [r12] == 0x55 and [r12+0x2000] == 0xaa */
        0x41, 0x0f, 0xb6, 0x1c, 0x24,             /* movzx ebx, byte ptr [r12] */
        0x41, 0x0f, 0xb6, 0x8c, 0x24, 0x00, 0x20, 0x00, 0x00, /* movzx ecx, byte ptr [r12+0x2000] */
        0x01, 0xcb,                               /* add ebx, ecx -> 0x55 + 0xaa = 0xff */
        /* munmap(r12, 0x1000) then munmap(r12+0x2000, 0x1000) */
        0xb8, 0x0b, 0x00, 0x00, 0x00,
        0x4c, 0x89, 0xe7,                         /* mov rdi, r12 */
        0xbe, 0x00, 0x10, 0x00, 0x00,
        0x0f, 0x05,
        0xb8, 0x0b, 0x00, 0x00, 0x00,
        0x49, 0x8d, 0xbc, 0x24, 0x00, 0x20, 0x00, 0x00,
        0xbe, 0x00, 0x10, 0x00, 0x00,
        0x0f, 0x05,
        0x89, 0xdf,                               /* mov edi, ebx */
        0xb8, 0xe7, 0x00, 0x00, 0x00,
        0x0f, 0x05
    };
    CHECK("mmap 3-page + middle munmap split preserves outer pages", run_code_elf(mmap_split, sizeof(mmap_split)) == 0xff);

    /* 7. dup3(1, 1, 0) -> -EINVAL (-22), close(999) -> -EBADF (-9), getcwd(NULL, 16) -> -EINVAL (-22). */
    const uint8_t dup3_same[] = {
        0xb8, 0x24, 0x01, 0x00, 0x00,             /* mov eax, 292 (dup3) */
        0xbf, 0x01, 0x00, 0x00, 0x00,
        0xbe, 0x01, 0x00, 0x00, 0x00,
        0x31, 0xd2,
        0x0f, 0x05,
        0xf7, 0xd8,
        0x89, 0xc7,
        0xb8, 0xe7, 0x00, 0x00, 0x00,
        0x0f, 0x05
    };
    CHECK("dup3(1, 1, 0) -> -EINVAL", run_code_elf(dup3_same, sizeof(dup3_same)) == T_EINVAL);

    const uint8_t close_bad[] = {
        0xb8, 0x03, 0x00, 0x00, 0x00,             /* mov eax, 3 (close) */
        0xbf, 0xe7, 0x03, 0x00, 0x00,             /* mov edi, 999 */
        0x0f, 0x05,
        0xf7, 0xd8,
        0x89, 0xc7,
        0xb8, 0xe7, 0x00, 0x00, 0x00,
        0x0f, 0x05
    };
    CHECK("close(999) -> -EBADF", run_code_elf(close_bad, sizeof(close_bad)) == T_EBADF);

    const uint8_t getcwd_null[] = {
        0xb8, 0x4f, 0x00, 0x00, 0x00,             /* mov eax, 79 (getcwd) */
        0x31, 0xff,
        0xbe, 0x10, 0x00, 0x00, 0x00,
        0x0f, 0x05,
        0xf7, 0xd8,
        0x89, 0xc7,
        0xb8, 0xe7, 0x00, 0x00, 0x00,
        0x0f, 0x05
    };
    /* Linux x86-64 raw getcwd(NULL, 16) returns -EFAULT (14). */
    CHECK("getcwd(NULL, 16) -> -EFAULT", run_code_elf(getcwd_null, sizeof(getcwd_null)) == 14);

    /* 8. mmap(MAP_FIXED, unaligned) -> -EINVAL (-22), file-backed mmap -> -ENOSYS (-38). */
    const uint8_t mmap_unaligned[] = {
        0xb8, 0x09, 0x00, 0x00, 0x00,
        0xbf, 0x01, 0x10, 0x00, 0x00,             /* rdi = 0x1001 */
        0xbe, 0x00, 0x10, 0x00, 0x00,
        0xba, 0x03, 0x00, 0x00, 0x00,
        0x41, 0xba, 0x32, 0x00, 0x00, 0x00,       /* MAP_PRIVATE|MAP_ANONYMOUS|MAP_FIXED */
        0x49, 0xc7, 0xc0, 0xff, 0xff, 0xff, 0xff,
        0x45, 0x31, 0xc9,
        0x0f, 0x05,
        0xf7, 0xd8,
        0x89, 0xc7,
        0xb8, 0xe7, 0x00, 0x00, 0x00,
        0x0f, 0x05
    };
    CHECK("mmap(MAP_FIXED, unaligned) -> -EINVAL", run_code_elf(mmap_unaligned, sizeof(mmap_unaligned)) == T_EINVAL);

    const uint8_t mmap_file[] = {
        0xb8, 0x09, 0x00, 0x00, 0x00,
        0x31, 0xff,
        0xbe, 0x00, 0x10, 0x00, 0x00,
        0xba, 0x01, 0x00, 0x00, 0x00,
        0x41, 0xba, 0x02, 0x00, 0x00, 0x00,       /* MAP_PRIVATE only */
        0x49, 0xc7, 0xc0, 0x03, 0x00, 0x00, 0x00,
        0x45, 0x31, 0xc9,
        0x0f, 0x05,
        0xf7, 0xd8,
        0x89, 0xc7,
        0xb8, 0xe7, 0x00, 0x00, 0x00,
        0x0f, 0x05
    };
    CHECK("mmap(file-backed) -> -ENOSYS", run_code_elf(mmap_file, sizeof(mmap_file)) == T_ENOSYS);
}

int main(void) {
    test_winerr_to_errno();
    test_translate_linux_path();
    test_bundle_fmt_helpers();
    test_trampoline_abi();
    test_runtime_adversarial_syscalls();
    printf("\nTOTAL: %d passed, %d failed\n", g_passed, g_failed);
    return g_failed == 0 ? 0 : 1;
}
