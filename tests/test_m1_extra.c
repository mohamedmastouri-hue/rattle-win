#include "../src/elf64.h"
#include "../src/x86_scan.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_checks = 0;
static int g_fails = 0;

#define CHECK(cond, fmt, ...)                                                      \
    do {                                                                           \
        g_checks++;                                                                \
        if (!(cond)) {                                                             \
            g_fails++;                                                             \
            fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__,         \
                    ##__VA_ARGS__);                                                \
        }                                                                          \
    } while (0)

static uint8_t *read_file_all(const char *path, size_t *out_len) {
    FILE *f = fopen(path, "rb");
    if (!f) return NULL;
    if (fseek(f, 0, SEEK_END) != 0) { fclose(f); return NULL; }
    long sz = ftell(f);
    if (sz < 0) { fclose(f); return NULL; }
    rewind(f);
    uint8_t *buf = (uint8_t *)malloc((size_t)sz);
    if (!buf) { fclose(f); return NULL; }
    if ((size_t)sz > 0 && fread(buf, 1, (size_t)sz, f) != (size_t)sz) {
        free(buf);
        fclose(f);
        return NULL;
    }
    fclose(f);
    *out_len = (size_t)sz;
    return buf;
}

static void init_ehdr(uint8_t *buf, size_t sz, uint16_t type, uint64_t entry, uint16_t phnum) {
    memset(buf, 0, sz);
    RwElf64Ehdr eh;
    memset(&eh, 0, sizeof(eh));
    eh.e_ident[0] = 0x7f;
    eh.e_ident[1] = 'E';
    eh.e_ident[2] = 'L';
    eh.e_ident[3] = 'F';
    eh.e_ident[4] = RW_ELFCLASS64;
    eh.e_ident[5] = RW_ELFDATA2LSB;
    eh.e_ident[6] = RW_EV_CURRENT;
    eh.e_type = type;
    eh.e_machine = RW_EM_X86_64;
    eh.e_version = RW_EV_CURRENT;
    eh.e_entry = entry;
    eh.e_phoff = sizeof(RwElf64Ehdr);
    eh.e_ehsize = sizeof(RwElf64Ehdr);
    eh.e_phentsize = sizeof(RwElf64Phdr);
    eh.e_phnum = phnum;
    memcpy(buf, &eh, sizeof(eh));
}

static void set_phdr(uint8_t *buf, size_t idx, const RwElf64Phdr *ph) {
    memcpy(buf + sizeof(RwElf64Ehdr) + idx * sizeof(RwElf64Phdr), ph, sizeof(*ph));
}

static RwElf64Phdr make_load(uint32_t flags, uint64_t off, uint64_t vaddr,
                             uint64_t filesz, uint64_t memsz, uint64_t align) {
    RwElf64Phdr ph;
    memset(&ph, 0, sizeof(ph));
    ph.p_type = RW_PT_LOAD;
    ph.p_flags = flags;
    ph.p_offset = off;
    ph.p_vaddr = vaddr;
    ph.p_paddr = vaddr;
    ph.p_filesz = filesz;
    ph.p_memsz = memsz;
    ph.p_align = align;
    return ph;
}

static void test_elf_segments_and_alignment(void) {
    uint8_t buf[0x6000];
    RwElfImage img;
    RwElf64Phdr p0, p1;

    /* 1. Overlapping segments (direct vaddr overlap) */
    init_ehdr(buf, sizeof(buf), RW_ET_DYN, 0x1000, 2);
    p0 = make_load(RW_PF_R | RW_PF_X, 0x1000, 0x1000, 0x1000, 0x1000, 0x1000);
    p1 = make_load(RW_PF_R | RW_PF_W, 0x2800, 0x1800, 0x1000, 0x1000, 0x1000);
    set_phdr(buf, 0, &p0);
    set_phdr(buf, 1, &p1);
    CHECK(rw_elf_parse(buf, sizeof(buf), &img) == RW_ELF_ERR_SEGMENT_OVERLAP,
          "direct overlapping PT_LOAD should fail");

    /* 2. Boundary page-sharing segments (non-overlapping vaddrs, same 4 KiB page) */
    init_ehdr(buf, sizeof(buf), RW_ET_DYN, 0x1000, 2);
    p0 = make_load(RW_PF_R | RW_PF_X, 0x1000, 0x1000, 0x200, 0x200, 0x1000);
    p1 = make_load(RW_PF_R | RW_PF_W, 0x1200, 0x1200, 0x200, 0x200, 0x1000);
    set_phdr(buf, 0, &p0);
    set_phdr(buf, 1, &p1);
    CHECK(rw_elf_parse(buf, sizeof(buf), &img) == RW_ELF_ERR_SEGMENT_OVERLAP,
          "page-sharing PT_LOAD segments intentionally rejected for VirtualProtect");

    /* 3. Non-power-of-2 alignments */
    const uint64_t bad_aligns[] = {3, 6, 0x1001, 0x3000, UINT64_MAX};
    for (size_t i = 0; i < sizeof(bad_aligns) / sizeof(bad_aligns[0]); i++) {
        init_ehdr(buf, sizeof(buf), RW_ET_DYN, 0x1000, 1);
        p0 = make_load(RW_PF_R | RW_PF_X, 0x1000, 0x1000, 0x100, 0x100, bad_aligns[i]);
        set_phdr(buf, 0, &p0);
        CHECK(rw_elf_parse(buf, sizeof(buf), &img) == RW_ELF_ERR_SEGMENT_ALIGN,
              "non-pow2 p_align=0x%llx should fail", (unsigned long long)bad_aligns[i]);
    }

    /* 4. p_align == 0x1000 with mismatched page offset */
    init_ehdr(buf, sizeof(buf), RW_ET_DYN, 0x1001, 1);
    p0 = make_load(RW_PF_R | RW_PF_X, 0x1000, 0x1001, 0x100, 0x100, 0x1000);
    set_phdr(buf, 0, &p0);
    CHECK(rw_elf_parse(buf, sizeof(buf), &img) == RW_ELF_ERR_SEGMENT_ALIGN,
          "mismatched vaddr/offset mod 4K should fail");

    /* 5. p_align == 0 and p_align == 1 are valid per ELF64 spec */
    for (uint64_t al = 0; al <= 1; al++) {
        init_ehdr(buf, sizeof(buf), RW_ET_DYN, 0x1001, 1);
        p0 = make_load(RW_PF_R | RW_PF_X, 0x1000, 0x1001, 0x100, 0x100, al);
        set_phdr(buf, 0, &p0);
        RwElfError e = rw_elf_parse(buf, sizeof(buf), &img);
        CHECK(e == RW_ELF_OK, "p_align=%llu should succeed, got %s",
              (unsigned long long)al, rw_elf_strerror(e));
        rw_elf_free(&img);
    }

    /* 6. Diagnostic: p_align > 4K (0x200000) and < 4K (0x100) non-congruence */
    init_ehdr(buf, sizeof(buf), RW_ET_DYN, 0x1000, 1);
    p0 = make_load(RW_PF_R | RW_PF_X, 0x2000, 0x1000, 0x100, 0x100, 0x200000);
    set_phdr(buf, 0, &p0);
    RwElfError e_big = rw_elf_parse(buf, sizeof(buf), &img);
    printf("NOTE: p_align=0x200000 vaddr=0x1000 off=0x2000 -> %s\n", rw_elf_strerror(e_big));
    rw_elf_free(&img);

    init_ehdr(buf, sizeof(buf), RW_ET_DYN, 0x1001, 1);
    p0 = make_load(RW_PF_R | RW_PF_X, 0x1000, 0x1001, 0x100, 0x100, 0x100);
    set_phdr(buf, 0, &p0);
    RwElfError e_small = rw_elf_parse(buf, sizeof(buf), &img);
    printf("NOTE: p_align=0x100 vaddr=0x1001 off=0x1000 -> %s\n", rw_elf_strerror(e_small));
    rw_elf_free(&img);

    /* 7. filesz > memsz (PT_LOAD) */
    init_ehdr(buf, sizeof(buf), RW_ET_DYN, 0x1000, 1);
    p0 = make_load(RW_PF_R | RW_PF_X, 0x1000, 0x1000, 0x200, 0x100, 0x1000);
    set_phdr(buf, 0, &p0);
    CHECK(rw_elf_parse(buf, sizeof(buf), &img) == RW_ELF_ERR_SEGMENT_BOUNDS,
          "PT_LOAD filesz > memsz should fail");

    /* 8. filesz > memsz (PT_TLS) */
    init_ehdr(buf, sizeof(buf), RW_ET_DYN, 0x1000, 2);
    p0 = make_load(RW_PF_R | RW_PF_X, 0x1000, 0x1000, 0x100, 0x100, 0x1000);
    RwElf64Phdr tls;
    memset(&tls, 0, sizeof(tls));
    tls.p_type = RW_PT_TLS;
    tls.p_offset = 0x1000;
    tls.p_vaddr = 0x1000;
    tls.p_filesz = 0x80;
    tls.p_memsz = 0x40;
    tls.p_align = 8;
    set_phdr(buf, 0, &p0);
    set_phdr(buf, 1, &tls);
    CHECK(rw_elf_parse(buf, sizeof(buf), &img) == RW_ELF_ERR_SEGMENT_BOUNDS,
          "PT_TLS filesz > memsz should fail");

    /* 9. Diagnostic: PT_TLS non-pow2 p_align & overflowing p_vaddr + p_memsz */
    memset(&tls, 0, sizeof(tls));
    tls.p_type = RW_PT_TLS;
    tls.p_offset = 0x1000;
    tls.p_vaddr = UINT64_MAX - 0x10;
    tls.p_filesz = 0x10;
    tls.p_memsz = 0x40;
    tls.p_align = 3;
    set_phdr(buf, 1, &tls);
    RwElfError e_tls = rw_elf_parse(buf, sizeof(buf), &img);
    printf("NOTE: PT_TLS align=3 + vaddr+memsz overflow -> %s\n", rw_elf_strerror(e_tls));
    rw_elf_free(&img);

    /* 10. PT_DYNAMIC offset+filesz overflow */
    init_ehdr(buf, sizeof(buf), RW_ET_DYN, 0x1000, 2);
    p0 = make_load(RW_PF_R | RW_PF_X, 0x1000, 0x1000, 0x100, 0x100, 0x1000);
    RwElf64Phdr dyn;
    memset(&dyn, 0, sizeof(dyn));
    dyn.p_type = RW_PT_DYNAMIC;
    dyn.p_offset = 0x5f80;
    dyn.p_filesz = 0x200;
    set_phdr(buf, 0, &p0);
    set_phdr(buf, 1, &dyn);
    CHECK(rw_elf_parse(buf, sizeof(buf), &img) == RW_ELF_ERR_PHDR,
          "PT_DYNAMIC out of file bounds should fail");

    /* 11. Diagnostic: PT_DYNAMIC filesz > memsz (non-multiple of 16) and bogus PT_PHDR */
    memset(&dyn, 0, sizeof(dyn));
    dyn.p_type = RW_PT_DYNAMIC;
    dyn.p_offset = 0x1000;
    dyn.p_filesz = 0x18;
    dyn.p_memsz = 0x0;
    set_phdr(buf, 1, &dyn);
    RwElfError e_dyn = rw_elf_parse(buf, sizeof(buf), &img);
    printf("NOTE: PT_DYNAMIC filesz=0x18 memsz=0 (not multiple of 16: %s) -> %s\n",
           (0x18 % sizeof(RwElf64Dyn) != 0) ? "yes" : "no", rw_elf_strerror(e_dyn));
    rw_elf_free(&img);

    init_ehdr(buf, sizeof(buf), RW_ET_DYN, 0x1000, 2);
    p0 = make_load(RW_PF_R | RW_PF_X, 0x1000, 0x1000, 0x100, 0x100, 0x1000);
    RwElf64Phdr phdr;
    memset(&phdr, 0, sizeof(phdr));
    phdr.p_type = RW_PT_PHDR;
    phdr.p_vaddr = 0xdeadbeef0000ULL;
    set_phdr(buf, 0, &p0);
    set_phdr(buf, 1, &phdr);
    RwElfError e_phdr = rw_elf_parse(buf, sizeof(buf), &img);
    printf("NOTE: bogus PT_PHDR vaddr=0xdeadbeef0000 -> %s (phdr_vaddr=0x%llx)\n",
           rw_elf_strerror(e_phdr), (unsigned long long)img.phdr_vaddr);
    rw_elf_free(&img);

    /* 12. Entry inside memsz (BSS) but outside filesz */
    init_ehdr(buf, sizeof(buf), RW_ET_EXEC, 0x401500, 1);
    p0 = make_load(RW_PF_R | RW_PF_X, 0x1000, 0x401000, 0x100, 0x2000, 0x1000);
    set_phdr(buf, 0, &p0);
    CHECK(rw_elf_parse(buf, sizeof(buf), &img) == RW_ELF_ERR_ENTRY,
          "e_entry in BSS (filesz..memsz) should fail");

    /* 13. Sole PT_LOAD with memsz == 0 -> NO_LOAD */
    init_ehdr(buf, sizeof(buf), RW_ET_DYN, 0x1000, 1);
    p0 = make_load(RW_PF_R | RW_PF_X, 0x1000, 0x1000, 0, 0, 0x1000);
    set_phdr(buf, 0, &p0);
    CHECK(rw_elf_parse(buf, sizeof(buf), &img) == RW_ELF_ERR_NO_LOAD,
          "sole empty PT_LOAD should return NO_LOAD");

    /* 14. align_up_u64 overflow near UINT64_MAX */
    init_ehdr(buf, sizeof(buf), RW_ET_EXEC, UINT64_MAX - 0x200, 1);
    p0 = make_load(RW_PF_R | RW_PF_X, 0x1dff, UINT64_MAX - 0x200, 0x100, 0x100, 0x1000);
    set_phdr(buf, 0, &p0);
    CHECK(rw_elf_parse(buf, sizeof(buf), &img) == RW_ELF_ERR_SEGMENT_BOUNDS,
          "align_up_u64 overflow near UINT64_MAX should fail");

    /* 15. Image span > 4 GiB -> LIMIT */
    init_ehdr(buf, sizeof(buf), RW_ET_EXEC, 0x400000, 2);
    p0 = make_load(RW_PF_R | RW_PF_X, 0x1000, 0x400000, 0x100, 0x100, 0x1000);
    p1 = make_load(RW_PF_R | RW_PF_W, 0x2000, 0x100401000ULL, 0x100, 0x100, 0x1000);
    set_phdr(buf, 0, &p0);
    set_phdr(buf, 1, &p1);
    CHECK(rw_elf_parse(buf, sizeof(buf), &img) == RW_ELF_ERR_LIMIT,
          "virtual span > 4 GiB should return LIMIT");

    /* 16. Stripped ELF (e_shoff == 0, e_shnum == 0, e_shstrndx == 0) + ET_EXEC + PHDR fallback */
    init_ehdr(buf, sizeof(buf), RW_ET_EXEC, 0x401000, 1);
    p0 = make_load(RW_PF_R | RW_PF_X, 0x0, 0x400000, 0x2000, 0x2000, 0x1000);
    set_phdr(buf, 0, &p0);
    CHECK(rw_elf_parse(buf, sizeof(buf), &img) == RW_ELF_OK, "stripped ET_EXEC should parse");
    CHECK(img.is_pie == false, "ET_EXEC must set is_pie=false");
    CHECK(img.func_count == 0 && img.func_ranges == NULL, "stripped ELF must have func_count=0");
    CHECK(img.has_phdr_vaddr && img.phdr_vaddr == 0x400040, "PHDR fallback vaddr mismatch");

    /* rw_elf_vaddr_to_offset checks */
    uint64_t off = 0;
    CHECK(rw_elf_vaddr_to_offset(&img, 0x401000, 0x100, &off) && off == 0x1000,
          "vaddr_to_offset valid lookup failed");
    CHECK(!rw_elf_vaddr_to_offset(&img, 0x401f00, 0x200, &off),
          "vaddr_to_offset past filesz should fail");
    CHECK(!rw_elf_vaddr_to_offset(&img, 0x401000, UINT64_MAX, &off),
          "vaddr_to_offset overflow should fail");
    CHECK(!rw_elf_vaddr_to_offset(NULL, 0x401000, 1, &off), "NULL img should fail");
    rw_elf_free(&img);
    CHECK(!rw_elf_vaddr_to_offset(&img, 0x401000, 1, &off), "freed img should fail");

    /* 17. Adjacent STT_FUNC symbols merging diagnostic */
    init_ehdr(buf, sizeof(buf), RW_ET_DYN, 0x1000, 1);
    p0 = make_load(RW_PF_R | RW_PF_X, 0x1000, 0x1000, 0x100, 0x100, 0x1000);
    set_phdr(buf, 0, &p0);
    RwElf64Ehdr eh;
    memcpy(&eh, buf, sizeof(eh));
    eh.e_shoff = 0x2000;
    eh.e_shentsize = sizeof(RwElf64Shdr);
    eh.e_shnum = 2;
    memcpy(buf, &eh, sizeof(eh));

    RwElf64Shdr shs[2];
    memset(shs, 0, sizeof(shs));
    shs[1].sh_type = RW_SHT_SYMTAB;
    shs[1].sh_offset = 0x3000;
    shs[1].sh_size = 2 * sizeof(RwElf64Sym);
    shs[1].sh_entsize = sizeof(RwElf64Sym);
    memcpy(buf + 0x2000, shs, sizeof(shs));

    RwElf64Sym syms[2];
    memset(syms, 0, sizeof(syms));
    syms[0].st_info = RW_STT_FUNC;
    syms[0].st_value = 0x1000;
    syms[0].st_size = 0x20;
    syms[1].st_info = RW_STT_FUNC;
    syms[1].st_value = 0x1020;
    syms[1].st_size = 0x20;
    memcpy(buf + 0x3000, syms, sizeof(syms));

    CHECK(rw_elf_parse(buf, sizeof(buf), &img) == RW_ELF_OK, "ELF with adjacent funcs should parse");
    printf("NOTE: adjacent STT_FUNC [0x1000,0x1020) + [0x1020,0x1040) -> func_count=%zu\n",
           img.func_count);
    rw_elf_free(&img);

    /* 18. Bad e_shentsize when e_shoff != 0 */
    eh.e_shentsize = 8;
    memcpy(buf, &eh, sizeof(eh));
    CHECK(rw_elf_parse(buf, sizeof(buf), &img) == RW_ELF_ERR_SHDR,
          "bad e_shentsize should return RW_ELF_ERR_SHDR");

    printf("test_elf_segments_and_alignment: done\n");
}

static void check_decode(const uint8_t *bytes, size_t len, bool expect_ok,
                         uint8_t expect_len, bool expect_syscall, const char *label) {
    RwX86Insn insn;
    bool ok = rw_x86_decode_len(bytes, len, &insn);
    CHECK(ok == expect_ok, "%s: ok=%d expected=%d", label, (int)ok, (int)expect_ok);
    if (ok && expect_ok) {
        CHECK(insn.length == expect_len, "%s: len=%u expected=%u",
              label, (unsigned)insn.length, (unsigned)expect_len);
        CHECK(insn.is_syscall == expect_syscall, "%s: is_syscall=%d expected=%d",
              label, (int)insn.is_syscall, (int)expect_syscall);
    }
}

static void test_x86_adversarial(void) {
    RwX86Insn insn;

    /* 1. 0F 05 right at buffer end vs truncated 0F */
    const uint8_t end_sys[] = {0x0f, 0x05};
    check_decode(end_sys, 2, true, 2, true, "0F 05 at buffer end");
    check_decode(end_sys, 1, false, 0, false, "truncated 0F at buffer end");
    CHECK(!rw_x86_decode_len(end_sys, 0, &insn), "max_len=0 should fail");
    CHECK(!rw_x86_decode_len(NULL, 2, &insn), "NULL code should fail");

    /* 2. 15-byte valid instruction vs 16-byte overlong instruction */
    uint8_t over15[16];
    memset(over15, 0x66, 14);
    over15[14] = 0x90;
    check_decode(over15, 15, true, 15, false, "15-byte nop with 14x 66h");
    over15[14] = 0x0f;
    over15[15] = 0x05;
    check_decode(over15, 16, false, 0, false, "16-byte syscall exceeds 15-byte limit");

    /* 3. VEX 2-byte with fake 0F 05 in disp32 and payload */
    const uint8_t vex2_disp[] = {0xc5, 0xfc, 0x10, 0x05, 0x0f, 0x05, 0x00, 0x00}; /* vmovups [rip+0x50f], ymm0 */
    check_decode(vex2_disp, sizeof(vex2_disp), true, 8, false, "VEX2 with 0F 05 in disp32");
    const uint8_t vex2_op[] = {0xc5, 0x0f, 0x58, 0xc1}; /* 0F in VEX2 byte1 */
    check_decode(vex2_op, sizeof(vex2_op), true, 4, false, "VEX2 with 0F in byte1");
    const uint8_t vex2_trunc[] = {0xc5, 0xf8};
    check_decode(vex2_trunc, sizeof(vex2_trunc), false, 0, false, "truncated VEX2");

    /* 4. VEX 3-byte with fake 0F 05 in disp32, map 2/3, and invalid map 0/4 */
    const uint8_t vex3_map2_disp[] = {0xc4, 0xe2, 0x79, 0x18, 0x05, 0x0f, 0x05, 0x00, 0x00};
    check_decode(vex3_map2_disp, sizeof(vex3_map2_disp), true, 9, false, "VEX3 map2 0F 05 in disp32");
    const uint8_t vex3_map3_disp[] = {0xc4, 0xe3, 0x79, 0x0c, 0x05, 0x0f, 0x05, 0x00, 0x00, 0x05};
    check_decode(vex3_map3_disp, sizeof(vex3_map3_disp), true, 10, false, "VEX3 map3 0F 05 in disp32 + imm8");
    const uint8_t vex3_payload[] = {0xc4, 0xe2, 0x0f, 0x05, 0xc0};
    check_decode(vex3_payload, sizeof(vex3_payload), true, 5, false, "VEX3 payload containing 0F 05");
    const uint8_t vex3_badmap0[] = {0xc4, 0xe0, 0x79, 0x18, 0xc0};
    check_decode(vex3_badmap0, sizeof(vex3_badmap0), false, 0, false, "VEX3 invalid map=0");
    const uint8_t vex3_badmap4[] = {0xc4, 0xe4, 0x79, 0x18, 0xc0};
    check_decode(vex3_badmap4, sizeof(vex3_badmap4), false, 0, false, "VEX3 invalid map=4");

    /* 5. EVEX with embedded 0F 05 bytes (payload and disp32 and map 3 imm8) */
    const uint8_t evex_disp[] = {0x62, 0xf1, 0x7d, 0x48, 0x58, 0x05, 0x0f, 0x05, 0x00, 0x00};
    check_decode(evex_disp, sizeof(evex_disp), true, 10, false, "EVEX map1 0F 05 in disp32");
    const uint8_t evex_payload[] = {0x62, 0xf2, 0x0f, 0x05, 0x18, 0xc0};
    check_decode(evex_payload, sizeof(evex_payload), true, 6, false, "EVEX payload containing 0F 05");
    const uint8_t evex_map3[] = {0x62, 0xf3, 0x7d, 0x48, 0x08, 0x05, 0x0f, 0x05, 0x00, 0x00, 0x05};
    check_decode(evex_map3, sizeof(evex_map3), true, 11, false, "EVEX map3 0F 05 in disp32 + imm8");
    const uint8_t evex_trunc[] = {0x62, 0xf1, 0x7d, 0x48};
    check_decode(evex_trunc, sizeof(evex_trunc), false, 0, false, "truncated EVEX");
    const uint8_t evex_badmap0[] = {0x62, 0xf0, 0x7d, 0x48, 0x58, 0xc0};
    check_decode(evex_badmap0, sizeof(evex_badmap0), false, 0, false, "EVEX invalid map=0");

    /* 6. 67h address-size override with A0..A3 moffs */
    for (uint8_t op = 0xa0; op <= 0xa3; op++) {
        uint8_t m64[9] = {op, 0x0f, 0x05, 0x0f, 0x05, 0x0f, 0x05, 0x0f, 0x05};
        uint8_t m32[6] = {0x67, op, 0x0f, 0x05, 0x00, 0x00};
        uint8_t m32w[7] = {0x67, 0x48, op, 0x0f, 0x05, 0x00, 0x00};
        check_decode(m64, sizeof(m64), true, 9, false, "moffs64");
        check_decode(m64, 8, false, 0, false, "truncated moffs64");
        check_decode(m32, sizeof(m32), true, 6, false, "67h moffs32");
        check_decode(m32, 5, false, 0, false, "truncated 67h moffs32");
        check_decode(m32w, sizeof(m32w), true, 7, false, "67h + REX.W moffs32");
    }

    /* 7. REX.W + 66h prefix precedence on B8..BF */
    for (uint8_t op = 0xb8; op <= 0xbf; op++) {
        uint8_t b32[5] = {op, 0x0f, 0x05, 0x00, 0x00};
        uint8_t b16[4] = {0x66, op, 0x0f, 0x05};
        uint8_t b64[10] = {0x48, op, 0x0f, 0x05, 0x0f, 0x05, 0x0f, 0x05, 0x0f, 0x05};
        uint8_t b66w[11] = {0x66, 0x48, op, 0x0f, 0x05, 0x0f, 0x05, 0x0f, 0x05, 0x0f, 0x05};
        check_decode(b32, sizeof(b32), true, 5, false, "B8..BF imm32");
        check_decode(b16, sizeof(b16), true, 4, false, "66h B8..BF imm16");
        check_decode(b64, sizeof(b64), true, 10, false, "REX.W B8..BF imm64");
        check_decode(b66w, sizeof(b66w), true, 11, false, "66h+REX.W B8..BF imm64");
    }
    /* REX.W=0 (0x40) does NOT override 66h */
    const uint8_t b66_rex0[] = {0x66, 0x40, 0xb8, 0x0f, 0x05};
    check_decode(b66_rex0, sizeof(b66_rex0), true, 5, false, "66h+REX(W=0) B8 imm16");

    /* 8. F6 reg=0/1 (imm8) vs reg=2..7 (no imm), plus F7 reg=0/1 with 66h vs REX.W */
    for (uint8_t reg = 0; reg < 8; reg++) {
        uint8_t modrm = (uint8_t)(0xc0u | (reg << 3)); /* mod=3, rm=0 */
        uint8_t f6_seq[3] = {0xf6, modrm, 0xaa};
        uint8_t expect_f6 = (reg == 0 || reg == 1) ? 3 : 2;
        check_decode(f6_seq, sizeof(f6_seq), true, expect_f6, false, "F6 reg=0..7");
    }
    const uint8_t f7_66_r1[] = {0x66, 0xf7, 0xc8, 0x0f, 0x05}; /* test $0x50f, %ax */
    check_decode(f7_66_r1, sizeof(f7_66_r1), true, 5, false, "66h F7 /1 imm16");
    const uint8_t f7_66w_r0[] = {0x66, 0x48, 0xf7, 0xc0, 0x0f, 0x05, 0x00, 0x00}; /* test $0x50f, %rax */
    check_decode(f7_66w_r0, sizeof(f7_66w_r0), true, 8, false, "66h+REX.W F7 /0 imm32");
    const uint8_t f7_r2[] = {0xf7, 0xd0}; /* not %eax */
    check_decode(f7_r2, sizeof(f7_r2), true, 2, false, "F7 /2 no imm");

    /* 9. 0F 38 / 0F 3A with fake 0F 05 */
    const uint8_t op38_op[] = {0x66, 0x0f, 0x38, 0x0f, 0x05, 0x00, 0x00, 0x00, 0x00};
    check_decode(op38_op, sizeof(op38_op), true, 9, false, "0F 38 0F 05 (rip-rel modrm)");
    const uint8_t op3a_op[] = {0x66, 0x0f, 0x3a, 0x0f, 0x05, 0x0f, 0x05, 0x00, 0x00, 0x05};
    check_decode(op3a_op, sizeof(op3a_op), true, 10, false, "0F 3A 0F 05 (rip-rel + imm8)");
    const uint8_t op3a_imm[] = {0x66, 0x0f, 0x3a, 0x0f, 0xc1, 0x0f};
    check_decode(op3a_imm, sizeof(op3a_imm), true, 6, false, "0F 3A palignr with 0F imm8");
    uint8_t op3a_stream[] = {0x66, 0x0f, 0x3a, 0x0f, 0xc1, 0x0f, 0x05, 0x00, 0x00, 0x00, 0x00};
    RwSyscallTable tbl;
    memset(&tbl, 0, sizeof(tbl));
    size_t errs = 99;
    CHECK(rw_x86_scan_and_patch(op3a_stream, sizeof(op3a_stream), 0x1000, true, &tbl, &errs),
          "scan op3a_stream");
    CHECK(errs == 0 && tbl.count == 0, "0F 3A imm8=0F followed by 05 must not trigger syscall");
    rw_syscall_table_free(&tbl);

    /* 10. Real bug repro #1: F2 0F 78 (SSE4a INSERTQ xmm1, xmm2, imm8, imm8) */
    uint8_t insertq_stream[] = {0xf2, 0x0f, 0x78, 0xc1, 0x0f, 0x05, 0xc3};
    check_decode(insertq_stream, 6, true, 6, false, "F2 0F 78 INSERTQ imm8,imm8 (6 bytes)");
    memset(&tbl, 0, sizeof(tbl));
    errs = 0;
    CHECK(rw_x86_scan_and_patch(insertq_stream, sizeof(insertq_stream), 0x2000, true, &tbl, &errs),
          "scan insertq_stream");
    CHECK(tbl.count == 0, "F2 0F 78 INSERTQ with 0F 05 in immediates must NOT patch as syscall");
    CHECK(insertq_stream[4] == 0x0f && insertq_stream[5] == 0x05,
          "INSERTQ immediate bytes must remain untouched");
    rw_syscall_table_free(&tbl);

    /* Also confirm 66 0F 78 (EXTRQ imm8, imm8) works */
    const uint8_t extrq[] = {0x66, 0x0f, 0x78, 0xc0, 0x08, 0x04};
    check_decode(extrq, sizeof(extrq), true, 6, false, "66 0F 78 EXTRQ imm8,imm8 (6 bytes)");

    /* 11. Real bug repro #2: prefixed syscall (48 0F 05) records opcode addr instead of insn start RIP */
    uint8_t pref_sys[] = {0x48, 0x0f, 0x05, 0xc3};
    memset(&tbl, 0, sizeof(tbl));
    errs = 0;
    CHECK(rw_x86_scan_and_patch(pref_sys, sizeof(pref_sys), 0x3000, true, &tbl, &errs),
          "scan pref_sys");
    CHECK(errs == 0 && tbl.count == 1, "48 0F 05 should record 1 syscall");
    if (tbl.count == 1) {
        CHECK(tbl.sites[0].addr == 0x3000,
              "48 0F 05 site.addr=0x%llx must match #UD RIP 0x3000 (insn start), not opcode offset",
              (unsigned long long)tbl.sites[0].addr);
    }
    rw_syscall_table_free(&tbl);

    /* 12. Diagnostics for minor decoding edge cases */
    const uint8_t into_op[] = {0xce};
    printf("NOTE: 0xCE (INTO, invalid in 64-bit) decode_ok=%d\n",
           (int)rw_x86_decode_len(into_op, 1, &insn));
    const uint8_t p66_vex[] = {0x66, 0xc5, 0xf8, 0x77};
    printf("NOTE: 66 C5 F8 77 (legacy 66 before VEX, #UD on CPU) decode_ok=%d\n",
           (int)rw_x86_decode_len(p66_vex, sizeof(p66_vex), &insn));
    const uint8_t rex_before_66[] = {0x48, 0x66, 0xb8, 0x0f, 0x05};
    bool ok_rb66 = rw_x86_decode_len(rex_before_66, sizeof(rex_before_66), &insn);
    printf("NOTE: 48 66 B8 0F 05 (REX before 66h) decode_ok=%d len=%u\n",
           (int)ok_rb66, (unsigned)insn.length);

    /* 13. Linear-scan resync after invalid opcode */
    uint8_t resync[] = {0x06 /* invalid */, 0x27 /* invalid */, 0x0f, 0x05, 0xc3};
    memset(&tbl, 0, sizeof(tbl));
    errs = 0;
    CHECK(rw_x86_scan_and_patch(resync, sizeof(resync), 0x4000, true, &tbl, &errs),
          "resync scan");
    CHECK(errs == 2 && tbl.count == 1 && tbl.sites[0].addr == 0x4002,
          "resync should log 2 errors and find syscall at 0x4002 (errs=%zu count=%zu)",
          errs, tbl.count);
    rw_syscall_table_free(&tbl);

    printf("test_x86_adversarial: done\n");
}

static void test_syscall_table_bsearch(void) {
    RwSyscallTable tbl;
    memset(&tbl, 0, sizeof(tbl));

    /* NULL / empty */
    CHECK(rw_syscall_table_find(NULL, 0x100) == NULL, "find(NULL) must be NULL");
    CHECK(rw_syscall_table_find(&tbl, 0x100) == NULL, "find(empty) must be NULL");
    rw_syscall_table_sort(&tbl); /* must not crash */

    /* 1 element */
    uint8_t one_sys[] = {0x0f, 0x05};
    size_t errs = 0;
    CHECK(rw_x86_scan_and_patch(one_sys, sizeof(one_sys), 0x100, false, &tbl, &errs),
          "insert 1 site");
    rw_syscall_table_sort(&tbl);
    CHECK(rw_syscall_table_find(&tbl, 0x0ff) == NULL, "1-elem missing below");
    CHECK(rw_syscall_table_find(&tbl, 0x100) == &tbl.sites[0], "1-elem exact hit");
    CHECK(rw_syscall_table_find(&tbl, 0x101) == NULL, "1-elem missing above");

    /* Multiple unsorted inserts -> sort -> test below/above/between/endpoints/0/UINT64_MAX */
    uint8_t buf[] = {0x0f, 0x05};
    const uint64_t addrs[] = {0x500, 0x200, 0x400, 0x300};
    for (size_t i = 0; i < sizeof(addrs) / sizeof(addrs[0]); i++) {
        CHECK(rw_x86_scan_and_patch(buf, sizeof(buf), addrs[i], false, &tbl, &errs),
              "insert site 0x%llx", (unsigned long long)addrs[i]);
    }
    rw_syscall_table_sort(&tbl);
    CHECK(tbl.count == 5, "expected 5 sites");
    CHECK(rw_syscall_table_find(&tbl, 0) == NULL, "missing 0");
    CHECK(rw_syscall_table_find(&tbl, 0x0ff) == NULL, "missing below min");
    CHECK(rw_syscall_table_find(&tbl, 0x100) != NULL, "hit min");
    CHECK(rw_syscall_table_find(&tbl, 0x150) == NULL, "missing between 100 and 200");
    CHECK(rw_syscall_table_find(&tbl, 0x200) != NULL, "hit 200");
    CHECK(rw_syscall_table_find(&tbl, 0x2ff) == NULL, "missing between 200 and 300");
    CHECK(rw_syscall_table_find(&tbl, 0x300) != NULL, "hit 300");
    CHECK(rw_syscall_table_find(&tbl, 0x301) == NULL, "missing between 300 and 400");
    CHECK(rw_syscall_table_find(&tbl, 0x400) != NULL, "hit 400");
    CHECK(rw_syscall_table_find(&tbl, 0x4ff) == NULL, "missing between 400 and 500");
    CHECK(rw_syscall_table_find(&tbl, 0x500) != NULL, "hit max");
    CHECK(rw_syscall_table_find(&tbl, 0x501) == NULL, "missing above max");
    CHECK(rw_syscall_table_find(&tbl, UINT64_MAX) == NULL, "missing UINT64_MAX");

    rw_syscall_table_free(&tbl);
    CHECK(tbl.sites == NULL && tbl.count == 0 && tbl.cap == 0, "table freed cleanly");
    printf("test_syscall_table_bsearch: done\n");
}

static void test_hello_elf_linear_vs_symtab(const char *path) {
    size_t len = 0;
    uint8_t *buf = read_file_all(path, &len);
    if (!buf) {
        printf("NOTE: skipping hello.elf linear scan (%s not readable)\n", path);
        return;
    }

    RwElfImage img;
    RwElfError err = rw_elf_parse(buf, len, &img);
    CHECK(err == RW_ELF_OK, "parse hello.elf failed: %s", rw_elf_strerror(err));
    if (err != RW_ELF_OK) { free(buf); return; }

    RwSyscallTable t_func, t_lin;
    memset(&t_func, 0, sizeof(t_func));
    memset(&t_lin, 0, sizeof(t_lin));
    size_t e_func = 0, e_lin = 0;

    for (size_t i = 0; i < img.func_count; i++) {
        uint64_t foff = 0;
        uint64_t flen = img.func_ranges[i].end - img.func_ranges[i].start;
        CHECK(rw_elf_vaddr_to_offset(&img, img.func_ranges[i].start, flen, &foff), "foff");
        size_t e = 0;
        CHECK(rw_x86_scan_and_patch(buf + foff, (size_t)flen, img.func_ranges[i].start, false, &t_func, &e), "scan func");
        e_func += e;
    }
    for (uint16_t i = 0; i < img.ehdr.e_phnum; i++) {
        const RwElf64Phdr *p = &img.phdrs[i];
        if (p->p_type != RW_PT_LOAD || (p->p_flags & RW_PF_X) == 0) continue;
        size_t e = 0;
        CHECK(rw_x86_scan_and_patch(buf + p->p_offset, (size_t)p->p_filesz, p->p_vaddr, false, &t_lin, &e), "scan lin");
        e_lin += e;
    }
    rw_syscall_table_sort(&t_func);
    rw_syscall_table_sort(&t_lin);

    bool same = (t_func.count == t_lin.count);
    if (same) {
        for (size_t i = 0; i < t_func.count; i++) {
            if (t_func.sites[i].addr != t_lin.sites[i].addr) { same = false; break; }
        }
    }
    printf("NOTE: hello.elf func_scan=%zu (errs=%zu) linear_PF_X_scan=%zu (errs=%zu) exact_match=%d\n",
           t_func.count, e_func, t_lin.count, e_lin, (int)same);
    CHECK(t_func.count == 324 && same, "linear PF_X scan should match symtab scan (324 syscalls)");
    CHECK(rw_syscall_table_find(&t_func, 0x1ed68) == NULL, "fake 0F 05 at 0x1ed68 must be ignored");

    rw_syscall_table_free(&t_func);
    rw_syscall_table_free(&t_lin);
    rw_elf_free(&img);
    free(buf);
}

int main(void) {
    test_elf_segments_and_alignment();
    test_x86_adversarial();
    test_syscall_table_bsearch();
    test_hello_elf_linear_vs_symtab("tests/rattle_progs/hello.elf");

    printf("\nSUMMARY: %d checks, %d failed\n", g_checks, g_fails);
    return g_fails ? 1 : 0;
}
