#include "../src/elf64.h"
#include "../src/x86_scan.h"

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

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

static void build_minimal_elf(uint8_t *buf, size_t sz) {
    memset(buf, 0, sz);
    RwElf64Ehdr eh;
    memset(&eh, 0, sizeof(eh));
    eh.e_ident[0] = 0x7f; eh.e_ident[1] = 'E'; eh.e_ident[2] = 'L'; eh.e_ident[3] = 'F';
    eh.e_ident[4] = RW_ELFCLASS64;
    eh.e_ident[5] = RW_ELFDATA2LSB;
    eh.e_ident[6] = RW_EV_CURRENT;
    eh.e_type = RW_ET_DYN;
    eh.e_machine = RW_EM_X86_64;
    eh.e_version = RW_EV_CURRENT;
    eh.e_entry = 0x1000;
    eh.e_phoff = sizeof(RwElf64Ehdr);
    eh.e_ehsize = sizeof(RwElf64Ehdr);
    eh.e_phentsize = sizeof(RwElf64Phdr);
    eh.e_phnum = 1;
    memcpy(buf, &eh, sizeof(eh));

    RwElf64Phdr ph;
    memset(&ph, 0, sizeof(ph));
    ph.p_type = RW_PT_LOAD;
    ph.p_flags = RW_PF_R | RW_PF_X;
    ph.p_offset = 0x1000;
    ph.p_vaddr = 0x1000;
    ph.p_paddr = 0x1000;
    ph.p_filesz = 0x100;
    ph.p_memsz = 0x100;
    ph.p_align = 0x1000;
    memcpy(buf + sizeof(eh), &ph, sizeof(ph));
}

static void test_elf_validation(void) {
    RwElfImage img;
    assert(rw_elf_parse(NULL, 0, &img) == RW_ELF_ERR_NULL);

    uint8_t tiny[10] = {0};
    assert(rw_elf_parse(tiny, sizeof(tiny), &img) == RW_ELF_ERR_TOO_SMALL);

    uint8_t buf[0x2000];
    build_minimal_elf(buf, sizeof(buf));
    assert(rw_elf_parse(buf, sizeof(buf), &img) == RW_ELF_OK);
    assert(img.is_pie == true);
    assert(img.load_count == 1);
    assert(img.min_vaddr == 0x1000);
    assert(img.max_vaddr == 0x2000);
    rw_elf_free(&img);

    /* Corrupt magic */
    build_minimal_elf(buf, sizeof(buf));
    buf[0] = 'X';
    assert(rw_elf_parse(buf, sizeof(buf), &img) == RW_ELF_ERR_MAGIC);

    /* Wrong class */
    build_minimal_elf(buf, sizeof(buf));
    buf[4] = 1;
    assert(rw_elf_parse(buf, sizeof(buf), &img) == RW_ELF_ERR_CLASS);

    /* Wrong machine */
    build_minimal_elf(buf, sizeof(buf));
    uint16_t arm64 = 183;
    memcpy(buf + offsetof(RwElf64Ehdr, e_machine), &arm64, 2);
    assert(rw_elf_parse(buf, sizeof(buf), &img) == RW_ELF_ERR_MACHINE);

    /* Entry outside executable segment */
    build_minimal_elf(buf, sizeof(buf));
    uint64_t bad_entry = 0x5000;
    memcpy(buf + offsetof(RwElf64Ehdr, e_entry), &bad_entry, 8);
    assert(rw_elf_parse(buf, sizeof(buf), &img) == RW_ELF_ERR_ENTRY);

    /* Segment overflow p_vaddr + p_memsz */
    build_minimal_elf(buf, sizeof(buf));
    RwElf64Phdr ph;
    memcpy(&ph, buf + sizeof(RwElf64Ehdr), sizeof(ph));
    ph.p_memsz = UINT64_MAX;
    memcpy(buf + sizeof(RwElf64Ehdr), &ph, sizeof(ph));
    assert(rw_elf_parse(buf, sizeof(buf), &img) == RW_ELF_ERR_SEGMENT_BOUNDS);

    /* PHDR offset overflow */
    build_minimal_elf(buf, sizeof(buf));
    uint64_t bad_phoff = UINT64_MAX - 10;
    memcpy(buf + offsetof(RwElf64Ehdr, e_phoff), &bad_phoff, 8);
    assert(rw_elf_parse(buf, sizeof(buf), &img) == RW_ELF_ERR_PHDR);

    /* Dynamically linked ELF rejected */
    build_minimal_elf(buf, sizeof(buf));
    uint16_t phnum = 2;
    memcpy(buf + offsetof(RwElf64Ehdr, e_phnum), &phnum, 2);
    RwElf64Phdr interp;
    memset(&interp, 0, sizeof(interp));
    interp.p_type = RW_PT_INTERP;
    memcpy(buf + sizeof(RwElf64Ehdr) + sizeof(RwElf64Phdr), &interp, sizeof(interp));
    assert(rw_elf_parse(buf, sizeof(buf), &img) == RW_ELF_ERR_DYNAMIC);

    printf("test_elf_validation: PASS\n");
}

static void test_x86_decoder_and_patcher(void) {
    /* Code sequence mixing fake 0F 05 bytes inside immediates/displacements and real syscalls. */
    uint8_t code[] = {
        /* 0x00: movabs $0x050f050f050f050f, %rax (10 bytes, FAKE 0F 05 x4) */
        0x48, 0xb8, 0x0f, 0x05, 0x0f, 0x05, 0x0f, 0x05, 0x0f, 0x05,
        /* 0x0a: mov $0x0000050f, %eax (5 bytes, FAKE 0F 05) */
        0xb8, 0x0f, 0x05, 0x00, 0x00,
        /* 0x0f: mov $0x050f, %ax (4 bytes, FAKE 0F 05) */
        0x66, 0xb8, 0x0f, 0x05,
        /* 0x13: lea 0x050f(%rip), %rdi (7 bytes, FAKE 0F 05) */
        0x48, 0x8d, 0x3d, 0x0f, 0x05, 0x00, 0x00,
        /* 0x1a: vzeroupper (3 bytes: C5 F8 77) */
        0xc5, 0xf8, 0x77,
        /* 0x1d: vaddps %ymm1, %ymm2, %ymm0 (4 bytes: C5 EC 58 C1) */
        0xc5, 0xec, 0x58, 0xc1,
        /* 0x21: vpbroadcastb %xmm1, %ymm0 (5 bytes: C4 E2 7D 78 C1) */
        0xc4, 0xe2, 0x7d, 0x78, 0xc1,
        /* 0x26: vpblendd $0x05, %ymm2, %ymm1, %ymm0 (6 bytes: C4 E3 75 02 C2 05) */
        0xc4, 0xe3, 0x75, 0x02, 0xc2, 0x05,
        /* 0x2c: testl $0x0000050f, (%rax) (6 bytes: F7 00 0F 05 00 00, FAKE 0F 05) */
        0xf7, 0x00, 0x0f, 0x05, 0x00, 0x00,
        /* 0x32: negl (%rax) (2 bytes: F7 18, no imm) */
        0xf7, 0x18,
        /* 0x34: REAL syscall (0F 05) */
        0x0f, 0x05,
        /* 0x36: endbr64 (F3 0F 1E FA, 4 bytes) */
        0xf3, 0x0f, 0x1e, 0xfa,
        /* 0x3a: REAL syscall #2 (0F 05) */
        0x0f, 0x05,
        /* 0x3c: ret */
        0xc3,
    };

    RwSyscallTable tbl;
    memset(&tbl, 0, sizeof(tbl));
    size_t errs = 0;
    assert(rw_x86_scan_and_patch(code, sizeof(code), 0x400000, true, &tbl, &errs));
    assert(errs == 0);
    assert(tbl.count == 2);
    assert(tbl.sites[0].addr == 0x400034);
    assert(tbl.sites[1].addr == 0x40003a);
    assert(code[0x34] == 0x0f && code[0x35] == 0x0b);
    assert(code[0x3a] == 0x0f && code[0x3b] == 0x0b);
    /* Fake 0F 05 bytes inside immediates/displacements MUST remain untouched. */
    assert(code[0x02] == 0x0f && code[0x03] == 0x05);
    assert(code[0x0b] == 0x0f && code[0x0c] == 0x05);
    assert(code[0x11] == 0x0f && code[0x12] == 0x05);
    assert(code[0x16] == 0x0f && code[0x17] == 0x05);
    assert(code[0x2e] == 0x0f && code[0x2f] == 0x05);

    rw_syscall_table_sort(&tbl);
    assert(rw_syscall_table_find(&tbl, 0x400034) != NULL);
    assert(rw_syscall_table_find(&tbl, 0x40003a) != NULL);
    assert(rw_syscall_table_find(&tbl, 0x400002) == NULL);

    rw_syscall_table_free(&tbl);
    printf("test_x86_decoder_and_patcher: PASS\n");
}

static void test_real_elf_if_provided(const char *path) {
    size_t len = 0;
    uint8_t *buf = read_file_all(path, &len);
    assert(buf != NULL);

    RwElfImage img;
    RwElfError err = rw_elf_parse(buf, len, &img);
    if (err != RW_ELF_OK) {
        fprintf(stderr, "rw_elf_parse(%s) failed: %s\n", path, rw_elf_strerror(err));
        exit(1);
    }
    printf("real ELF %s: pie=%d loads=%zu span=0x%llx..0x%llx entry=0x%llx funcs=%zu tls=%d\n",
        path, (int)img.is_pie, img.load_count,
        (unsigned long long)img.min_vaddr, (unsigned long long)img.max_vaddr,
        (unsigned long long)img.ehdr.e_entry, img.func_count, (int)img.has_tls);

    RwSyscallTable tbl;
    memset(&tbl, 0, sizeof(tbl));
    size_t total_errs = 0;

    if (img.func_count > 0) {
        for (size_t i = 0; i < img.func_count; i++) {
            uint64_t foff = 0;
            uint64_t flen = img.func_ranges[i].end - img.func_ranges[i].start;
            assert(rw_elf_vaddr_to_offset(&img, img.func_ranges[i].start, flen, &foff));
            size_t e = 0;
            assert(rw_x86_scan_and_patch(buf + foff, (size_t)flen, img.func_ranges[i].start, false, &tbl, &e));
            total_errs += e;
        }
    } else {
        for (uint16_t i = 0; i < img.ehdr.e_phnum; i++) {
            const RwElf64Phdr *p = &img.phdrs[i];
            if (p->p_type != RW_PT_LOAD || (p->p_flags & RW_PF_X) == 0) continue;
            size_t e = 0;
            assert(rw_x86_scan_and_patch(buf + p->p_offset, (size_t)p->p_filesz, p->p_vaddr, false, &tbl, &e));
            total_errs += e;
        }
    }

    rw_syscall_table_sort(&tbl);
    printf("real ELF %s: syscalls=%zu decode_errors=%zu\n", path, tbl.count, total_errs);
    for (size_t i = 0; i < tbl.count; i++) {
        printf("SYSCALL 0x%llx\n", (unsigned long long)tbl.sites[i].addr);
    }

    rw_syscall_table_free(&tbl);
    rw_elf_free(&img);
    free(buf);
}

int main(int argc, char **argv) {
    test_elf_validation();
    test_x86_decoder_and_patcher();
    if (argc >= 2) {
        test_real_elf_if_provided(argv[1]);
    }
    return 0;
}
