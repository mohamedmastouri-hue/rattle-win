#include "elf64.h"

#include <stdlib.h>
#include <string.h>

#define RW_MAX_IMAGE_SPAN (4ULL * 1024ULL * 1024ULL * 1024ULL) /* 4 GiB max virtual span */
#define RW_MAX_PHNUM 1024u

static bool add_u64_overflow(uint64_t a, uint64_t b, uint64_t *out) {
    if (a > UINT64_MAX - b) return true;
    *out = a + b;
    return false;
}

static bool mul_u64_overflow(uint64_t a, uint64_t b, uint64_t *out) {
    if (b != 0 && a > UINT64_MAX / b) return true;
    *out = a * b;
    return false;
}

static uint64_t align_down_u64(uint64_t v, uint64_t align) {
    return v & ~(align - 1ULL);
}

static bool align_up_u64(uint64_t v, uint64_t align, uint64_t *out) {
    uint64_t mask = align - 1ULL;
    if (v > UINT64_MAX - mask) return false;
    *out = (v + mask) & ~mask;
    return true;
}

static bool is_pow2_or_zero(uint64_t v) {
    return (v & (v - 1ULL)) == 0;
}

const char *rw_elf_strerror(RwElfError err) {
    switch (err) {
        case RW_ELF_OK:                  return "ok";
        case RW_ELF_ERR_NULL:            return "null argument";
        case RW_ELF_ERR_TOO_SMALL:       return "file smaller than ELF64 header";
        case RW_ELF_ERR_MAGIC:           return "invalid ELF magic";
        case RW_ELF_ERR_CLASS:           return "not ELF64";
        case RW_ELF_ERR_ENDIAN:          return "not little-endian ELF";
        case RW_ELF_ERR_VERSION:         return "unsupported ELF version";
        case RW_ELF_ERR_TYPE:            return "unsupported ELF type (expected ET_DYN or ET_EXEC)";
        case RW_ELF_ERR_MACHINE:         return "unsupported machine (expected EM_X86_64)";
        case RW_ELF_ERR_EHSIZE:          return "invalid ELF64 header size";
        case RW_ELF_ERR_PHDR:            return "invalid or out-of-bounds program headers";
        case RW_ELF_ERR_SHDR:            return "invalid or out-of-bounds section headers";
        case RW_ELF_ERR_DYNAMIC:         return "dynamically linked ELF (PT_INTERP) is not supported";
        case RW_ELF_ERR_NO_LOAD:         return "no PT_LOAD segments";
        case RW_ELF_ERR_SEGMENT_BOUNDS:  return "PT_LOAD segment out of bounds or overflowing";
        case RW_ELF_ERR_SEGMENT_OVERLAP: return "PT_LOAD segments overlap in virtual memory";
        case RW_ELF_ERR_SEGMENT_ALIGN:   return "PT_LOAD segment alignment mismatch";
        case RW_ELF_ERR_ENTRY:           return "entry point not inside an executable PT_LOAD segment";
        case RW_ELF_ERR_OOM:             return "out of memory";
        case RW_ELF_ERR_LIMIT:           return "ELF virtual span exceeds safety limit";
    }
    return "unknown ELF error";
}

static int cmp_range(const void *a, const void *b) {
    const RwCodeRange *ra = (const RwCodeRange *)a;
    const RwCodeRange *rb = (const RwCodeRange *)b;
    if (ra->start < rb->start) return -1;
    if (ra->start > rb->start) return 1;
    if (ra->end < rb->end) return -1;
    if (ra->end > rb->end) return 1;
    return 0;
}

static bool vaddr_range_in_exec(const RwElfImage *img, uint64_t start, uint64_t end) {
    if (end <= start) return false;
    for (uint16_t i = 0; i < img->ehdr.e_phnum; i++) {
        const RwElf64Phdr *p = &img->phdrs[i];
        if (p->p_type != RW_PT_LOAD || (p->p_flags & RW_PF_X) == 0) continue;
        uint64_t seg_end = p->p_vaddr + p->p_filesz;
        if (start >= p->p_vaddr && end <= seg_end) return true;
    }
    return false;
}

static RwElfError extract_func_ranges(const uint8_t *data, size_t size, RwElfImage *img) {
    const RwElf64Ehdr *eh = &img->ehdr;
    if (eh->e_shoff == 0 || eh->e_shnum == 0) return RW_ELF_OK;
    if (eh->e_shentsize != sizeof(RwElf64Shdr)) return RW_ELF_ERR_SHDR;

    uint64_t sh_bytes = 0, sh_end = 0;
    if (mul_u64_overflow(eh->e_shnum, sizeof(RwElf64Shdr), &sh_bytes) ||
        add_u64_overflow(eh->e_shoff, sh_bytes, &sh_end) ||
        sh_end > (uint64_t)size) {
        return RW_ELF_ERR_SHDR;
    }

    RwCodeRange *ranges = NULL;
    size_t count = 0, cap = 0;

    for (uint16_t i = 0; i < eh->e_shnum; i++) {
        RwElf64Shdr sh;
        memcpy(&sh, data + eh->e_shoff + (uint64_t)i * sizeof(RwElf64Shdr), sizeof(sh));
        if (sh.sh_type != RW_SHT_SYMTAB) continue;
        if (sh.sh_entsize != sizeof(RwElf64Sym) || sh.sh_size % sizeof(RwElf64Sym) != 0) {
            continue;
        }
        uint64_t sym_end = 0;
        if (add_u64_overflow(sh.sh_offset, sh.sh_size, &sym_end) || sym_end > (uint64_t)size) {
            continue;
        }
        size_t nsyms = (size_t)(sh.sh_size / sizeof(RwElf64Sym));

        for (size_t s = 0; s < nsyms; s++) {
            RwElf64Sym sym;
            memcpy(&sym, data + sh.sh_offset + s * sizeof(RwElf64Sym), sizeof(sym));
            uint8_t stype = (uint8_t)(sym.st_info & 0x0fu);
            if (stype != RW_STT_FUNC || sym.st_size == 0) continue;
            uint64_t fstart = sym.st_value;
            uint64_t fend = 0;
            if (add_u64_overflow(fstart, sym.st_size, &fend)) continue;
            if (!vaddr_range_in_exec(img, fstart, fend)) continue;

            if (count == cap) {
                size_t new_cap = cap == 0 ? 64 : cap * 2;
                RwCodeRange *tmp = (RwCodeRange *)realloc(ranges, new_cap * sizeof(RwCodeRange));
                if (!tmp) {
                    free(ranges);
                    return RW_ELF_ERR_OOM;
                }
                ranges = tmp;
                cap = new_cap;
            }
            ranges[count].start = fstart;
            ranges[count].end = fend;
            count++;
        }
    }

    if (count > 1) {
        qsort(ranges, count, sizeof(RwCodeRange), cmp_range);
        /* Merge only strictly overlapping or alias symbol ranges so adjacent
         * function entries remain separate resync boundaries. */
        size_t out = 0;
        for (size_t i = 0; i < count; i++) {
            if (out > 0 && ranges[i].start < ranges[out - 1].end) {
                if (ranges[i].end > ranges[out - 1].end) {
                    ranges[out - 1].end = ranges[i].end;
                }
            } else {
                ranges[out++] = ranges[i];
            }
        }
        count = out;
    }

    img->func_ranges = ranges;
    img->func_count = count;
    return RW_ELF_OK;
}

RwElfError rw_elf_parse(const uint8_t *data, size_t size, RwElfImage *out) {
    if (!data || !out) return RW_ELF_ERR_NULL;
    memset(out, 0, sizeof(*out));

    if (size < sizeof(RwElf64Ehdr)) return RW_ELF_ERR_TOO_SMALL;
    memcpy(&out->ehdr, data, sizeof(RwElf64Ehdr));
    const RwElf64Ehdr *eh = &out->ehdr;

    if (eh->e_ident[0] != RW_ELF_MAGIC0 ||
        eh->e_ident[1] != RW_ELF_MAGIC1 ||
        eh->e_ident[2] != RW_ELF_MAGIC2 ||
        eh->e_ident[3] != RW_ELF_MAGIC3) {
        return RW_ELF_ERR_MAGIC;
    }
    if (eh->e_ident[4] != RW_ELFCLASS64)  return RW_ELF_ERR_CLASS;
    if (eh->e_ident[5] != RW_ELFDATA2LSB) return RW_ELF_ERR_ENDIAN;
    if (eh->e_ident[6] != RW_EV_CURRENT || eh->e_version != RW_EV_CURRENT) {
        return RW_ELF_ERR_VERSION;
    }
    if (eh->e_type != RW_ET_DYN && eh->e_type != RW_ET_EXEC) return RW_ELF_ERR_TYPE;
    if (eh->e_machine != RW_EM_X86_64) return RW_ELF_ERR_MACHINE;
    if (eh->e_ehsize != sizeof(RwElf64Ehdr)) return RW_ELF_ERR_EHSIZE;

    if (eh->e_phentsize != sizeof(RwElf64Phdr) || eh->e_phnum == 0 || eh->e_phnum > RW_MAX_PHNUM) {
        return RW_ELF_ERR_PHDR;
    }
    uint64_t ph_bytes = 0, ph_end = 0;
    if (mul_u64_overflow(eh->e_phnum, sizeof(RwElf64Phdr), &ph_bytes) ||
        add_u64_overflow(eh->e_phoff, ph_bytes, &ph_end) ||
        ph_end > (uint64_t)size) {
        return RW_ELF_ERR_PHDR;
    }

    out->is_pie = (eh->e_type == RW_ET_DYN);
    out->phdrs = (RwElf64Phdr *)malloc((size_t)ph_bytes);
    if (!out->phdrs) return RW_ELF_ERR_OOM;
    memcpy(out->phdrs, data + eh->e_phoff, (size_t)ph_bytes);

    RwCodeRange load_ranges[RW_MAX_PHNUM];
    size_t load_count = 0;
    uint64_t min_v = UINT64_MAX;
    uint64_t max_v = 0;
    bool entry_ok = false;
    bool seen_phdr = false, seen_dynamic = false, seen_tls = false;
    uint64_t phdr_memsz = 0;

    for (uint16_t i = 0; i < eh->e_phnum; i++) {
        const RwElf64Phdr *p = &out->phdrs[i];
        if (p->p_type == RW_PT_INTERP) {
            rw_elf_free(out);
            return RW_ELF_ERR_DYNAMIC;
        }
        if (p->p_type == RW_PT_PHDR) {
            uint64_t pend = 0;
            if (seen_phdr || p->p_filesz < ph_bytes || p->p_memsz < ph_bytes ||
                add_u64_overflow(p->p_vaddr, p->p_memsz, &pend)) {
                rw_elf_free(out);
                return RW_ELF_ERR_PHDR;
            }
            seen_phdr = true;
            out->has_phdr_vaddr = true;
            out->phdr_vaddr = p->p_vaddr;
            phdr_memsz = p->p_memsz;
        }
        if (p->p_type == RW_PT_DYNAMIC) {
            uint64_t dyn_end = 0, dyn_mend = 0;
            if (seen_dynamic || p->p_filesz > p->p_memsz ||
                (p->p_filesz % sizeof(RwElf64Dyn)) != 0 ||
                add_u64_overflow(p->p_offset, p->p_filesz, &dyn_end) || dyn_end > (uint64_t)size ||
                add_u64_overflow(p->p_vaddr, p->p_memsz, &dyn_mend)) {
                rw_elf_free(out);
                return RW_ELF_ERR_PHDR;
            }
            seen_dynamic = true;
            out->has_dynamic = true;
            out->dynamic_offset = p->p_offset;
            out->dynamic_filesz = p->p_filesz;
        }
        if (p->p_type == RW_PT_TLS) {
            uint64_t tls_file_end = 0, tls_mem_end = 0;
            if (seen_tls || !is_pow2_or_zero(p->p_align) ||
                p->p_filesz > p->p_memsz ||
                add_u64_overflow(p->p_offset, p->p_filesz, &tls_file_end) ||
                tls_file_end > (uint64_t)size ||
                add_u64_overflow(p->p_vaddr, p->p_memsz, &tls_mem_end)) {
                rw_elf_free(out);
                return RW_ELF_ERR_SEGMENT_BOUNDS;
            }
            seen_tls = true;
            out->has_tls = true;
            out->tls_phdr = *p;
        }
        if (p->p_type != RW_PT_LOAD) continue;

        if (!is_pow2_or_zero(p->p_align)) {
            rw_elf_free(out);
            return RW_ELF_ERR_SEGMENT_ALIGN;
        }
        if (p->p_align > 1 && ((p->p_vaddr ^ p->p_offset) & (p->p_align - 1ULL)) != 0) {
            rw_elf_free(out);
            return RW_ELF_ERR_SEGMENT_ALIGN;
        }
        if (p->p_filesz > p->p_memsz) {
            rw_elf_free(out);
            return RW_ELF_ERR_SEGMENT_BOUNDS;
        }

        uint64_t f_end = 0, m_end = 0;
        if (add_u64_overflow(p->p_offset, p->p_filesz, &f_end) || f_end > (uint64_t)size) {
            rw_elf_free(out);
            return RW_ELF_ERR_SEGMENT_BOUNDS;
        }
        if (add_u64_overflow(p->p_vaddr, p->p_memsz, &m_end)) {
            rw_elf_free(out);
            return RW_ELF_ERR_SEGMENT_BOUNDS;
        }
        if (p->p_memsz == 0) continue;

        uint64_t page_start = align_down_u64(p->p_vaddr, RW_PAGE_SIZE);
        uint64_t page_end = 0;
        if (!align_up_u64(m_end, RW_PAGE_SIZE, &page_end)) {
            rw_elf_free(out);
            return RW_ELF_ERR_SEGMENT_BOUNDS;
        }

        if (page_start < min_v) min_v = page_start;
        if (page_end > max_v) max_v = page_end;

        load_ranges[load_count].start = page_start;
        load_ranges[load_count].end = page_end;
        load_count++;

        if ((p->p_flags & RW_PF_X) != 0 &&
            eh->e_entry >= p->p_vaddr &&
            eh->e_entry < p->p_vaddr + p->p_filesz) {
            entry_ok = true;
        }
    }

    if (load_count == 0) { rw_elf_free(out); return RW_ELF_ERR_NO_LOAD; }
    if (!entry_ok) { rw_elf_free(out); return RW_ELF_ERR_ENTRY; }
    if (max_v <= min_v || (max_v - min_v) > RW_MAX_IMAGE_SPAN) {
        rw_elf_free(out);
        return RW_ELF_ERR_LIMIT;
    }

    if (out->has_phdr_vaddr) {
        uint64_t ph_off_unused = 0;
        if (!rw_elf_vaddr_to_offset(out, out->phdr_vaddr, phdr_memsz, &ph_off_unused)) {
            rw_elf_free(out);
            return RW_ELF_ERR_PHDR;
        }
    }

    qsort(load_ranges, load_count, sizeof(RwCodeRange), cmp_range);
    for (size_t i = 1; i < load_count; i++) {
        if (load_ranges[i].start < load_ranges[i - 1].end) {
            /* Note: two segments may share a boundary page only if non-overlapping by vaddr,
               but Rattle and ld produce page-separated segments; reject overlapping page ranges
               so VirtualProtect permissions stay unambiguous. */
            rw_elf_free(out);
            return RW_ELF_ERR_SEGMENT_OVERLAP;
        }
    }

    out->load_count = load_count;
    out->min_vaddr = min_v;
    out->max_vaddr = max_v;

    if (!out->has_phdr_vaddr) {
        for (uint16_t i = 0; i < eh->e_phnum; i++) {
            const RwElf64Phdr *p = &out->phdrs[i];
            if (p->p_type != RW_PT_LOAD) continue;
            if (eh->e_phoff >= p->p_offset &&
                eh->e_phoff + ph_bytes <= p->p_offset + p->p_filesz) {
                out->has_phdr_vaddr = true;
                out->phdr_vaddr = p->p_vaddr + (eh->e_phoff - p->p_offset);
                break;
            }
        }
    }

    RwElfError sh_err = extract_func_ranges(data, size, out);
    if (sh_err != RW_ELF_OK) {
        rw_elf_free(out);
        return sh_err;
    }

    return RW_ELF_OK;
}

void rw_elf_free(RwElfImage *img) {
    if (!img) return;
    free(img->phdrs);
    free(img->func_ranges);
    memset(img, 0, sizeof(*img));
}

bool rw_elf_vaddr_to_offset(const RwElfImage *img, uint64_t vaddr, uint64_t len, uint64_t *out_offset) {
    if (!img || !out_offset) return false;
    uint64_t end = 0;
    if (add_u64_overflow(vaddr, len, &end)) return false;
    for (uint16_t i = 0; i < img->ehdr.e_phnum; i++) {
        const RwElf64Phdr *p = &img->phdrs[i];
        if (p->p_type != RW_PT_LOAD) continue;
        uint64_t seg_end = p->p_vaddr + p->p_filesz;
        if (len == 0) {
            if (vaddr >= p->p_vaddr && vaddr < seg_end) {
                *out_offset = p->p_offset + (vaddr - p->p_vaddr);
                return true;
            }
        } else if (vaddr >= p->p_vaddr && end <= seg_end) {
            *out_offset = p->p_offset + (vaddr - p->p_vaddr);
            return true;
        }
    }
    return false;
}
