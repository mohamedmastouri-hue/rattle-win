#ifndef RATTLE_WIN_ELF64_H
#define RATTLE_WIN_ELF64_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define RW_ELF_MAGIC0 0x7f
#define RW_ELF_MAGIC1 'E'
#define RW_ELF_MAGIC2 'L'
#define RW_ELF_MAGIC3 'F'

#define RW_ELFCLASS64  2
#define RW_ELFDATA2LSB 1
#define RW_EV_CURRENT  1

#define RW_ET_EXEC 2
#define RW_ET_DYN  3

#define RW_EM_X86_64 62

#define RW_PT_NULL      0
#define RW_PT_LOAD      1
#define RW_PT_DYNAMIC   2
#define RW_PT_INTERP    3
#define RW_PT_NOTE      4
#define RW_PT_PHDR      6
#define RW_PT_TLS       7
#define RW_PT_GNU_RELRO 0x6474e552u

#define RW_PF_X 0x1u
#define RW_PF_W 0x2u
#define RW_PF_R 0x4u

#define RW_DT_NULL    0
#define RW_DT_RELA    7
#define RW_DT_RELASZ  8
#define RW_DT_RELAENT 9

#define RW_R_X86_64_NONE      0u
#define RW_R_X86_64_RELATIVE  8u
#define RW_R_X86_64_IRELATIVE 37u

#define RW_SHT_SYMTAB 2u
#define RW_SHT_STRTAB 3u
#define RW_STT_FUNC   2u

#define RW_PAGE_SIZE 0x1000ULL

typedef struct {
    uint8_t  e_ident[16];
    uint16_t e_type;
    uint16_t e_machine;
    uint32_t e_version;
    uint64_t e_entry;
    uint64_t e_phoff;
    uint64_t e_shoff;
    uint32_t e_flags;
    uint16_t e_ehsize;
    uint16_t e_phentsize;
    uint16_t e_phnum;
    uint16_t e_shentsize;
    uint16_t e_shnum;
    uint16_t e_shstrndx;
} RwElf64Ehdr;

typedef struct {
    uint32_t p_type;
    uint32_t p_flags;
    uint64_t p_offset;
    uint64_t p_vaddr;
    uint64_t p_paddr;
    uint64_t p_filesz;
    uint64_t p_memsz;
    uint64_t p_align;
} RwElf64Phdr;

typedef struct {
    uint32_t sh_name;
    uint32_t sh_type;
    uint64_t sh_flags;
    uint64_t sh_addr;
    uint64_t sh_offset;
    uint64_t sh_size;
    uint32_t sh_link;
    uint32_t sh_info;
    uint64_t sh_addralign;
    uint64_t sh_entsize;
} RwElf64Shdr;

typedef struct {
    uint32_t st_name;
    uint8_t  st_info;
    uint8_t  st_other;
    uint16_t st_shndx;
    uint64_t st_value;
    uint64_t st_size;
} RwElf64Sym;

typedef struct {
    int64_t  d_tag;
    uint64_t d_val;
} RwElf64Dyn;

typedef struct {
    uint64_t r_offset;
    uint64_t r_info;
    int64_t  r_addend;
} RwElf64Rela;

typedef enum {
    RW_ELF_OK = 0,
    RW_ELF_ERR_NULL,
    RW_ELF_ERR_TOO_SMALL,
    RW_ELF_ERR_MAGIC,
    RW_ELF_ERR_CLASS,
    RW_ELF_ERR_ENDIAN,
    RW_ELF_ERR_VERSION,
    RW_ELF_ERR_TYPE,
    RW_ELF_ERR_MACHINE,
    RW_ELF_ERR_EHSIZE,
    RW_ELF_ERR_PHDR,
    RW_ELF_ERR_SHDR,
    RW_ELF_ERR_DYNAMIC,
    RW_ELF_ERR_NO_LOAD,
    RW_ELF_ERR_SEGMENT_BOUNDS,
    RW_ELF_ERR_SEGMENT_OVERLAP,
    RW_ELF_ERR_SEGMENT_ALIGN,
    RW_ELF_ERR_ENTRY,
    RW_ELF_ERR_OOM,
    RW_ELF_ERR_LIMIT
} RwElfError;

typedef struct {
    uint64_t start;
    uint64_t end; /* exclusive virtual address */
} RwCodeRange;

typedef struct {
    RwElf64Ehdr ehdr;
    RwElf64Phdr *phdrs;       /* owned heap copy (avoids unaligned struct casts) */
    size_t load_count;
    uint64_t min_vaddr;       /* page-aligned down */
    uint64_t max_vaddr;       /* page-aligned up (exclusive) */
    uint64_t phdr_vaddr;      /* resolved runtime vaddr offset (before load_bias) */
    bool has_phdr_vaddr;
    bool has_dynamic;
    uint64_t dynamic_offset;
    uint64_t dynamic_filesz;
    bool has_tls;
    RwElf64Phdr tls_phdr;
    bool is_pie;
    RwCodeRange *func_ranges; /* sorted, non-overlapping STT_FUNC ranges inside PF_X PT_LOAD */
    size_t func_count;
} RwElfImage;

const char *rw_elf_strerror(RwElfError err);
RwElfError rw_elf_parse(const uint8_t *data, size_t size, RwElfImage *out);
void rw_elf_free(RwElfImage *img);

/* Translate a virtual address (relative to un-biased ELF vaddrs) to a file offset if backed by file bytes. */
bool rw_elf_vaddr_to_offset(const RwElfImage *img, uint64_t vaddr, uint64_t len, uint64_t *out_offset);

#ifdef __cplusplus
}
#endif

#endif
