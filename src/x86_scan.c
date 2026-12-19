#include "x86_scan.h"

#include <stdlib.h>
#include <string.h>

/* Flags for 1-byte and 0F-escaped opcode tables (Intel SDM Vol. 2 / AMD64 Vol. 3). */
#define F_NONE   0x00u
#define F_MODRM  0x01u
#define F_IMM8   0x02u
#define F_IMM16  0x04u
#define F_IMM32  0x08u
#define F_IMMZ   0x10u /* 16-bit with 66h, else 32-bit */
#define F_IMM64V 0x20u /* 16-bit with 66h, 64-bit with REX.W, else 32-bit (B8..BF) */
#define F_MOFFS  0x40u /* 64-bit offset, or 32-bit with 67h (A0..A3) */
#define F_GRP    0x80u /* F6/F7 imm depends on ModRM.reg */

static const uint8_t k_op1[256] = {
    /* 00-07 */ F_MODRM, F_MODRM, F_MODRM, F_MODRM, F_IMM8, F_IMMZ, F_NONE, F_NONE,
    /* 08-0F */ F_MODRM, F_MODRM, F_MODRM, F_MODRM, F_IMM8, F_IMMZ, F_NONE, F_NONE,
    /* 10-17 */ F_MODRM, F_MODRM, F_MODRM, F_MODRM, F_IMM8, F_IMMZ, F_NONE, F_NONE,
    /* 18-1F */ F_MODRM, F_MODRM, F_MODRM, F_MODRM, F_IMM8, F_IMMZ, F_NONE, F_NONE,
    /* 20-27 */ F_MODRM, F_MODRM, F_MODRM, F_MODRM, F_IMM8, F_IMMZ, F_NONE, F_NONE,
    /* 28-2F */ F_MODRM, F_MODRM, F_MODRM, F_MODRM, F_IMM8, F_IMMZ, F_NONE, F_NONE,
    /* 30-37 */ F_MODRM, F_MODRM, F_MODRM, F_MODRM, F_IMM8, F_IMMZ, F_NONE, F_NONE,
    /* 38-3F */ F_MODRM, F_MODRM, F_MODRM, F_MODRM, F_IMM8, F_IMMZ, F_NONE, F_NONE,
    /* 40-4F (REX handled as prefix) */
    F_NONE, F_NONE, F_NONE, F_NONE, F_NONE, F_NONE, F_NONE, F_NONE,
    F_NONE, F_NONE, F_NONE, F_NONE, F_NONE, F_NONE, F_NONE, F_NONE,
    /* 50-5F */
    F_NONE, F_NONE, F_NONE, F_NONE, F_NONE, F_NONE, F_NONE, F_NONE,
    F_NONE, F_NONE, F_NONE, F_NONE, F_NONE, F_NONE, F_NONE, F_NONE,
    /* 60-67 */ F_NONE, F_NONE, F_NONE, F_MODRM, F_NONE, F_NONE, F_NONE, F_NONE,
    /* 68-6F */ F_IMMZ, F_MODRM | F_IMMZ, F_IMM8, F_MODRM | F_IMM8, F_NONE, F_NONE, F_NONE, F_NONE,
    /* 70-7F */
    F_IMM8, F_IMM8, F_IMM8, F_IMM8, F_IMM8, F_IMM8, F_IMM8, F_IMM8,
    F_IMM8, F_IMM8, F_IMM8, F_IMM8, F_IMM8, F_IMM8, F_IMM8, F_IMM8,
    /* 80-87 */ F_MODRM | F_IMM8, F_MODRM | F_IMMZ, F_MODRM | F_IMM8, F_MODRM | F_IMM8, F_MODRM, F_MODRM, F_MODRM, F_MODRM,
    /* 88-8F */ F_MODRM, F_MODRM, F_MODRM, F_MODRM, F_MODRM, F_MODRM, F_MODRM, F_MODRM,
    /* 90-97 */ F_NONE, F_NONE, F_NONE, F_NONE, F_NONE, F_NONE, F_NONE, F_NONE,
    /* 98-9F */ F_NONE, F_NONE, F_NONE, F_NONE, F_NONE, F_NONE, F_NONE, F_NONE,
    /* A0-A7 */ F_MOFFS, F_MOFFS, F_MOFFS, F_MOFFS, F_NONE, F_NONE, F_NONE, F_NONE,
    /* A8-AF */ F_IMM8, F_IMMZ, F_NONE, F_NONE, F_NONE, F_NONE, F_NONE, F_NONE,
    /* B0-B7 */ F_IMM8, F_IMM8, F_IMM8, F_IMM8, F_IMM8, F_IMM8, F_IMM8, F_IMM8,
    /* B8-BF */ F_IMM64V, F_IMM64V, F_IMM64V, F_IMM64V, F_IMM64V, F_IMM64V, F_IMM64V, F_IMM64V,
    /* C0-C7 */ F_MODRM | F_IMM8, F_MODRM | F_IMM8, F_IMM16, F_NONE, F_NONE, F_NONE, F_MODRM | F_IMM8, F_MODRM | F_IMMZ,
    /* C8-CF */ F_IMM16 | F_IMM8, F_NONE, F_IMM16, F_NONE, F_NONE, F_IMM8, F_NONE, F_NONE,
    /* D0-D7 */ F_MODRM, F_MODRM, F_MODRM, F_MODRM, F_IMM8, F_IMM8, F_NONE, F_NONE,
    /* D8-DF (x87 escape) */ F_MODRM, F_MODRM, F_MODRM, F_MODRM, F_MODRM, F_MODRM, F_MODRM, F_MODRM,
    /* E0-E7 */ F_IMM8, F_IMM8, F_IMM8, F_IMM8, F_IMM8, F_IMM8, F_IMM8, F_IMM8,
    /* E8-EF */ F_IMM32, F_IMM32, F_NONE, F_IMM8, F_NONE, F_NONE, F_NONE, F_NONE,
    /* F0-F7 */ F_NONE, F_NONE, F_NONE, F_NONE, F_NONE, F_NONE, F_MODRM | F_GRP, F_MODRM | F_GRP,
    /* F8-FF */ F_NONE, F_NONE, F_NONE, F_NONE, F_NONE, F_NONE, F_MODRM, F_MODRM,
};

/* 0F xx two-byte opcode table (excludes 0F 38 and 0F 3A, handled directly). */
static const uint8_t k_op0f[256] = {
    /* 00-07 */ F_MODRM, F_MODRM, F_MODRM, F_MODRM, F_NONE, F_NONE, F_NONE, F_NONE,
    /* 08-0F */ F_NONE, F_NONE, F_NONE, F_NONE, F_NONE, F_MODRM, F_NONE, F_MODRM | F_IMM8,
    /* 10-17 */ F_MODRM, F_MODRM, F_MODRM, F_MODRM, F_MODRM, F_MODRM, F_MODRM, F_MODRM,
    /* 18-1F */ F_MODRM, F_MODRM, F_MODRM, F_MODRM, F_MODRM, F_MODRM, F_MODRM, F_MODRM,
    /* 20-27 */ F_MODRM, F_MODRM, F_MODRM, F_MODRM, F_NONE, F_NONE, F_NONE, F_NONE,
    /* 28-2F */ F_MODRM, F_MODRM, F_MODRM, F_MODRM, F_MODRM, F_MODRM, F_MODRM, F_MODRM,
    /* 30-37 */ F_NONE, F_NONE, F_NONE, F_NONE, F_NONE, F_NONE, F_NONE, F_NONE,
    /* 38-3F */ F_NONE, F_NONE, F_NONE, F_NONE, F_NONE, F_NONE, F_NONE, F_NONE,
    /* 40-4F */
    F_MODRM, F_MODRM, F_MODRM, F_MODRM, F_MODRM, F_MODRM, F_MODRM, F_MODRM,
    F_MODRM, F_MODRM, F_MODRM, F_MODRM, F_MODRM, F_MODRM, F_MODRM, F_MODRM,
    /* 50-5F */
    F_MODRM, F_MODRM, F_MODRM, F_MODRM, F_MODRM, F_MODRM, F_MODRM, F_MODRM,
    F_MODRM, F_MODRM, F_MODRM, F_MODRM, F_MODRM, F_MODRM, F_MODRM, F_MODRM,
    /* 60-6F */
    F_MODRM, F_MODRM, F_MODRM, F_MODRM, F_MODRM, F_MODRM, F_MODRM, F_MODRM,
    F_MODRM, F_MODRM, F_MODRM, F_MODRM, F_MODRM, F_MODRM, F_MODRM, F_MODRM,
    /* 70-77 */ F_MODRM | F_IMM8, F_MODRM | F_IMM8, F_MODRM | F_IMM8, F_MODRM | F_IMM8, F_MODRM, F_MODRM, F_MODRM, F_NONE,
    /* 78-7F */ F_MODRM, F_MODRM, F_MODRM, F_MODRM, F_MODRM, F_MODRM, F_MODRM, F_MODRM,
    /* 80-8F (Jcc rel32) */
    F_IMM32, F_IMM32, F_IMM32, F_IMM32, F_IMM32, F_IMM32, F_IMM32, F_IMM32,
    F_IMM32, F_IMM32, F_IMM32, F_IMM32, F_IMM32, F_IMM32, F_IMM32, F_IMM32,
    /* 90-9F (SETcc) */
    F_MODRM, F_MODRM, F_MODRM, F_MODRM, F_MODRM, F_MODRM, F_MODRM, F_MODRM,
    F_MODRM, F_MODRM, F_MODRM, F_MODRM, F_MODRM, F_MODRM, F_MODRM, F_MODRM,
    /* A0-A7 */ F_NONE, F_NONE, F_NONE, F_MODRM, F_MODRM | F_IMM8, F_MODRM, F_NONE, F_NONE,
    /* A8-AF */ F_NONE, F_NONE, F_NONE, F_MODRM, F_MODRM | F_IMM8, F_MODRM, F_MODRM, F_MODRM,
    /* B0-B7 */ F_MODRM, F_MODRM, F_MODRM, F_MODRM, F_MODRM, F_MODRM, F_MODRM, F_MODRM,
    /* B8-BF */ F_MODRM, F_MODRM, F_MODRM | F_IMM8, F_MODRM, F_MODRM, F_MODRM, F_MODRM, F_MODRM,
    /* C0-C7 */ F_MODRM, F_MODRM, F_MODRM | F_IMM8, F_MODRM, F_MODRM | F_IMM8, F_MODRM | F_IMM8, F_MODRM | F_IMM8, F_MODRM,
    /* C8-CF */ F_NONE, F_NONE, F_NONE, F_NONE, F_NONE, F_NONE, F_NONE, F_NONE,
    /* D0-DF */
    F_MODRM, F_MODRM, F_MODRM, F_MODRM, F_MODRM, F_MODRM, F_MODRM, F_MODRM,
    F_MODRM, F_MODRM, F_MODRM, F_MODRM, F_MODRM, F_MODRM, F_MODRM, F_MODRM,
    /* E0-EF */
    F_MODRM, F_MODRM, F_MODRM, F_MODRM, F_MODRM, F_MODRM, F_MODRM, F_MODRM,
    F_MODRM, F_MODRM, F_MODRM, F_MODRM, F_MODRM, F_MODRM, F_MODRM, F_MODRM,
    /* F0-FF */
    F_MODRM, F_MODRM, F_MODRM, F_MODRM, F_MODRM, F_MODRM, F_MODRM, F_MODRM,
    F_MODRM, F_MODRM, F_MODRM, F_MODRM, F_MODRM, F_MODRM, F_MODRM, F_MODRM,
};

static bool is_legacy_prefix(uint8_t b) {
    switch (b) {
        case 0x26: case 0x2e: case 0x36: case 0x3e:
        case 0x64: case 0x65: case 0x66: case 0x67:
        case 0xf0: case 0xf2: case 0xf3:
            return true;
        default:
            return false;
    }
}

static bool consume_modrm(const uint8_t *code, size_t max_len, size_t *pos, bool addr_32, uint8_t *out_reg) {
    if (*pos >= max_len) return false;
    uint8_t modrm = code[(*pos)++];
    uint8_t mod = (uint8_t)(modrm >> 6);
    uint8_t reg = (uint8_t)((modrm >> 3) & 7u);
    uint8_t rm  = (uint8_t)(modrm & 7u);
    if (out_reg) *out_reg = reg;

    (void)addr_32; /* In 64-bit mode, 32-bit address override uses the exact same ModRM/SIB/disp lengths. */
    if (mod == 3) return true;

    if (rm == 4) {
        if (*pos >= max_len) return false;
        uint8_t sib = code[(*pos)++];
        uint8_t base = (uint8_t)(sib & 7u);
        if (mod == 0 && base == 5) {
            if (max_len - *pos < 4) return false;
            *pos += 4;
            return true;
        }
    } else if (mod == 0 && rm == 5) {
        if (max_len - *pos < 4) return false;
        *pos += 4;
        return true;
    }

    if (mod == 1) {
        if (max_len - *pos < 1) return false;
        *pos += 1;
    } else if (mod == 2) {
        if (max_len - *pos < 4) return false;
        *pos += 4;
    }
    return true;
}

static bool consume_flags(
    const uint8_t *code, size_t max_len, size_t *pos,
    uint8_t flags, uint8_t op, bool p66, bool p67, bool rex_w
) {
    uint8_t modrm_reg = 0;
    if (flags & F_MODRM) {
        if (!consume_modrm(code, max_len, pos, p67, &modrm_reg)) return false;
    }
    if (flags & F_MOFFS) {
        size_t need = p67 ? 4 : 8;
        if (max_len - *pos < need) return false;
        *pos += need;
    }
    if (flags & F_GRP) {
        /* F6/F7: TEST (reg==0 or reg==1) carries an immediate; all others do not. */
        if (modrm_reg == 0 || modrm_reg == 1) {
            size_t imm = (op == 0xf6) ? 1 : (p66 && !rex_w ? 2 : 4);
            if (max_len - *pos < imm) return false;
            *pos += imm;
        }
    }
    if (flags & F_IMM8) {
        if (max_len - *pos < 1) return false;
        *pos += 1;
    }
    if (flags & F_IMM16) {
        if (max_len - *pos < 2) return false;
        *pos += 2;
    }
    if (flags & F_IMM32) {
        if (max_len - *pos < 4) return false;
        *pos += 4;
    }
    if (flags & F_IMMZ) {
        size_t imm = (p66 && !rex_w) ? 2 : 4;
        if (max_len - *pos < imm) return false;
        *pos += imm;
    }
    if (flags & F_IMM64V) {
        size_t imm = rex_w ? 8 : (p66 ? 2 : 4);
        if (max_len - *pos < imm) return false;
        *pos += imm;
    }
    return true;
}

bool rw_x86_decode_len(const uint8_t *code, size_t max_len, RwX86Insn *out) {
    if (!code || !out || max_len == 0) return false;
    memset(out, 0, sizeof(*out));

    size_t limit = max_len < 15 ? max_len : 15;
    size_t pos = 0;
    bool p66 = false, p67 = false, p_f0 = false, p_f2 = false, p_f3 = false, rex_w = false;

    /* Consume legacy and REX prefixes. Per Intel/AMD 64-bit rules, a REX prefix is
     * only effective immediately before the opcode (a following legacy prefix voids it). */
    while (pos < limit) {
        uint8_t pb = code[pos];
        if (is_legacy_prefix(pb)) {
            if (pb == 0x66) p66 = true;
            else if (pb == 0x67) p67 = true;
            else if (pb == 0xf0) p_f0 = true;
            else if (pb == 0xf2) p_f2 = true;
            else if (pb == 0xf3) p_f3 = true;
            rex_w = false;
            pos++;
            continue;
        }
        if (pb >= 0x40 && pb <= 0x4f) {
            rex_w = (pb & 0x08u) != 0;
            pos++;
            continue;
        }
        break;
    }

    if (pos >= limit) return false;

    /* VEX (2-byte C5, 3-byte C4) and EVEX (4-byte 62) in 64-bit mode.
     * Legacy LOCK/66/F2/F3 or REX immediately before VEX/EVEX triggers #UD. */
    uint8_t b = code[pos];
    if (b == 0xc5 || b == 0xc4 || b == 0x62) {
        if (p66 || p_f0 || p_f2 || p_f3 || (pos > 0 && code[pos - 1] >= 0x40 && code[pos - 1] <= 0x4f)) {
            return false;
        }
        uint8_t map = 1;
        if (b == 0xc5) {
            if (limit - pos < 3) return false;
            pos += 2;
            map = 1;
        } else if (b == 0xc4) {
            if (limit - pos < 4) return false;
            map = (uint8_t)(code[pos + 1] & 0x1fu);
            rex_w = (code[pos + 2] & 0x80u) != 0;
            pos += 3;
            if (map == 0 || map > 3) return false;
        } else { /* EVEX 0x62 */
            if (limit - pos < 5) return false;
            map = (uint8_t)(code[pos + 1] & 0x07u);
            rex_w = (code[pos + 2] & 0x80u) != 0;
            pos += 4;
            if (map == 0 || map > 7) return false;
        }
        out->opcode_offset = (uint8_t)pos;
        uint8_t op = code[pos++];
        uint8_t flags = F_MODRM;
        if (map == 1) {
            if (op == 0x77) {
                flags = F_NONE; /* vzeroupper / vzeroall */
            } else {
                flags = k_op0f[op];
            }
        } else if (map == 2) {
            /* VEX/EVEX map 2 (0F 38): all instructions take ModRM and no imm. */
            flags = F_MODRM;
        } else if (map == 3) {
            /* VEX/EVEX map 3 (0F 3A): all instructions take ModRM + imm8. */
            flags = F_MODRM | F_IMM8;
        } else {
            /* EVEX map 4/5/6/7 (APX/FP16/etc.): conservative ModRM handling. */
            flags = F_MODRM;
        }
        if (!consume_flags(code, limit, &pos, flags, op, p66, p67, rex_w)) return false;
        out->length = (uint8_t)pos;
        return true;
    }

    out->opcode_offset = (uint8_t)pos;
    uint8_t op = code[pos++];

    if (op == 0x0f) {
        if (pos >= limit) return false;
        uint8_t op2 = code[pos++];
        if (op2 == 0x05) {
            out->is_syscall = true;
            out->length = (uint8_t)pos;
            return true;
        }
        if (op2 == 0x38) {
            if (pos >= limit) return false;
            uint8_t op3 = code[pos++];
            uint8_t flags = F_MODRM;
            /* 0F 38 F0/F1 MOVBE, etc. have no imm; all 0F 38 ops use ModRM. */
            (void)op3;
            if (!consume_flags(code, limit, &pos, flags, op3, p66, p67, rex_w)) return false;
            out->length = (uint8_t)pos;
            return true;
        }
        if (op2 == 0x3a) {
            if (pos >= limit) return false;
            uint8_t op3 = code[pos++];
            if (!consume_flags(code, limit, &pos, F_MODRM | F_IMM8, op3, p66, p67, rex_w)) return false;
            out->length = (uint8_t)pos;
            return true;
        }
        /* Reject illegal 1-byte/2-byte opcodes that never occur in real code (e.g. 0F 04). */
        if (op2 == 0x04 || op2 == 0x0c || op2 == 0x36 || op2 == 0x39 ||
            op2 == 0x3b || op2 == 0x3c || op2 == 0x3d || op2 == 0x3e || op2 == 0x3f) {
            return false;
        }
        /* 0F 01: handle special 3-byte opcode forms without ModRM ambiguity (all use ModRM). */
        uint8_t flags = k_op0f[op2];
        /* 0F 78 with 66h/F2h is EXTRQ/INSERTQ with imm8, imm8 (SSE4a). */
        if (op2 == 0x78 && (p66 || p_f2)) {
            flags = F_MODRM | F_IMM16;
        }
        if (!consume_flags(code, limit, &pos, flags, op2, p66, p67, rex_w)) return false;
        out->length = (uint8_t)pos;
        return true;
    }

    /* Invalid legacy opcodes in 64-bit mode (helps detect jumping into data during linear scan). */
    if (op == 0x06 || op == 0x07 || op == 0x0e || op == 0x16 || op == 0x17 ||
        op == 0x1e || op == 0x1f || op == 0x27 || op == 0x2f || op == 0x37 ||
        op == 0x3f || op == 0x60 || op == 0x61 || op == 0x82 || op == 0x9a ||
        op == 0xce || op == 0xd4 || op == 0xd5 || op == 0xd6 || op == 0xea) {
        return false;
    }

    if (!consume_flags(code, limit, &pos, k_op1[op], op, p66, p67, rex_w)) return false;
    out->length = (uint8_t)pos;
    return true;
}

static bool add_site(RwSyscallTable *table, uint64_t addr, uint8_t total_len) {
    if (table->count == table->cap) {
        size_t new_cap = table->cap == 0 ? 64 : table->cap * 2;
        RwSyscallSite *tmp = (RwSyscallSite *)realloc(table->sites, new_cap * sizeof(RwSyscallSite));
        if (!tmp) return false;
        table->sites = tmp;
        table->cap = new_cap;
    }
    table->sites[table->count].addr = addr;
    table->sites[table->count].total_len = total_len;
    table->sites[table->count].orig[0] = 0x0f;
    table->sites[table->count].orig[1] = 0x05;
    table->count++;
    return true;
}

bool rw_x86_scan_and_patch(
    uint8_t *code,
    size_t len,
    uint64_t base_vaddr,
    bool patch_ud2,
    RwSyscallTable *table,
    size_t *out_decode_errors
) {
    if (!code || !table) return false;
    size_t errors = 0;
    size_t i = 0;
    while (i < len) {
        RwX86Insn insn;
        if (!rw_x86_decode_len(code + i, len - i, &insn) || insn.length == 0) {
            errors++;
            i += 1;
            continue;
        }
        if (insn.is_syscall) {
            size_t op_pos = i + insn.opcode_offset;
            /* Record instruction start RIP (includes any prefix bytes before 0F 05). */
            if (!add_site(table, base_vaddr + i, insn.length)) {
                if (out_decode_errors) *out_decode_errors = errors;
                return false;
            }
            if (patch_ud2) {
                code[op_pos]     = 0x0f;
                code[op_pos + 1] = 0x0b; /* UD2 */
            }
        }
        i += insn.length;
    }
    if (out_decode_errors) *out_decode_errors = errors;
    return true;
}

static int cmp_site(const void *a, const void *b) {
    const RwSyscallSite *sa = (const RwSyscallSite *)a;
    const RwSyscallSite *sb = (const RwSyscallSite *)b;
    if (sa->addr < sb->addr) return -1;
    if (sa->addr > sb->addr) return 1;
    return 0;
}

void rw_syscall_table_sort(RwSyscallTable *table) {
    if (!table || table->count <= 1) return;
    qsort(table->sites, table->count, sizeof(RwSyscallSite), cmp_site);
}

const RwSyscallSite *rw_syscall_table_find(const RwSyscallTable *table, uint64_t addr) {
    if (!table || table->count == 0) return NULL;
    size_t lo = 0, hi = table->count;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        if (table->sites[mid].addr < addr) {
            lo = mid + 1;
        } else if (table->sites[mid].addr > addr) {
            hi = mid;
        } else {
            return &table->sites[mid];
        }
    }
    return NULL;
}

void rw_syscall_table_free(RwSyscallTable *table) {
    if (!table) return;
    free(table->sites);
    memset(table, 0, sizeof(*table));
}
