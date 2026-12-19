#include "bundle_fmt.h"
#include "elf64.h"

#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static uint8_t *read_all_w(const wchar_t *path, size_t *out_len) {
    FILE *f = _wfopen(path, L"rb");
    if (!f) return NULL;
    if (_fseeki64(f, 0, SEEK_END) != 0) { fclose(f); return NULL; }
    long long sz = _ftelli64(f);
    if (sz < 0) { fclose(f); return NULL; }
    if (_fseeki64(f, 0, SEEK_SET) != 0) { fclose(f); return NULL; }
    uint8_t *buf = (uint8_t *)malloc((size_t)sz > 0 ? (size_t)sz : 1);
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

static bool resolve_default_stub(wchar_t *out, size_t cap) {
    DWORD n = GetModuleFileNameW(NULL, out, (DWORD)cap);
    if (n == 0 || n >= cap) return false;
    wchar_t *sep = NULL;
    for (wchar_t *p = out; *p != L'\0'; p++) {
        if (*p == L'\\' || *p == L'/') sep = p;
    }
    const wchar_t *name = L"rattle-win.exe";
    size_t name_len = wcslen(name);
    if (sep) {
        size_t dir_len = (size_t)(sep - out + 1);
        if (dir_len + name_len + 1 > cap) return false;
        wcscpy(out + dir_len, name);
    } else {
        if (name_len + 1 > cap) return false;
        wcscpy(out, name);
    }
    return true;
}

int wmain(int argc, wchar_t **argv) {
    if (argc != 3 && argc != 4) {
        fprintf(stderr, "usage: rattle2exe <input.elf> <output.exe> [stub.exe]\n");
        return 2;
    }
    const wchar_t *in_elf = argv[1];
    const wchar_t *out_exe = argv[2];
    wchar_t default_stub[MAX_PATH * 2];
    const wchar_t *stub_path = NULL;
    if (argc == 4) {
        stub_path = argv[3];
    } else {
        if (!resolve_default_stub(default_stub, sizeof(default_stub) / sizeof(default_stub[0]))) {
            fprintf(stderr, "rattle2exe: failed to resolve stub path\n");
            return 2;
        }
        stub_path = default_stub;
    }

    size_t elf_len = 0;
    uint8_t *elf = read_all_w(in_elf, &elf_len);
    if (!elf) {
        fwprintf(stderr, L"rattle2exe: cannot read ELF '%ls'\n", in_elf);
        return 1;
    }

    RwElfImage img;
    RwElfError err = rw_elf_parse(elf, elf_len, &img);
    if (err != RW_ELF_OK) {
        fwprintf(stderr, L"rattle2exe: invalid ELF '%ls': %hs\n", in_elf, rw_elf_strerror(err));
        free(elf);
        return 1;
    }
    rw_elf_free(&img);

    size_t stub_len = 0;
    uint8_t *stub = read_all_w(stub_path, &stub_len);
    if (!stub) {
        fwprintf(stderr, L"rattle2exe: cannot read stub '%ls'\n", stub_path);
        free(elf);
        return 1;
    }

    /* Prevent double-bundling if someone passes an already-bundled stub. */
    if (stub_len >= sizeof(RwBundleFooter)) {
        RwBundleFooter tail;
        memcpy(&tail, stub + stub_len - sizeof(tail), sizeof(tail));
        if (memcmp(tail.magic, RW_BUNDLE_MAGIC, sizeof(tail.magic)) == 0) {
            fwprintf(stderr, L"rattle2exe: stub '%ls' already contains an embedded payload\n", stub_path);
            free(stub);
            free(elf);
            return 1;
        }
    }

    RwBundleFooter footer;
    memset(&footer, 0, sizeof(footer));
    footer.payload_offset = (uint64_t)stub_len;
    footer.payload_size = (uint64_t)elf_len;
    footer.payload_fnv1a64 = rw_fnv1a64(elf, elf_len);
    footer.version = RW_BUNDLE_VERSION;
    memcpy(footer.magic, RW_BUNDLE_MAGIC, sizeof(footer.magic));

    FILE *out = _wfopen(out_exe, L"wb");
    if (!out) {
        fwprintf(stderr, L"rattle2exe: cannot create '%ls'\n", out_exe);
        free(stub);
        free(elf);
        return 1;
    }

    bool ok = (fwrite(stub, 1, stub_len, out) == stub_len) &&
              (fwrite(elf, 1, elf_len, out) == elf_len) &&
              (fwrite(&footer, 1, sizeof(footer), out) == sizeof(footer));
    if (fclose(out) != 0) ok = false;

    free(stub);
    free(elf);
    if (!ok) {
        fwprintf(stderr, L"rattle2exe: write failed for '%ls'\n", out_exe);
        return 1;
    }

    wprintf(L"bundled %ls (%zu bytes) -> %ls (%llu bytes)\n",
        in_elf, elf_len, out_exe,
        (unsigned long long)(stub_len + elf_len + sizeof(footer)));
    return 0;
}
