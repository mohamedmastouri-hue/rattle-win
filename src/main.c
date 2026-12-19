#include "bundle_fmt.h"
#include "win_sys.h"

#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef enum {
    RW_BUNDLE_NONE = 0,
    RW_BUNDLE_OK,
    RW_BUNDLE_CORRUPT
} RwBundleStatus;

static char *wide_to_utf8_dup(const wchar_t *w) {
    if (!w) return NULL;
    int need = WideCharToMultiByte(CP_UTF8, 0, w, -1, NULL, 0, NULL, NULL);
    if (need <= 0) return NULL;
    char *out = (char *)malloc((size_t)need);
    if (!out) return NULL;
    if (WideCharToMultiByte(CP_UTF8, 0, w, -1, out, need, NULL, NULL) <= 0) {
        free(out);
        return NULL;
    }
    return out;
}

static uint8_t *read_file_all_w(const wchar_t *path, size_t *out_len) {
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

static RwBundleStatus load_embedded_payload(const wchar_t *self_path, uint8_t **out_buf, size_t *out_len) {
    FILE *f = _wfopen(self_path, L"rb");
    if (!f) return RW_BUNDLE_NONE;
    if (_fseeki64(f, 0, SEEK_END) != 0) { fclose(f); return RW_BUNDLE_NONE; }
    long long fsz = _ftelli64(f);
    if (fsz < (long long)sizeof(RwBundleFooter)) { fclose(f); return RW_BUNDLE_NONE; }

    if (_fseeki64(f, fsz - (long long)sizeof(RwBundleFooter), SEEK_SET) != 0) {
        fclose(f);
        return RW_BUNDLE_NONE;
    }
    RwBundleFooter ft;
    if (fread(&ft, 1, sizeof(ft), f) != sizeof(ft)) { fclose(f); return RW_BUNDLE_NONE; }
    if (memcmp(ft.magic, RW_BUNDLE_MAGIC, sizeof(ft.magic)) != 0) {
        fclose(f);
        return RW_BUNDLE_NONE;
    }
    if (ft.version != RW_BUNDLE_VERSION || ft.payload_size == 0) {
        fprintf(stderr, "rattle-win: corrupt bundle footer version/size\n");
        fclose(f);
        return RW_BUNDLE_CORRUPT;
    }
    uint64_t avail = (uint64_t)fsz - sizeof(RwBundleFooter);
    if (ft.payload_offset > avail || ft.payload_size > avail - ft.payload_offset) {
        fprintf(stderr, "rattle-win: corrupt bundle footer bounds\n");
        fclose(f);
        return RW_BUNDLE_CORRUPT;
    }
    uint8_t *buf = (uint8_t *)malloc((size_t)ft.payload_size);
    if (!buf) {
        fprintf(stderr, "rattle-win: out of memory reading embedded payload\n");
        fclose(f);
        return RW_BUNDLE_CORRUPT;
    }
    if (_fseeki64(f, (long long)ft.payload_offset, SEEK_SET) != 0 ||
        fread(buf, 1, (size_t)ft.payload_size, f) != (size_t)ft.payload_size) {
        fprintf(stderr, "rattle-win: failed reading embedded payload\n");
        free(buf);
        fclose(f);
        return RW_BUNDLE_CORRUPT;
    }
    fclose(f);

    uint64_t got_hash = rw_fnv1a64(buf, (size_t)ft.payload_size);
    if (got_hash != ft.payload_fnv1a64) {
        fprintf(stderr, "rattle-win: embedded payload checksum mismatch\n");
        free(buf);
        return RW_BUNDLE_CORRUPT;
    }
    *out_buf = buf;
    *out_len = (size_t)ft.payload_size;
    return RW_BUNDLE_OK;
}

static void free_str_list(char **list) {
    if (!list) return;
    for (size_t i = 0; list[i]; i++) free(list[i]);
    free(list);
}

static char **convert_env_to_utf8(wchar_t **wenv) {
    size_t count = 0;
    if (wenv) {
        while (wenv[count]) count++;
    }
    char **out = (char **)calloc(count + 1, sizeof(char *));
    if (!out) return NULL;
    size_t k = 0;
    for (size_t i = 0; i < count; i++) {
        char *s = wide_to_utf8_dup(wenv[i]);
        if (!s) {
            free_str_list(out);
            return NULL;
        }
        out[k++] = s;
    }
    out[k] = NULL;
    return out;
}

static void print_usage(void) {
    fprintf(stderr,
        "usage: rattle-win [--trace] [--strict] <program.elf> [-- args...]\n"
        "Runs a static-PIE/static Linux x86-64 ELF binary (such as Rattle output)\n"
        "natively on Windows with no WSL.\n");
}

int wmain(int argc, wchar_t **wargv) {
    wchar_t wself[MAX_PATH * 2];
    DWORD n = GetModuleFileNameW(NULL, wself, (DWORD)(sizeof(wself) / sizeof(wself[0])));
    if (n == 0 || n >= sizeof(wself) / sizeof(wself[0])) {
        wself[0] = L'\0';
    }
    char *self_utf8 = (wself[0] != L'\0') ? wide_to_utf8_dup(wself) : NULL;

    char **argv = (char **)calloc((size_t)argc + 1, sizeof(char *));
    char **envp = convert_env_to_utf8(_wenviron);
    if (!argv || !envp) {
        free(self_utf8);
        free(argv);
        free_str_list(envp);
        return 127;
    }
    for (int i = 0; i < argc; i++) {
        argv[i] = wide_to_utf8_dup(wargv[i]);
        if (!argv[i]) {
            free(self_utf8);
            free_str_list(argv);
            free_str_list(envp);
            return 127;
        }
    }

    int ret_code = 0;
    uint8_t *embedded = NULL;
    size_t embedded_len = 0;
    RwBundleStatus bstat = (wself[0] != L'\0')
        ? load_embedded_payload(wself, &embedded, &embedded_len)
        : RW_BUNDLE_NONE;

    if (bstat == RW_BUNDLE_CORRUPT) {
        ret_code = 127;
        goto done;
    }
    if (bstat == RW_BUNDLE_OK) {
        RwRunOptions opts = { .trace_syscalls = false, .strict_syscalls = false };
        int rc = rw_run_elf(embedded, embedded_len, self_utf8 ? self_utf8 : "",
            argc, (const char *const *)argv, (const char *const *)envp, &opts);
        free(embedded);
        ret_code = rc < 0 ? 127 : rc;
        goto done;
    }

    RwRunOptions opts = { .trace_syscalls = false, .strict_syscalls = false };
    int idx = 1;
    while (idx < argc) {
        if (strcmp(argv[idx], "--trace") == 0) {
            opts.trace_syscalls = true;
            idx++;
        } else if (strcmp(argv[idx], "--strict") == 0) {
            opts.strict_syscalls = true;
            idx++;
        } else if (strcmp(argv[idx], "-h") == 0 || strcmp(argv[idx], "--help") == 0) {
            print_usage();
            ret_code = 0;
            goto done;
        } else if (strcmp(argv[idx], "--") == 0) {
            idx++;
            break;
        } else {
            break;
        }
    }

    if (idx >= argc) {
        print_usage();
        ret_code = 2;
        goto done;
    }

    const wchar_t *elf_wpath = wargv[idx];
    const char *elf_path = argv[idx];
    int guest_argc = argc - idx;
    const char **guest_argv = (const char **)malloc((size_t)(guest_argc + 1) * sizeof(const char *));
    if (!guest_argv) {
        ret_code = 127;
        goto done;
    }
    if (guest_argc >= 2 && strcmp(argv[idx + 1], "--") == 0) {
        int real_argc = guest_argc - 1;
        guest_argv[0] = argv[idx];
        for (int i = 2; i < guest_argc; i++) guest_argv[i - 1] = argv[idx + i];
        guest_argv[real_argc] = NULL;
        guest_argc = real_argc;
    } else {
        for (int i = 0; i < guest_argc; i++) guest_argv[i] = argv[idx + i];
        guest_argv[guest_argc] = NULL;
    }

    size_t elf_len = 0;
    uint8_t *elf_bytes = read_file_all_w(elf_wpath, &elf_len);
    if (!elf_bytes) {
        fprintf(stderr, "rattle-win: failed to read '%s'\n", elf_path);
        free((void *)guest_argv);
        ret_code = 2;
        goto done;
    }

    int rc = rw_run_elf(elf_bytes, elf_len, elf_path, guest_argc,
        (const char *const *)guest_argv, (const char *const *)envp, &opts);
    free(elf_bytes);
    free((void *)guest_argv);
    ret_code = rc < 0 ? 127 : rc;

done:
    free(self_utf8);
    free_str_list(argv);
    free_str_list(envp);
    return ret_code;
}
