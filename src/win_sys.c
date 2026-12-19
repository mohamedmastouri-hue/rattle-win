#include "win_sys.h"

#include <windows.h>
#include <bcrypt.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct {
    uint64_t rbx, rbp, rdi, rsi;
    uint64_t r12, r13, r14, r15;
    uint64_t r8,  r9,  r10, r11;
    uint64_t rcx, rdx, rsp, rip;
    M128A    xmm[16];
} RwCloneCtx;

extern void rw_enter_guest(uint64_t entry_rip, uint64_t guest_rsp, uint64_t *saved_host_rsp);
extern void rw_enter_clone_child(const RwCloneCtx *child, uint64_t *saved_host_rsp);
extern void rw_return_to_host(uint64_t saved_host_rsp, int exit_code) __attribute__((noreturn));

/* Linux x86-64 syscall numbers (verified against Ubuntu 24.04 unistd_64.h). */
enum {
    L_SYS_read              = 0,
    L_SYS_write             = 1,
    L_SYS_open              = 2,
    L_SYS_close             = 3,
    L_SYS_stat              = 4,
    L_SYS_fstat             = 5,
    L_SYS_lstat             = 6,
    L_SYS_lseek             = 8,
    L_SYS_mmap              = 9,
    L_SYS_mprotect          = 10,
    L_SYS_munmap            = 11,
    L_SYS_brk               = 12,
    L_SYS_rt_sigaction      = 13,
    L_SYS_rt_sigprocmask    = 14,
    L_SYS_ioctl             = 16,
    L_SYS_pread64           = 17,
    L_SYS_pwrite64          = 18,
    L_SYS_readv             = 19,
    L_SYS_writev            = 20,
    L_SYS_access            = 21,
    L_SYS_pipe              = 22,
    L_SYS_sched_yield       = 24,
    L_SYS_madvise           = 28,
    L_SYS_dup               = 32,
    L_SYS_dup2              = 33,
    L_SYS_nanosleep         = 35,
    L_SYS_getpid            = 39,
    L_SYS_clone             = 56,
    L_SYS_exit              = 60,
    L_SYS_uname             = 63,
    L_SYS_fcntl             = 72,
    L_SYS_ftruncate         = 77,
    L_SYS_getcwd            = 79,
    L_SYS_chdir             = 80,
    L_SYS_rename            = 82,
    L_SYS_mkdir             = 83,
    L_SYS_rmdir             = 84,
    L_SYS_unlink            = 87,
    L_SYS_readlink          = 89,
    L_SYS_getrlimit         = 97,
    L_SYS_sysinfo           = 99,
    L_SYS_getuid            = 102,
    L_SYS_getgid            = 104,
    L_SYS_geteuid           = 107,
    L_SYS_getegid           = 108,
    L_SYS_getppid           = 110,
    L_SYS_sigaltstack       = 131,
    L_SYS_arch_prctl        = 158,
    L_SYS_gettid            = 186,
    L_SYS_futex             = 202,
    L_SYS_sched_getaffinity = 204,
    L_SYS_set_tid_address   = 218,
    L_SYS_clock_gettime     = 228,
    L_SYS_clock_getres      = 229,
    L_SYS_exit_group        = 231,
    L_SYS_openat            = 257,
    L_SYS_mkdirat           = 258,
    L_SYS_newfstatat        = 262,
    L_SYS_unlinkat          = 263,
    L_SYS_renameat          = 264,
    L_SYS_readlinkat        = 267,
    L_SYS_faccessat         = 269,
    L_SYS_dup3              = 292,
    L_SYS_pipe2             = 293,
    L_SYS_prlimit64         = 302,
    L_SYS_renameat2         = 316,
    L_SYS_getrandom         = 318,
    L_SYS_statx             = 332,
};

/* Linux x86-64 errno constants. */
enum {
    L_EPERM        = 1,
    L_ENOENT       = 2,
    L_ESRCH        = 3,
    L_EINTR        = 4,
    L_EIO          = 5,
    L_EBADF        = 9,
    L_EAGAIN       = 11,
    L_ENOMEM       = 12,
    L_EACCES       = 13,
    L_EFAULT       = 14,
    L_EEXIST       = 17,
    L_ENOTDIR      = 20,
    L_EISDIR       = 21,
    L_EINVAL       = 22,
    L_EMFILE       = 24,
    L_ENOTTY       = 25,
    L_ENOSPC       = 28,
    L_ESPIPE       = 29,
    L_EROFS        = 30,
    L_EPIPE        = 32,
    L_ERANGE       = 34,
    L_ENAMETOOLONG = 36,
    L_ENOSYS       = 38,
    L_ENOTEMPTY    = 39,
    L_ETIMEDOUT    = 110,
};

/* Linux flags & constants (verified on Ubuntu 24.04 x86-64). */
#define L_AT_FDCWD       (-100)
#define L_AT_REMOVEDIR   0x200
#define L_AT_EMPTY_PATH  0x1000

#define L_O_ACCMODE      0x3
#define L_O_RDONLY       0x0
#define L_O_WRONLY       0x1
#define L_O_RDWR         0x2
#define L_O_CREAT        0x40
#define L_O_EXCL         0x80
#define L_O_TRUNC        0x200
#define L_O_APPEND       0x400
#define L_O_DIRECTORY    0x10000
#define L_O_CLOEXEC      0x80000

#define L_PROT_READ      0x1
#define L_PROT_WRITE     0x2
#define L_PROT_EXEC      0x4

#define L_MAP_SHARED          0x1
#define L_MAP_PRIVATE         0x2
#define L_MAP_FIXED           0x10
#define L_MAP_ANONYMOUS       0x20
#define L_MAP_FIXED_NOREPLACE 0x100000

#define L_CLONE_VM             0x00000100u
#define L_CLONE_THREAD         0x00010000u
#define L_CLONE_SETTLS         0x00080000u
#define L_CLONE_PARENT_SETTID  0x00100000u
#define L_CLONE_CHILD_CLEARTID 0x00200000u
#define L_CLONE_CHILD_SETTID   0x01000000u

#define L_SEEK_SET       0
#define L_SEEK_CUR       1
#define L_SEEK_END       2

#define L_RLIMIT_STACK   3
#define L_RLIMIT_NOFILE  7

#define L_SIG_BLOCK      0
#define L_SIG_UNBLOCK    1
#define L_SIG_SETMASK    2

#define L_ARCH_SET_FS    0x1002
#define L_ARCH_GET_FS    0x1003

#define L_F_DUPFD         0
#define L_F_GETFD         1
#define L_F_SETFD         2
#define L_F_GETFL         3
#define L_F_SETFL         4
#define L_F_DUPFD_CLOEXEC 1030

#define L_CLOCK_REALTIME  0
#define L_CLOCK_MONOTONIC 1

#define L_FUTEX_WAIT      0
#define L_FUTEX_WAKE      1
#define L_FUTEX_CMD_MASK  (~(128 | 256))

#define L_S_IFDIR        0040000u
#define L_S_IFCHR        0020000u
#define L_S_IFIFO        0010000u
#define L_S_IFREG        0100000u

#define L_AT_PHDR        3
#define L_AT_PHENT       4
#define L_AT_PHNUM       5
#define L_AT_PAGESZ      6
#define L_AT_BASE        7
#define L_AT_FLAGS       8
#define L_AT_ENTRY       9
#define L_AT_UID         11
#define L_AT_EUID        12
#define L_AT_GID         13
#define L_AT_EGID        14
#define L_AT_SECURE      23
#define L_AT_RANDOM      25
#define L_AT_EXECFN      31
#define L_AT_NULL        0

#define RW_WIN_ALLOC_GRAN   0x10000ULL
#define RW_GUEST_STACK_SIZE (8ULL * 1024ULL * 1024ULL)
#define RW_GUEST_STACK_PAD  (1ULL * 1024ULL * 1024ULL)
#define RW_MAX_FDS          256
#define RW_MAX_MAPS         2048
#define RW_MAX_BSS_RANGES   32
#define RW_MAX_BRK_SIZE     (64ULL * 1024ULL * 1024ULL)
#define RW_MAX_IOV          1024
#define RW_MAX_RW_CHUNK     0x7ffff000ULL

typedef struct { uint64_t r_cur, r_max; } LinuxRlimit64;
typedef struct { int64_t tv_sec, tv_nsec; } LinuxTimespec;
typedef struct { uint64_t iov_base, iov_len; } LinuxIovec;

typedef struct {
    uint64_t st_dev, st_ino, st_nlink;
    uint32_t st_mode, st_uid, st_gid, __pad0;
    uint64_t st_rdev;
    int64_t  st_size, st_blksize, st_blocks;
    LinuxTimespec st_atim, st_mtim, st_ctim;
    int64_t  __unused[3];
} LinuxStat;

typedef struct {
    int64_t  uptime;
    uint64_t loads[3];
    uint64_t totalram, freeram, sharedram, bufferram;
    uint64_t totalswap, freeswap;
    uint16_t procs, pad;
    uint32_t pad2;
    uint64_t totalhigh, freehigh;
    uint32_t mem_unit;
    char     _f[4];
} LinuxSysinfo;

typedef struct {
    char sysname[65], nodename[65], release[65];
    char version[65], machine[65], domainname[65];
} LinuxUtsname;

typedef struct {
    bool   used;
    HANDLE handle;
    bool   owned, is_dir, append, cloexec;
    int    acc_flags;
    char   path[MAX_PATH * 3];
} RwFd;

typedef struct {
    uint64_t base;
    uint64_t reserve_sz;
    size_t   ref_pages;
} RwAllocBlock;

typedef struct {
    bool     used;
    uint64_t start, end;
    int      prot;
    int      block_idx;
} RwVma;

typedef struct {
    uint64_t start, end;
} RwRange;

#define RW_MAX_DEFER_UNMAP  8

typedef struct {
    uint64_t saved_host_rsp;
    bool     is_main;
    bool     exit_thread;
    uint64_t fs_base;
    uint64_t clear_tid_addr;
    uint64_t sigmask;
    RwRange  defer_unmaps[RW_MAX_DEFER_UNMAP];
    size_t   defer_unmap_count;
} RwThreadState;

typedef struct {
    RwCloneCtx ctx;
    uint64_t   fs_base;
    uint64_t   clear_tid_addr;
} RwCloneStart;

typedef struct {
    CRITICAL_SECTION lock;
    bool             initialized;
    DWORD            tls_slot;
    RwSyscallTable   syscalls;
    RwRunOptions     opts;
    char             self_exe[MAX_PATH * 3];

    uint64_t image_base, image_end;
    RwRange  bss_ranges[RW_MAX_BSS_RANGES];
    size_t   bss_range_count;
    uint64_t stack_alloc_base, stack_guard_end, stack_top;
    uint64_t brk_base, brk_cur, brk_end;

    uint8_t  sigactions[65][32];
    RwFd         fds[RW_MAX_FDS];
    RwAllocBlock blocks[RW_MAX_MAPS];
    RwVma        vmas[RW_MAX_MAPS];

    PVOID         veh_handle;
    volatile LONG ever_threaded;
    volatile LONG in_exit_group;
    int           exit_code;
} RwSysState;

static RwSysState g_sys;

_Static_assert(sizeof(LinuxStat) == 144, "LinuxStat must be 144 bytes");
_Static_assert(sizeof(LinuxSysinfo) == 112, "LinuxSysinfo must be 112 bytes");
_Static_assert(offsetof(LinuxSysinfo, totalram) == 32, "sysinfo.totalram offset");
_Static_assert(offsetof(LinuxSysinfo, totalswap) == 64, "sysinfo.totalswap offset");
_Static_assert(offsetof(LinuxStat, st_size) == 48, "stat.st_size offset");

static uint64_t align_down(uint64_t v, uint64_t a) { return v & ~(a - 1ULL); }
static uint64_t align_up(uint64_t v, uint64_t a)   { return (v + (a - 1ULL)) & ~(a - 1ULL); }

static bool align_up_checked(uint64_t v, uint64_t a, uint64_t *out) {
    if (v > UINT64_MAX - (a - 1ULL)) return false;
    *out = (v + (a - 1ULL)) & ~(a - 1ULL);
    return true;
}

static inline bool is_canonical_u64(uint64_t val) {
    int64_t top = (int64_t)val >> 47;
    return top == 0 || top == -1;
}

static inline void write_fsbase(uint64_t val) {
    __asm__ volatile("wrfsbase %0" :: "r"(val) : "memory");
}

static RwThreadState *current_thread_state(void) {
    if (!g_sys.initialized || g_sys.tls_slot == TLS_OUT_OF_INDEXES) return NULL;
    return (RwThreadState *)TlsGetValue(g_sys.tls_slot);
}

int rw_winerr_to_errno(uint32_t err) {
    switch (err) {
        case ERROR_FILE_NOT_FOUND:
        case ERROR_PATH_NOT_FOUND:
        case ERROR_INVALID_DRIVE:
            return L_ENOENT;
        case ERROR_ACCESS_DENIED:
        case ERROR_SHARING_VIOLATION:
        case ERROR_LOCK_VIOLATION:
        case ERROR_INVALID_ACCESS:
            return L_EACCES;
        case ERROR_FILE_EXISTS:
        case ERROR_ALREADY_EXISTS:
            return L_EEXIST;
        case ERROR_INVALID_HANDLE:
            return L_EBADF;
        case ERROR_TOO_MANY_OPEN_FILES:
            return L_EMFILE;
        case ERROR_PRIVILEGE_NOT_HELD:
            return L_EPERM;
        case ERROR_WRITE_PROTECT:
            return L_EROFS;
        case ERROR_FILENAME_EXCED_RANGE:
            return L_ENAMETOOLONG;
        case ERROR_BROKEN_PIPE:
        case ERROR_NO_DATA:
        case ERROR_PIPE_NOT_CONNECTED:
            return L_EPIPE;
        case ERROR_DIR_NOT_EMPTY:
            return L_ENOTEMPTY;
        case ERROR_DIRECTORY:
            return L_ENOTDIR;
        case ERROR_NOT_ENOUGH_MEMORY:
        case ERROR_OUTOFMEMORY:
            return L_ENOMEM;
        case ERROR_DISK_FULL:
        case ERROR_HANDLE_DISK_FULL:
            return L_ENOSPC;
        case ERROR_SEEK:
        case ERROR_NEGATIVE_SEEK:
        case ERROR_INVALID_PARAMETER:
        case ERROR_INVALID_NAME:
            return L_EINVAL;
        case ERROR_INVALID_ADDRESS:
            return L_EFAULT;
        default:
            return L_EIO;
    }
}

static DWORD prot_to_win(int prot) {
    bool r = (prot & L_PROT_READ) != 0;
    bool w = (prot & L_PROT_WRITE) != 0;
    bool x = (prot & L_PROT_EXEC) != 0;
    if (x) {
        if (w) return PAGE_EXECUTE_READWRITE;
        if (r) return PAGE_EXECUTE_READ;
        return PAGE_EXECUTE;
    }
    if (w) return PAGE_READWRITE;
    if (r) return PAGE_READONLY;
    return PAGE_NOACCESS;
}

static DWORD elf_flags_to_win(uint32_t flags) {
    int prot = 0;
    if (flags & RW_PF_R) prot |= L_PROT_READ;
    if (flags & RW_PF_W) prot |= L_PROT_WRITE;
    if (flags & RW_PF_X) prot |= L_PROT_EXEC;
    return prot_to_win(prot);
}

static bool is_demand_commit_page(uint64_t addr) {
    if (addr >= g_sys.stack_guard_end && addr < g_sys.stack_top) return true;
    for (size_t i = 0; i < g_sys.bss_range_count; i++) {
        if (addr >= g_sys.bss_ranges[i].start && addr < g_sys.bss_ranges[i].end) return true;
    }
    return false;
}

static bool is_win_prot_readable(DWORD p) {
    DWORD base = p & 0xffu;
    if (p & PAGE_GUARD) return false;
    return base == PAGE_READONLY || base == PAGE_READWRITE || base == PAGE_WRITECOPY ||
           base == PAGE_EXECUTE_READ || base == PAGE_EXECUTE_READWRITE || base == PAGE_EXECUTE_WRITECOPY;
}

static bool is_win_prot_writable(DWORD p) {
    DWORD base = p & 0xffu;
    if (p & PAGE_GUARD) return false;
    return base == PAGE_READWRITE || base == PAGE_WRITECOPY ||
           base == PAGE_EXECUTE_READWRITE || base == PAGE_EXECUTE_WRITECOPY;
}

static bool check_user_buf(uint64_t addr, uint64_t len, bool write_needed, bool commit_demand) {
    if (len == 0) return true;
    if (addr == 0 || addr > UINT64_MAX - len) return false;
    uint64_t cur = addr;
    uint64_t end = addr + len;
    while (cur < end) {
        MEMORY_BASIC_INFORMATION mbi;
        if (VirtualQuery((LPCVOID)(uintptr_t)cur, &mbi, sizeof(mbi)) == 0) return false;
        uint64_t reg_end = (uint64_t)(uintptr_t)mbi.BaseAddress + (uint64_t)mbi.RegionSize;
        if (reg_end <= cur) return false;
        uint64_t chunk_end = reg_end < end ? reg_end : end;
        if (mbi.State == MEM_RESERVE) {
            if (!is_demand_commit_page(cur)) return false;
            uint64_t p_start = align_down(cur, RW_PAGE_SIZE);
            uint64_t p_end = align_up(chunk_end, RW_PAGE_SIZE);
            /* Clamp p_end to the current reservation boundary and demand-commit region. */
            uint64_t c = p_start;
            while (c < p_end) {
                if (!is_demand_commit_page(c)) return false;
                if (commit_demand) {
                    if (!VirtualAlloc((LPVOID)(uintptr_t)c, (SIZE_T)RW_PAGE_SIZE, MEM_COMMIT, PAGE_READWRITE)) {
                        return false;
                    }
                }
                c += RW_PAGE_SIZE;
            }
            cur = chunk_end;
            continue;
        }
        if (mbi.State != MEM_COMMIT) return false;
        if (write_needed ? !is_win_prot_writable(mbi.Protect) : !is_win_prot_readable(mbi.Protect)) {
            return false;
        }
        cur = chunk_end;
    }
    return true;
}

static bool check_user_cstr(uint64_t addr, const char **out_ptr, size_t max_len) {
    if (addr == 0 || !out_ptr) return false;
    uint64_t cur = addr;
    size_t scanned = 0;
    while (scanned < max_len) {
        if (!check_user_buf(cur, 1, false, true)) return false;
        uint64_t page_rem = RW_PAGE_SIZE - (cur & (RW_PAGE_SIZE - 1ULL));
        size_t take = (page_rem < max_len - scanned) ? (size_t)page_rem : (max_len - scanned);
        const char *p = (const char *)(uintptr_t)cur;
        const char *nul = (const char *)memchr(p, '\0', take);
        if (nul) {
            *out_ptr = (const char *)(uintptr_t)addr;
            return true;
        }
        if (cur > UINT64_MAX - take) return false;
        cur += take;
        scanned += take;
    }
    return false;
}

static bool utf8_to_wide(const char *s, wchar_t *out, int out_cap) {
    if (!s || !out || out_cap <= 0) return false;
    return MultiByteToWideChar(CP_UTF8, 0, s, -1, out, out_cap) > 0;
}

bool rw_translate_linux_path(const char *linux_path, const char *self_exe, char *out_buf, size_t out_cap) {
    if (!linux_path || !out_buf || out_cap == 0) return false;
    if (strcmp(linux_path, "/dev/null") == 0) {
        if (out_cap < 4) return false;
        memcpy(out_buf, "NUL", 4);
        return true;
    }
    if (strcmp(linux_path, "/proc/self/exe") == 0 && self_exe && self_exe[0] != '\0') {
        size_t len = strlen(self_exe);
        if (len + 1 > out_cap) return false;
        memcpy(out_buf, self_exe, len + 1);
        return true;
    }
    size_t len = strlen(linux_path);
    if (len + 1 > out_cap) return false;
    for (size_t i = 0; i <= len; i++) {
        out_buf[i] = (linux_path[i] == '/') ? '\\' : linux_path[i];
    }
    return true;
}

static bool is_abs_path(const char *p) {
    if (!p || p[0] == '\0') return false;
    if (p[0] == '/' || p[0] == '\\') return true;
    if (((p[0] >= 'A' && p[0] <= 'Z') || (p[0] >= 'a' && p[0] <= 'z')) && p[1] == ':') {
        return true;
    }
    return false;
}

static int64_t resolve_at_path(int dirfd, uint64_t path_addr, char *out_win, size_t out_cap) {
    const char *path = NULL;
    if (!check_user_cstr(path_addr, &path, MAX_PATH * 3)) return -L_EFAULT;
    if (path[0] == '\0') return -L_ENOENT;
    if (is_abs_path(path) || dirfd == L_AT_FDCWD) {
        if (!rw_translate_linux_path(path, g_sys.self_exe, out_win, out_cap)) return -L_ENAMETOOLONG;
        return 0;
    }
    char base[MAX_PATH * 3];
    EnterCriticalSection(&g_sys.lock);
    if (dirfd < 0 || dirfd >= RW_MAX_FDS || !g_sys.fds[dirfd].used || !g_sys.fds[dirfd].is_dir) {
        LeaveCriticalSection(&g_sys.lock);
        return -L_EBADF;
    }
    strncpy(base, g_sys.fds[dirfd].path, sizeof(base) - 1);
    base[sizeof(base) - 1] = '\0';
    LeaveCriticalSection(&g_sys.lock);

    char joined[MAX_PATH * 3];
    int written = snprintf(joined, sizeof(joined), "%s\\%s", base, path);
    if (written < 0 || (size_t)written >= sizeof(joined)) return -L_ENAMETOOLONG;
    if (!rw_translate_linux_path(joined, g_sys.self_exe, out_win, out_cap)) return -L_ENAMETOOLONG;
    return 0;
}

static void filetime_to_timespec(const FILETIME *ft, LinuxTimespec *ts) {
    ULARGE_INTEGER ui;
    ui.LowPart = ft->dwLowDateTime;
    ui.HighPart = ft->dwHighDateTime;
    const uint64_t epoch_diff_100ns = 116444736000000000ULL;
    if (ui.QuadPart < epoch_diff_100ns) {
        ts->tv_sec = 0;
        ts->tv_nsec = 0;
        return;
    }
    uint64_t rel = ui.QuadPart - epoch_diff_100ns;
    ts->tv_sec = (int64_t)(rel / 10000000ULL);
    ts->tv_nsec = (int64_t)((rel % 10000000ULL) * 100ULL);
}

static void fill_stat_from_handle(HANDLE h, LinuxStat *st) {
    memset(st, 0, sizeof(*st));
    DWORD ftype = GetFileType(h);
    st->st_blksize = 4096;
    if (ftype == FILE_TYPE_PIPE) {
        st->st_mode = L_S_IFIFO | 0666u;
        st->st_nlink = 1;
        return;
    }
    if (ftype == FILE_TYPE_CHAR) {
        st->st_mode = L_S_IFCHR | 0666u;
        st->st_nlink = 1;
        return;
    }
    BY_HANDLE_FILE_INFORMATION info;
    if (GetFileInformationByHandle(h, &info)) {
        st->st_dev = (uint64_t)info.dwVolumeSerialNumber;
        st->st_ino = ((uint64_t)info.nFileIndexHigh << 32) | info.nFileIndexLow;
        st->st_nlink = info.nNumberOfLinks ? info.nNumberOfLinks : 1;
        bool is_dir = (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
        st->st_mode = (is_dir ? L_S_IFDIR : L_S_IFREG) | (is_dir ? 0755u : 0644u);
        st->st_size = (int64_t)(((uint64_t)info.nFileSizeHigh << 32) | info.nFileSizeLow);
        st->st_blocks = (st->st_size + 511) / 512;
        filetime_to_timespec(&info.ftLastAccessTime, &st->st_atim);
        filetime_to_timespec(&info.ftLastWriteTime, &st->st_mtim);
        filetime_to_timespec(&info.ftCreationTime, &st->st_ctim);
    } else {
        st->st_mode = L_S_IFREG | 0644u;
        st->st_nlink = 1;
    }
}

static int64_t sys_write_fd(int fd, uint64_t buf_ptr, uint64_t len) {
    EnterCriticalSection(&g_sys.lock);
    if (fd < 0 || fd >= RW_MAX_FDS || !g_sys.fds[fd].used) {
        LeaveCriticalSection(&g_sys.lock);
        return -L_EBADF;
    }
    if (len == 0) {
        LeaveCriticalSection(&g_sys.lock);
        return 0;
    }
    if (len > RW_MAX_RW_CHUNK) len = RW_MAX_RW_CHUNK;
    if (!check_user_buf(buf_ptr, len, false, true)) {
        LeaveCriticalSection(&g_sys.lock);
        return -L_EFAULT;
    }
    HANDLE h = g_sys.fds[fd].handle;
    bool append = g_sys.fds[fd].append;
    DWORD ftype = GetFileType(h);
    if (ftype != FILE_TYPE_DISK) {
        /* Release lock before potentially blocking pipe/char writes. */
        LeaveCriticalSection(&g_sys.lock);
        DWORD written = 0;
        if (!WriteFile(h, (LPCVOID)(uintptr_t)buf_ptr, (DWORD)len, &written, NULL)) {
            return -rw_winerr_to_errno(GetLastError());
        }
        return (int64_t)written;
    }
    if (append) {
        LARGE_INTEGER zero = {0};
        if (!SetFilePointerEx(h, zero, NULL, FILE_END)) {
            DWORD err = GetLastError();
            LeaveCriticalSection(&g_sys.lock);
            return -rw_winerr_to_errno(err);
        }
    }
    DWORD written = 0;
    BOOL ok = WriteFile(h, (LPCVOID)(uintptr_t)buf_ptr, (DWORD)len, &written, NULL);
    DWORD err = ok ? 0 : GetLastError();
    LeaveCriticalSection(&g_sys.lock);
    return ok ? (int64_t)written : -rw_winerr_to_errno(err);
}

static int64_t sys_read_fd(int fd, uint64_t buf_ptr, uint64_t len) {
    EnterCriticalSection(&g_sys.lock);
    if (fd < 0 || fd >= RW_MAX_FDS || !g_sys.fds[fd].used) {
        LeaveCriticalSection(&g_sys.lock);
        return -L_EBADF;
    }
    if (len == 0) {
        LeaveCriticalSection(&g_sys.lock);
        return 0;
    }
    if (len > RW_MAX_RW_CHUNK) len = RW_MAX_RW_CHUNK;
    if (!check_user_buf(buf_ptr, len, true, true)) {
        LeaveCriticalSection(&g_sys.lock);
        return -L_EFAULT;
    }
    HANDLE h = g_sys.fds[fd].handle;
    DWORD ftype = GetFileType(h);
    if (ftype != FILE_TYPE_DISK) {
        LeaveCriticalSection(&g_sys.lock);
        DWORD got = 0;
        if (!ReadFile(h, (LPVOID)(uintptr_t)buf_ptr, (DWORD)len, &got, NULL)) {
            DWORD err = GetLastError();
            if (err == ERROR_BROKEN_PIPE || err == ERROR_HANDLE_EOF) return 0;
            return -rw_winerr_to_errno(err);
        }
        return (int64_t)got;
    }
    DWORD got = 0;
    BOOL ok = ReadFile(h, (LPVOID)(uintptr_t)buf_ptr, (DWORD)len, &got, NULL);
    DWORD err = ok ? 0 : GetLastError();
    LeaveCriticalSection(&g_sys.lock);
    if (!ok) {
        if (err == ERROR_BROKEN_PIPE || err == ERROR_HANDLE_EOF) return 0;
        return -rw_winerr_to_errno(err);
    }
    return (int64_t)got;
}

static int alloc_fd_locked(HANDLE h, bool owned, bool is_dir, bool append, bool cloexec, int acc, const char *path) {
    for (int i = 0; i < RW_MAX_FDS; i++) {
        if (!g_sys.fds[i].used) {
            g_sys.fds[i].used = true;
            g_sys.fds[i].handle = h;
            g_sys.fds[i].owned = owned;
            g_sys.fds[i].is_dir = is_dir;
            g_sys.fds[i].append = append;
            g_sys.fds[i].cloexec = cloexec;
            g_sys.fds[i].acc_flags = acc;
            if (path) {
                strncpy(g_sys.fds[i].path, path, sizeof(g_sys.fds[i].path) - 1);
                g_sys.fds[i].path[sizeof(g_sys.fds[i].path) - 1] = '\0';
            } else {
                g_sys.fds[i].path[0] = '\0';
            }
            return i;
        }
    }
    return -L_EMFILE;
}

static int64_t sys_open_win_path(const char *win_path, int flags) {
    wchar_t wpath[MAX_PATH * 2];
    if (!utf8_to_wide(win_path, wpath, (int)(sizeof(wpath) / sizeof(wpath[0])))) {
        return -L_EINVAL;
    }

    int acc = flags & L_O_ACCMODE;
    DWORD access = 0;
    if (acc == L_O_RDONLY) access = GENERIC_READ;
    else if (acc == L_O_WRONLY) access = GENERIC_WRITE;
    else if (acc == L_O_RDWR) access = GENERIC_READ | GENERIC_WRITE;
    else return -L_EINVAL;

    DWORD disp = OPEN_EXISTING;
    bool creat = (flags & L_O_CREAT) != 0;
    bool excl  = (flags & L_O_EXCL) != 0;
    bool trunc = (flags & L_O_TRUNC) != 0;
    if (creat && excl) disp = CREATE_NEW;
    else if (creat && trunc) disp = CREATE_ALWAYS;
    else if (creat) disp = OPEN_ALWAYS;
    else if (trunc) disp = TRUNCATE_EXISTING;

    /* Always supply FILE_FLAG_BACKUP_SEMANTICS on read-only opens so open(dir, O_RDONLY)
     * succeeds even without O_DIRECTORY, matching Linux semantics. */
    DWORD attrs = FILE_ATTRIBUTE_NORMAL;
    if ((flags & L_O_DIRECTORY) || acc == L_O_RDONLY) {
        attrs |= FILE_FLAG_BACKUP_SEMANTICS;
    }
    HANDLE h = CreateFileW(
        wpath, access,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        NULL, disp, attrs, NULL
    );
    if (h == INVALID_HANDLE_VALUE) {
        return -rw_winerr_to_errno(GetLastError());
    }
    DWORD file_attrs = GetFileAttributesW(wpath);
    bool is_dir = (file_attrs != INVALID_FILE_ATTRIBUTES) && ((file_attrs & FILE_ATTRIBUTE_DIRECTORY) != 0);
    if ((flags & L_O_DIRECTORY) && !is_dir) {
        CloseHandle(h);
        return -L_ENOTDIR;
    }
    if (is_dir && acc != L_O_RDONLY) {
        CloseHandle(h);
        return -L_EISDIR;
    }

    char resolved[MAX_PATH * 3];
    wchar_t wfull[MAX_PATH * 2];
    DWORD fn = GetFullPathNameW(wpath, (DWORD)(sizeof(wfull) / sizeof(wfull[0])), wfull, NULL);
    if (fn > 0 && fn < sizeof(wfull) / sizeof(wfull[0]) &&
        WideCharToMultiByte(CP_UTF8, 0, wfull, -1, resolved, (int)sizeof(resolved), NULL, NULL) > 0) {
        /* use resolved full path so openat stays valid after chdir */
    } else {
        strncpy(resolved, win_path, sizeof(resolved) - 1);
        resolved[sizeof(resolved) - 1] = '\0';
    }

    EnterCriticalSection(&g_sys.lock);
    int fd = alloc_fd_locked(h, true, is_dir, (flags & L_O_APPEND) != 0, (flags & L_O_CLOEXEC) != 0, acc, resolved);
    LeaveCriticalSection(&g_sys.lock);
    if (fd < 0) {
        CloseHandle(h);
        return fd;
    }
    return fd;
}

static int find_free_block_locked(void) {
    for (int i = 0; i < RW_MAX_MAPS; i++) {
        if (g_sys.blocks[i].base == 0) return i;
    }
    return -1;
}

static int find_free_vma_locked(void) {
    for (int i = 0; i < RW_MAX_MAPS; i++) {
        if (!g_sys.vmas[i].used) return i;
    }
    return -1;
}

static int find_block_containing_locked(uint64_t addr, uint64_t len) {
    for (int i = 0; i < RW_MAX_MAPS; i++) {
        RwAllocBlock *b = &g_sys.blocks[i];
        if (b->base == 0) continue;
        if (addr >= b->base && addr + len <= b->base + b->reserve_sz) return i;
    }
    return -1;
}

static size_t recompute_block_ref_pages_locked(int bidx) {
    size_t total = 0;
    for (int i = 0; i < RW_MAX_MAPS; i++) {
        if (g_sys.vmas[i].used && g_sys.vmas[i].block_idx == bidx) {
            total += (size_t)((g_sys.vmas[i].end - g_sys.vmas[i].start) / RW_PAGE_SIZE);
        }
    }
    return total;
}

static size_t count_vma_splits_locked(uint64_t addr, uint64_t end) {
    size_t splits = 0;
    for (int i = 0; i < RW_MAX_MAPS; i++) {
        RwVma *v = &g_sys.vmas[i];
        if (!v->used || v->end <= addr || v->start >= end) continue;
        uint64_t ustart = v->start > addr ? v->start : addr;
        uint64_t uend   = v->end   < end  ? v->end   : end;
        if (ustart > v->start && uend < v->end) splits++;
    }
    return splits;
}

static size_t count_free_vmas_locked(void) {
    size_t free_slots = 0;
    for (int i = 0; i < RW_MAX_MAPS; i++) {
        if (!g_sys.vmas[i].used) free_slots++;
    }
    return free_slots;
}

/* Remove [addr, end) from any overlapping VMAs without releasing the backing reservation.
 * Caller must have verified count_free_vmas_locked() >= count_vma_splits_locked(addr, end). */
static void carve_vmas_locked(uint64_t addr, uint64_t end) {
    for (int i = 0; i < RW_MAX_MAPS; i++) {
        RwVma *v = &g_sys.vmas[i];
        if (!v->used || v->end <= addr || v->start >= end) continue;
        uint64_t ustart = v->start > addr ? v->start : addr;
        uint64_t uend   = v->end   < end  ? v->end   : end;
        if (ustart == v->start && uend == v->end) {
            v->used = false;
        } else if (ustart == v->start) {
            v->start = uend;
        } else if (uend == v->end) {
            v->end = ustart;
        } else {
            int split_idx = find_free_vma_locked();
            g_sys.vmas[split_idx].used = true;
            g_sys.vmas[split_idx].start = uend;
            g_sys.vmas[split_idx].end = v->end;
            g_sys.vmas[split_idx].prot = v->prot;
            g_sys.vmas[split_idx].block_idx = v->block_idx;
            v->end = ustart;
        }
    }
}

static bool range_has_existing_mapping(uint64_t addr, uint64_t len) {
    uint64_t cur = addr;
    uint64_t end = addr + len;
    while (cur < end) {
        if (is_demand_commit_page(cur)) return true;
        MEMORY_BASIC_INFORMATION mbi;
        if (VirtualQuery((LPCVOID)(uintptr_t)cur, &mbi, sizeof(mbi)) == 0) return true;
        uint64_t reg_end = (uint64_t)(uintptr_t)mbi.BaseAddress + (uint64_t)mbi.RegionSize;
        if (reg_end <= cur) return true;
        if (mbi.State == MEM_COMMIT || mbi.State == MEM_RESERVE) return true;
        cur = reg_end < end ? reg_end : end;
    }
    return false;
}

static int64_t sys_mmap_impl(uint64_t addr, uint64_t len, int prot, int flags, int fd, int64_t offset) {
    (void)fd; (void)offset;
    if (len == 0) return -L_EINVAL;
    uint64_t aligned_len = 0;
    if (!align_up_checked(len, RW_PAGE_SIZE, &aligned_len)) return -L_ENOMEM;
    if ((flags & L_MAP_ANONYMOUS) == 0) return -L_ENOSYS;

    DWORD wprot = prot_to_win(prot);
    EnterCriticalSection(&g_sys.lock);

    if (flags & (L_MAP_FIXED | L_MAP_FIXED_NOREPLACE)) {
        if ((addr & (RW_PAGE_SIZE - 1ULL)) != 0 || addr == 0 || addr > UINT64_MAX - aligned_len) {
            LeaveCriticalSection(&g_sys.lock);
            return -L_EINVAL;
        }
        uint64_t end = addr + aligned_len;
        if (flags & L_MAP_FIXED_NOREPLACE) {
            if (range_has_existing_mapping(addr, aligned_len)) {
                LeaveCriticalSection(&g_sys.lock);
                return -L_EEXIST;
            }
        }

        uint64_t res_base = align_down(addr, RW_WIN_ALLOC_GRAN);
        uint64_t res_end = 0;
        if (!align_up_checked(end, RW_WIN_ALLOC_GRAN, &res_end) || res_end <= res_base) {
            LeaveCriticalSection(&g_sys.lock);
            return -L_ENOMEM;
        }

        /* Check whether [addr, end) lies entirely inside an existing tracked reservation. */
        int existing_bidx = find_block_containing_locked(addr, aligned_len);
        if (existing_bidx < 0) {
            /* Reserve fresh region only if all pages are MEM_FREE. */
            MEMORY_BASIC_INFORMATION mbi;
            if (VirtualQuery((LPCVOID)(uintptr_t)addr, &mbi, sizeof(mbi)) != 0 && mbi.State == MEM_FREE) {
                int bidx = find_free_block_locked();
                int vidx = find_free_vma_locked();
                if (bidx < 0 || vidx < 0) {
                    LeaveCriticalSection(&g_sys.lock);
                    return -L_ENOMEM;
                }
                void *r = VirtualAlloc((LPVOID)(uintptr_t)res_base, (SIZE_T)(res_end - res_base),
                    MEM_RESERVE, PAGE_NOACCESS);
                if (!r) {
                    LeaveCriticalSection(&g_sys.lock);
                    return -L_ENOMEM;
                }
                /* Commit as PAGE_READWRITE first (already zeroed by OS), then protect to wprot. */
                void *p = VirtualAlloc((LPVOID)(uintptr_t)addr, (SIZE_T)aligned_len, MEM_COMMIT, PAGE_READWRITE);
                if (!p) {
                    VirtualFree(r, 0, MEM_RELEASE);
                    LeaveCriticalSection(&g_sys.lock);
                    return -L_ENOMEM;
                }
                DWORD oldp = 0;
                if (wprot != PAGE_READWRITE && !VirtualProtect(p, (SIZE_T)aligned_len, wprot, &oldp)) {
                    VirtualFree(r, 0, MEM_RELEASE);
                    LeaveCriticalSection(&g_sys.lock);
                    return -L_ENOMEM;
                }
                g_sys.blocks[bidx].base = (uint64_t)(uintptr_t)r;
                g_sys.blocks[bidx].reserve_sz = res_end - res_base;
                g_sys.blocks[bidx].ref_pages = (size_t)(aligned_len / RW_PAGE_SIZE);
                g_sys.vmas[vidx].used = true;
                g_sys.vmas[vidx].start = addr;
                g_sys.vmas[vidx].end = end;
                g_sys.vmas[vidx].prot = prot;
                g_sys.vmas[vidx].block_idx = bidx;
                LeaveCriticalSection(&g_sys.lock);
                return (int64_t)(uintptr_t)p;
            }
            /* Otherwise replacing an existing committed/reserved guest page (MAP_FIXED only). */
            if (!(flags & L_MAP_FIXED)) {
                LeaveCriticalSection(&g_sys.lock);
                return -L_EEXIST;
            }
        }

        /* If replacing inside an existing tracked block, verify VMA slots BEFORE mutating pages. */
        if (existing_bidx >= 0) {
            size_t need_slots = count_vma_splits_locked(addr, end) + 1;
            if (count_free_vmas_locked() < need_slots) {
                LeaveCriticalSection(&g_sys.lock);
                return -L_ENOMEM;
            }
        }

        /* Safely commit/replace page by page as PAGE_READWRITE, zero, then apply final wprot. */
        uint64_t cur = addr;
        while (cur < end) {
            MEMORY_BASIC_INFORMATION mbi;
            if (VirtualQuery((LPCVOID)(uintptr_t)cur, &mbi, sizeof(mbi)) == 0 || mbi.State == MEM_FREE) {
                LeaveCriticalSection(&g_sys.lock);
                return -L_ENOMEM;
            }
            if (mbi.State == MEM_RESERVE) {
                if (!VirtualAlloc((LPVOID)(uintptr_t)cur, (SIZE_T)RW_PAGE_SIZE, MEM_COMMIT, PAGE_READWRITE)) {
                    LeaveCriticalSection(&g_sys.lock);
                    return -L_ENOMEM;
                }
            } else {
                DWORD oldp = 0;
                if (!VirtualProtect((LPVOID)(uintptr_t)cur, (SIZE_T)RW_PAGE_SIZE, PAGE_READWRITE, &oldp)) {
                    LeaveCriticalSection(&g_sys.lock);
                    return -L_ENOMEM;
                }
                memset((void *)(uintptr_t)cur, 0, (size_t)RW_PAGE_SIZE);
            }
            DWORD oldp = 0;
            if (wprot != PAGE_READWRITE &&
                !VirtualProtect((LPVOID)(uintptr_t)cur, (SIZE_T)RW_PAGE_SIZE, wprot, &oldp)) {
                LeaveCriticalSection(&g_sys.lock);
                return -L_ENOMEM;
            }
            cur += RW_PAGE_SIZE;
        }
        if (existing_bidx >= 0) {
            /* Carve out overlapping VMAs and insert one authoritative VMA so ref_pages never drifts. */
            carve_vmas_locked(addr, end);
            int vidx = find_free_vma_locked();
            g_sys.vmas[vidx].used = true;
            g_sys.vmas[vidx].start = addr;
            g_sys.vmas[vidx].end = end;
            g_sys.vmas[vidx].prot = prot;
            g_sys.vmas[vidx].block_idx = existing_bidx;
            g_sys.blocks[existing_bidx].ref_pages = recompute_block_ref_pages_locked(existing_bidx);
        }
        LeaveCriticalSection(&g_sys.lock);
        return (int64_t)(uintptr_t)addr;
    }

    uint64_t res_sz = 0;
    if (!align_up_checked(aligned_len, RW_WIN_ALLOC_GRAN, &res_sz)) {
        LeaveCriticalSection(&g_sys.lock);
        return -L_ENOMEM;
    }
    int bidx = find_free_block_locked();
    int vidx = find_free_vma_locked();
    if (bidx < 0 || vidx < 0) {
        LeaveCriticalSection(&g_sys.lock);
        return -L_ENOMEM;
    }
    void *base = VirtualAlloc(NULL, (SIZE_T)res_sz, MEM_RESERVE, PAGE_NOACCESS);
    if (!base) {
        LeaveCriticalSection(&g_sys.lock);
        return -L_ENOMEM;
    }
    void *committed = VirtualAlloc(base, (SIZE_T)aligned_len, MEM_COMMIT, wprot);
    if (!committed) {
        VirtualFree(base, 0, MEM_RELEASE);
        LeaveCriticalSection(&g_sys.lock);
        return -L_ENOMEM;
    }

    g_sys.blocks[bidx].base = (uint64_t)(uintptr_t)base;
    g_sys.blocks[bidx].reserve_sz = res_sz;
    g_sys.blocks[bidx].ref_pages = (size_t)(aligned_len / RW_PAGE_SIZE);
    g_sys.vmas[vidx].used = true;
    g_sys.vmas[vidx].start = (uint64_t)(uintptr_t)base;
    g_sys.vmas[vidx].end = (uint64_t)(uintptr_t)base + aligned_len;
    g_sys.vmas[vidx].prot = prot;
    g_sys.vmas[vidx].block_idx = bidx;
    LeaveCriticalSection(&g_sys.lock);
    return (int64_t)(uintptr_t)committed;
}

static int64_t sys_munmap_impl(uint64_t addr, uint64_t len, uint64_t caller_rsp) {
    if (len == 0 || (addr & (RW_PAGE_SIZE - 1ULL)) != 0) return -L_EINVAL;
    uint64_t aligned_len = 0;
    if (!align_up_checked(len, RW_PAGE_SIZE, &aligned_len)) return -L_EINVAL;
    if (addr > UINT64_MAX - aligned_len) return -L_EINVAL;
    uint64_t end = addr + aligned_len;

    /* If a worker thread unmaps its own guest stack right before SYS_exit, defer release
     * until after the thread returns to its Windows host stack. */
    RwThreadState *ts = current_thread_state();
    if (ts && !ts->is_main && caller_rsp >= addr && caller_rsp < end) {
        if (ts->defer_unmap_count < RW_MAX_DEFER_UNMAP) {
            ts->defer_unmaps[ts->defer_unmap_count].start = addr;
            ts->defer_unmaps[ts->defer_unmap_count].end = end;
            ts->defer_unmap_count++;
        }
        return 0;
    }

    EnterCriticalSection(&g_sys.lock);

    /* Count required VMA split slots BEFORE mutating any mapping or refcount. */
    size_t splits_needed = count_vma_splits_locked(addr, end);
    if (splits_needed > 0 && count_free_vmas_locked() < splits_needed) {
        LeaveCriticalSection(&g_sys.lock);
        return -L_ENOMEM;
    }

    bool touched_blocks[RW_MAX_MAPS];
    memset(touched_blocks, 0, sizeof(touched_blocks));
    for (int i = 0; i < RW_MAX_MAPS; i++) {
        RwVma *v = &g_sys.vmas[i];
        if (!v->used || v->end <= addr || v->start >= end) continue;
        uint64_t ustart = v->start > addr ? v->start : addr;
        uint64_t uend   = v->end   < end  ? v->end   : end;
        (void)VirtualFree((LPVOID)(uintptr_t)ustart, (SIZE_T)(uend - ustart), MEM_DECOMMIT);
        if (v->block_idx >= 0 && v->block_idx < RW_MAX_MAPS) {
            touched_blocks[v->block_idx] = true;
        }
    }
    carve_vmas_locked(addr, end);
    for (int b = 0; b < RW_MAX_MAPS; b++) {
        if (!touched_blocks[b] || g_sys.blocks[b].base == 0) continue;
        size_t live = recompute_block_ref_pages_locked(b);
        g_sys.blocks[b].ref_pages = live;
        if (live == 0) {
            VirtualFree((LPVOID)(uintptr_t)g_sys.blocks[b].base, 0, MEM_RELEASE);
            g_sys.blocks[b].base = 0;
            g_sys.blocks[b].reserve_sz = 0;
        }
    }
    LeaveCriticalSection(&g_sys.lock);
    return 0;
}

static DWORD WINAPI child_thread_proc(LPVOID param) {
    RwCloneStart *cs = (RwCloneStart *)param;
    RwThreadState *ts = (RwThreadState *)calloc(1, sizeof(RwThreadState));
    if (!ts) {
        free(cs);
        return 1;
    }
    ts->is_main = false;
    ts->fs_base = cs->fs_base;
    ts->clear_tid_addr = cs->clear_tid_addr;
    TlsSetValue(g_sys.tls_slot, ts);
    if (ts->fs_base != 0) {
        write_fsbase(ts->fs_base);
    }
    RwCloneCtx copy = cs->ctx;
    free(cs);

    rw_enter_clone_child(&copy, &ts->saved_host_rsp);

    if (ts->clear_tid_addr != 0 && check_user_buf(ts->clear_tid_addr, 4, true, true)) {
        *(volatile uint32_t *)(uintptr_t)ts->clear_tid_addr = 0;
        WakeByAddressAll((PVOID)(uintptr_t)ts->clear_tid_addr);
    }
    for (size_t i = 0; i < ts->defer_unmap_count; i++) {
        uint64_t a = ts->defer_unmaps[i].start;
        uint64_t e = ts->defer_unmaps[i].end;
        if (e > a) sys_munmap_impl(a, e - a, 0);
    }
    TlsSetValue(g_sys.tls_slot, NULL);
    free(ts);
    return 0;
}

static int64_t timespec_to_ms_checked(const LinuxTimespec *ts, DWORD *out_ms) {
    if (ts->tv_sec < 0 || ts->tv_nsec < 0 || ts->tv_nsec >= 1000000000LL) return -L_EINVAL;
    uint64_t sec = (uint64_t)ts->tv_sec;
    uint64_t max_ms = (uint64_t)(INFINITE - 1u);
    if (sec > max_ms / 1000ULL) {
        *out_ms = INFINITE - 1u;
        return 0;
    }
    uint64_t ms = sec * 1000ULL + (uint64_t)(ts->tv_nsec / 1000000LL);
    if (ms == 0 && ts->tv_nsec > 0) ms = 1;
    if (ms > max_ms) ms = max_ms;
    *out_ms = (DWORD)ms;
    return 0;
}

static int64_t dispatch_syscall(CONTEXT *ctx, uint64_t resume_rip) {
    uint64_t nr = ctx->Rax;
    uint64_t a1 = ctx->Rdi;
    uint64_t a2 = ctx->Rsi;
    uint64_t a3 = ctx->Rdx;
    uint64_t a4 = ctx->R10;
    uint64_t a5 = ctx->R8;
    uint64_t a6 = ctx->R9;
    RwThreadState *ts = current_thread_state();

    if (g_sys.opts.trace_syscalls) {
        fprintf(stderr, "[rattle-win] tid=%lu syscall %llu(0x%llx, 0x%llx, 0x%llx, 0x%llx)\n",
            (unsigned long)GetCurrentThreadId(), (unsigned long long)nr,
            (unsigned long long)a1, (unsigned long long)a2,
            (unsigned long long)a3, (unsigned long long)a4);
    }

    switch (nr) {
        case L_SYS_read:
            return sys_read_fd((int)a1, a2, a3);

        case L_SYS_write:
            return sys_write_fd((int)a1, a2, a3);

        case L_SYS_readv:
        case L_SYS_writev: {
            int64_t iovcnt = (int64_t)a3;
            if (iovcnt < 0 || iovcnt > RW_MAX_IOV) return -L_EINVAL;
            if (iovcnt == 0) return 0;
            if (!check_user_buf(a2, (uint64_t)iovcnt * sizeof(LinuxIovec), false, true)) return -L_EFAULT;
            const LinuxIovec *iov = (const LinuxIovec *)(uintptr_t)a2;
            int64_t total = 0;
            for (int64_t i = 0; i < iovcnt; i++) {
                int64_t n = (nr == L_SYS_readv)
                    ? sys_read_fd((int)a1, iov[i].iov_base, iov[i].iov_len)
                    : sys_write_fd((int)a1, iov[i].iov_base, iov[i].iov_len);
                if (n < 0) return total > 0 ? total : n;
                total += n;
                if ((uint64_t)n < iov[i].iov_len) break;
            }
            return total;
        }

        case L_SYS_pread64:
        case L_SYS_pwrite64: {
            int64_t offset = (int64_t)a4;
            if (offset < 0) return -L_EINVAL;
            uint64_t count = a3 > RW_MAX_RW_CHUNK ? RW_MAX_RW_CHUNK : a3;
            bool is_read = (nr == L_SYS_pread64);
            if (!check_user_buf(a2, count, is_read, true)) return -L_EFAULT;

            EnterCriticalSection(&g_sys.lock);
            int fd = (int)a1;
            if (fd < 0 || fd >= RW_MAX_FDS || !g_sys.fds[fd].used) {
                LeaveCriticalSection(&g_sys.lock);
                return -L_EBADF;
            }
            HANDLE h = g_sys.fds[fd].handle;
            DWORD ftype = GetFileType(h);
            if (ftype == FILE_TYPE_PIPE || ftype == FILE_TYPE_CHAR) {
                LeaveCriticalSection(&g_sys.lock);
                return -L_ESPIPE;
            }
            if (count == 0) {
                LeaveCriticalSection(&g_sys.lock);
                return 0;
            }
            /* Synchronous Win32 handles advance the file pointer if OVERLAPPED is passed,
             * so save and restore the current position atomically under the lock. */
            LARGE_INTEGER zero = {0}, saved_pos = {0}, target = {0};
            if (!SetFilePointerEx(h, zero, &saved_pos, FILE_CURRENT)) {
                DWORD err = GetLastError();
                LeaveCriticalSection(&g_sys.lock);
                return -rw_winerr_to_errno(err);
            }
            target.QuadPart = offset;
            if (!SetFilePointerEx(h, target, NULL, FILE_BEGIN)) {
                DWORD err = GetLastError();
                LeaveCriticalSection(&g_sys.lock);
                return -rw_winerr_to_errno(err);
            }
            DWORD done = 0;
            BOOL ok = is_read
                ? ReadFile(h, (LPVOID)(uintptr_t)a2, (DWORD)count, &done, NULL)
                : WriteFile(h, (LPCVOID)(uintptr_t)a2, (DWORD)count, &done, NULL);
            DWORD err = ok ? 0 : GetLastError();
            SetFilePointerEx(h, saved_pos, NULL, FILE_BEGIN);
            LeaveCriticalSection(&g_sys.lock);
            if (!ok) {
                if (is_read && err == ERROR_HANDLE_EOF) return 0;
                return -rw_winerr_to_errno(err);
            }
            return (int64_t)done;
        }

        case L_SYS_open: {
            char win_path[MAX_PATH * 3];
            int64_t r = resolve_at_path(L_AT_FDCWD, a1, win_path, sizeof(win_path));
            if (r < 0) return r;
            return sys_open_win_path(win_path, (int)a2);
        }

        case L_SYS_openat: {
            char win_path[MAX_PATH * 3];
            int64_t r = resolve_at_path((int)a1, a2, win_path, sizeof(win_path));
            if (r < 0) return r;
            return sys_open_win_path(win_path, (int)a3);
        }

        case L_SYS_close: {
            int fd = (int)a1;
            EnterCriticalSection(&g_sys.lock);
            if (fd < 0 || fd >= RW_MAX_FDS || !g_sys.fds[fd].used) {
                LeaveCriticalSection(&g_sys.lock);
                return -L_EBADF;
            }
            HANDLE h = g_sys.fds[fd].handle;
            bool owned = g_sys.fds[fd].owned;
            g_sys.fds[fd].used = false;
            g_sys.fds[fd].handle = INVALID_HANDLE_VALUE;
            LeaveCriticalSection(&g_sys.lock);
            if (owned && h != INVALID_HANDLE_VALUE && h != NULL) CloseHandle(h);
            return 0;
        }

        case L_SYS_lseek: {
            int fd = (int)a1;
            EnterCriticalSection(&g_sys.lock);
            if (fd < 0 || fd >= RW_MAX_FDS || !g_sys.fds[fd].used) {
                LeaveCriticalSection(&g_sys.lock);
                return -L_EBADF;
            }
            HANDLE h = g_sys.fds[fd].handle;
            DWORD ftype = GetFileType(h);
            if (ftype == FILE_TYPE_PIPE || ftype == FILE_TYPE_CHAR) {
                LeaveCriticalSection(&g_sys.lock);
                return -L_ESPIPE;
            }
            DWORD method;
            switch ((int)a3) {
                case L_SEEK_SET: method = FILE_BEGIN; break;
                case L_SEEK_CUR: method = FILE_CURRENT; break;
                case L_SEEK_END: method = FILE_END; break;
                default: LeaveCriticalSection(&g_sys.lock); return -L_EINVAL;
            }
            LARGE_INTEGER dist, newpos;
            dist.QuadPart = (LONGLONG)a2;
            BOOL ok = SetFilePointerEx(h, dist, &newpos, method);
            DWORD err = ok ? 0 : GetLastError();
            LeaveCriticalSection(&g_sys.lock);
            return ok ? (int64_t)newpos.QuadPart : -rw_winerr_to_errno(err);
        }

        case L_SYS_ftruncate: {
            int fd = (int)a1;
            if ((int64_t)a2 < 0) return -L_EINVAL;
            EnterCriticalSection(&g_sys.lock);
            if (fd < 0 || fd >= RW_MAX_FDS || !g_sys.fds[fd].used) {
                LeaveCriticalSection(&g_sys.lock);
                return -L_EBADF;
            }
            HANDLE h = g_sys.fds[fd].handle;
            LARGE_INTEGER cur, target, zero = {0};
            if (!SetFilePointerEx(h, zero, &cur, FILE_CURRENT)) {
                DWORD err = GetLastError();
                LeaveCriticalSection(&g_sys.lock);
                return -rw_winerr_to_errno(err);
            }
            target.QuadPart = (LONGLONG)a2;
            if (!SetFilePointerEx(h, target, NULL, FILE_BEGIN)) {
                DWORD err = GetLastError();
                LeaveCriticalSection(&g_sys.lock);
                return -rw_winerr_to_errno(err);
            }
            BOOL ok = SetEndOfFile(h);
            DWORD err = ok ? 0 : GetLastError();
            SetFilePointerEx(h, cur, NULL, FILE_BEGIN);
            LeaveCriticalSection(&g_sys.lock);
            return ok ? 0 : -rw_winerr_to_errno(err);
        }

        case L_SYS_fstat: {
            if (!check_user_buf(a2, sizeof(LinuxStat), true, true)) return -L_EFAULT;
            int fd = (int)a1;
            EnterCriticalSection(&g_sys.lock);
            if (fd < 0 || fd >= RW_MAX_FDS || !g_sys.fds[fd].used) {
                LeaveCriticalSection(&g_sys.lock);
                return -L_EBADF;
            }
            HANDLE h = g_sys.fds[fd].handle;
            LeaveCriticalSection(&g_sys.lock);
            fill_stat_from_handle(h, (LinuxStat *)(uintptr_t)a2);
            return 0;
        }

        case L_SYS_stat:
        case L_SYS_lstat:
        case L_SYS_newfstatat: {
            uint64_t p_addr = (nr == L_SYS_newfstatat) ? a2 : a1;
            uint64_t st_addr = (nr == L_SYS_newfstatat) ? a3 : a2;
            uint64_t atflags = (nr == L_SYS_newfstatat) ? a4 : 0;
            if (!check_user_buf(st_addr, sizeof(LinuxStat), true, true)) return -L_EFAULT;
            if (atflags & L_AT_EMPTY_PATH) {
                const char *p = NULL;
                if (check_user_cstr(p_addr, &p, 4) && p[0] == '\0') {
                    int fd = (int)a1;
                    EnterCriticalSection(&g_sys.lock);
                    if (fd < 0 || fd >= RW_MAX_FDS || !g_sys.fds[fd].used) {
                        LeaveCriticalSection(&g_sys.lock);
                        return -L_EBADF;
                    }
                    HANDLE h = g_sys.fds[fd].handle;
                    LeaveCriticalSection(&g_sys.lock);
                    fill_stat_from_handle(h, (LinuxStat *)(uintptr_t)st_addr);
                    return 0;
                }
            }
            char win_path[MAX_PATH * 3];
            int dirfd = (nr == L_SYS_newfstatat) ? (int)a1 : L_AT_FDCWD;
            int64_t r = resolve_at_path(dirfd, p_addr, win_path, sizeof(win_path));
            if (r < 0) return r;
            wchar_t wpath[MAX_PATH * 2];
            if (!utf8_to_wide(win_path, wpath, (int)(sizeof(wpath) / sizeof(wpath[0])))) return -L_EINVAL;
            HANDLE h = CreateFileW(wpath, FILE_READ_ATTRIBUTES,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
            if (h == INVALID_HANDLE_VALUE) return -rw_winerr_to_errno(GetLastError());
            fill_stat_from_handle(h, (LinuxStat *)(uintptr_t)st_addr);
            CloseHandle(h);
            return 0;
        }

        case L_SYS_access:
        case L_SYS_faccessat: {
            char win_path[MAX_PATH * 3];
            int dirfd = (nr == L_SYS_faccessat) ? (int)a1 : L_AT_FDCWD;
            uint64_t p_addr = (nr == L_SYS_faccessat) ? a2 : a1;
            int64_t r = resolve_at_path(dirfd, p_addr, win_path, sizeof(win_path));
            if (r < 0) return r;
            wchar_t wpath[MAX_PATH * 2];
            if (!utf8_to_wide(win_path, wpath, (int)(sizeof(wpath) / sizeof(wpath[0])))) return -L_EINVAL;
            DWORD attrs = GetFileAttributesW(wpath);
            return (attrs == INVALID_FILE_ATTRIBUTES) ? -rw_winerr_to_errno(GetLastError()) : 0;
        }

        case L_SYS_getcwd: {
            size_t sz = (size_t)a2;
            if (sz == 0) return -L_EINVAL;
            if (sz > (size_t)INT_MAX) sz = (size_t)INT_MAX;
            if (!check_user_buf(a1, sz, true, true)) return -L_EFAULT;
            wchar_t wcwd[MAX_PATH * 2];
            DWORD cap = (DWORD)(sizeof(wcwd) / sizeof(wcwd[0]));
            DWORD n = GetCurrentDirectoryW(cap, wcwd);
            if (n == 0 || n >= cap) return (n >= cap) ? -L_ERANGE : -rw_winerr_to_errno(GetLastError());
            int need = WideCharToMultiByte(CP_UTF8, 0, wcwd, -1, (char *)(uintptr_t)a1, (int)sz, NULL, NULL);
            if (need <= 0) {
                return (GetLastError() == ERROR_INSUFFICIENT_BUFFER) ? -L_ERANGE : -L_EIO;
            }
            return (int64_t)need;
        }

        case L_SYS_chdir: {
            char win_path[MAX_PATH * 3];
            int64_t r = resolve_at_path(L_AT_FDCWD, a1, win_path, sizeof(win_path));
            if (r < 0) return r;
            wchar_t wpath[MAX_PATH * 2];
            if (!utf8_to_wide(win_path, wpath, (int)(sizeof(wpath) / sizeof(wpath[0])))) return -L_EINVAL;
            return SetCurrentDirectoryW(wpath) ? 0 : -rw_winerr_to_errno(GetLastError());
        }

        case L_SYS_mkdir:
        case L_SYS_mkdirat: {
            char win_path[MAX_PATH * 3];
            int dirfd = (nr == L_SYS_mkdirat) ? (int)a1 : L_AT_FDCWD;
            uint64_t p_addr = (nr == L_SYS_mkdirat) ? a2 : a1;
            int64_t r = resolve_at_path(dirfd, p_addr, win_path, sizeof(win_path));
            if (r < 0) return r;
            wchar_t wpath[MAX_PATH * 2];
            if (!utf8_to_wide(win_path, wpath, (int)(sizeof(wpath) / sizeof(wpath[0])))) return -L_EINVAL;
            return CreateDirectoryW(wpath, NULL) ? 0 : -rw_winerr_to_errno(GetLastError());
        }

        case L_SYS_unlink:
        case L_SYS_rmdir:
        case L_SYS_unlinkat: {
            if (nr == L_SYS_unlinkat && (a3 & ~(uint64_t)L_AT_REMOVEDIR) != 0) return -L_EINVAL;
            char win_path[MAX_PATH * 3];
            int dirfd = (nr == L_SYS_unlinkat) ? (int)a1 : L_AT_FDCWD;
            uint64_t p_addr = (nr == L_SYS_unlinkat) ? a2 : a1;
            int64_t r = resolve_at_path(dirfd, p_addr, win_path, sizeof(win_path));
            if (r < 0) return r;
            bool is_dir = (nr == L_SYS_rmdir) || (nr == L_SYS_unlinkat && (a3 & L_AT_REMOVEDIR) != 0);
            wchar_t wpath[MAX_PATH * 2];
            if (!utf8_to_wide(win_path, wpath, (int)(sizeof(wpath) / sizeof(wpath[0])))) return -L_EINVAL;
            BOOL ok = is_dir ? RemoveDirectoryW(wpath) : DeleteFileW(wpath);
            return ok ? 0 : -rw_winerr_to_errno(GetLastError());
        }

        case L_SYS_rename:
        case L_SYS_renameat:
        case L_SYS_renameat2: {
            uint64_t rflags = (nr == L_SYS_renameat2) ? a5 : 0;
            if ((rflags & ~1ULL) != 0) return -L_EINVAL;
            int old_dir = (nr == L_SYS_rename) ? L_AT_FDCWD : (int)a1;
            uint64_t old_p = (nr == L_SYS_rename) ? a1 : a2;
            int new_dir = (nr == L_SYS_rename) ? L_AT_FDCWD : (int)a3;
            uint64_t new_p = (nr == L_SYS_rename) ? a2 : a4;
            char wo[MAX_PATH * 3], wn[MAX_PATH * 3];
            int64_t r1 = resolve_at_path(old_dir, old_p, wo, sizeof(wo));
            if (r1 < 0) return r1;
            int64_t r2 = resolve_at_path(new_dir, new_p, wn, sizeof(wn));
            if (r2 < 0) return r2;
            wchar_t wwo[MAX_PATH * 2], wwn[MAX_PATH * 2];
            if (!utf8_to_wide(wo, wwo, (int)(sizeof(wwo) / sizeof(wwo[0]))) ||
                !utf8_to_wide(wn, wwn, (int)(sizeof(wwn) / sizeof(wwn[0])))) return -L_EINVAL;
            DWORD mflags = (rflags & 1ULL) ? 0 : MOVEFILE_REPLACE_EXISTING;
            return MoveFileExW(wwo, wwn, mflags) ? 0 : -rw_winerr_to_errno(GetLastError());
        }

        case L_SYS_readlink:
        case L_SYS_readlinkat: {
            uint64_t p_addr = (nr == L_SYS_readlinkat) ? a2 : a1;
            uint64_t b_addr = (nr == L_SYS_readlinkat) ? a3 : a2;
            int64_t  b_len_s = (int64_t)((nr == L_SYS_readlinkat) ? a4 : a3);
            if (b_len_s < 0) return -L_EINVAL;
            uint64_t b_len = (uint64_t)b_len_s;
            const char *path = NULL;
            if (!check_user_cstr(p_addr, &path, MAX_PATH * 3)) return -L_EFAULT;
            if (b_len > 0 && !check_user_buf(b_addr, b_len, true, true)) return -L_EFAULT;
            if (strcmp(path, "/proc/self/exe") == 0) {
                size_t n = strlen(g_sys.self_exe);
                if (n > b_len) n = (size_t)b_len;
                if (n > 0) memcpy((void *)(uintptr_t)b_addr, g_sys.self_exe, n);
                return (int64_t)n;
            }
            return -L_EINVAL;
        }

        case L_SYS_pipe:
        case L_SYS_pipe2: {
            if (!check_user_buf(a1, 2 * sizeof(int), true, true)) return -L_EFAULT;
            HANDLE hr = INVALID_HANDLE_VALUE, hw = INVALID_HANDLE_VALUE;
            if (!CreatePipe(&hr, &hw, NULL, 0)) return -rw_winerr_to_errno(GetLastError());
            bool cloexec = (nr == L_SYS_pipe2) && ((a2 & L_O_CLOEXEC) != 0);
            EnterCriticalSection(&g_sys.lock);
            int rfd = alloc_fd_locked(hr, true, false, false, cloexec, L_O_RDONLY, "");
            int wfd = (rfd >= 0) ? alloc_fd_locked(hw, true, false, false, cloexec, L_O_WRONLY, "") : -L_EMFILE;
            if (rfd < 0 || wfd < 0) {
                if (rfd >= 0) g_sys.fds[rfd].used = false;
                LeaveCriticalSection(&g_sys.lock);
                CloseHandle(hr);
                CloseHandle(hw);
                return -L_EMFILE;
            }
            LeaveCriticalSection(&g_sys.lock);
            int *fds = (int *)(uintptr_t)a1;
            fds[0] = rfd;
            fds[1] = wfd;
            return 0;
        }

        case L_SYS_dup:
        case L_SYS_dup2:
        case L_SYS_dup3: {
            int oldfd = (int)a1;
            EnterCriticalSection(&g_sys.lock);
            if (oldfd < 0 || oldfd >= RW_MAX_FDS || !g_sys.fds[oldfd].used) {
                LeaveCriticalSection(&g_sys.lock);
                return -L_EBADF;
            }
            int newfd = (nr == L_SYS_dup) ? -1 : (int)a2;
            if (nr != L_SYS_dup && (newfd < 0 || newfd >= RW_MAX_FDS)) {
                LeaveCriticalSection(&g_sys.lock);
                return -L_EBADF;
            }
            if (nr == L_SYS_dup3 && oldfd == newfd) {
                LeaveCriticalSection(&g_sys.lock);
                return -L_EINVAL;
            }
            if (nr == L_SYS_dup2 && oldfd == newfd) {
                LeaveCriticalSection(&g_sys.lock);
                return newfd;
            }
            HANDLE dup_h = INVALID_HANDLE_VALUE;
            if (!DuplicateHandle(GetCurrentProcess(), g_sys.fds[oldfd].handle,
                    GetCurrentProcess(), &dup_h, 0, FALSE, DUPLICATE_SAME_ACCESS)) {
                DWORD err = GetLastError();
                LeaveCriticalSection(&g_sys.lock);
                return -rw_winerr_to_errno(err);
            }
            RwFd copy = g_sys.fds[oldfd];
            if (newfd < 0) {
                int slot = alloc_fd_locked(dup_h, true, copy.is_dir, copy.append, false, copy.acc_flags, copy.path);
                LeaveCriticalSection(&g_sys.lock);
                if (slot < 0) { CloseHandle(dup_h); return slot; }
                return slot;
            }
            HANDLE close_old = INVALID_HANDLE_VALUE;
            if (g_sys.fds[newfd].used && g_sys.fds[newfd].owned) close_old = g_sys.fds[newfd].handle;
            g_sys.fds[newfd] = copy;
            g_sys.fds[newfd].handle = dup_h;
            g_sys.fds[newfd].owned = true;
            g_sys.fds[newfd].cloexec = (nr == L_SYS_dup3) && ((a3 & L_O_CLOEXEC) != 0);
            LeaveCriticalSection(&g_sys.lock);
            if (close_old != INVALID_HANDLE_VALUE && close_old != NULL) CloseHandle(close_old);
            return newfd;
        }

        case L_SYS_fcntl: {
            int fd = (int)a1;
            int cmd = (int)a2;
            EnterCriticalSection(&g_sys.lock);
            if (fd < 0 || fd >= RW_MAX_FDS || !g_sys.fds[fd].used) {
                LeaveCriticalSection(&g_sys.lock);
                return -L_EBADF;
            }
            switch (cmd) {
                case L_F_GETFD: {
                    int r = g_sys.fds[fd].cloexec ? 1 : 0;
                    LeaveCriticalSection(&g_sys.lock);
                    return r;
                }
                case L_F_SETFD:
                    g_sys.fds[fd].cloexec = (a3 & 1u) != 0;
                    LeaveCriticalSection(&g_sys.lock);
                    return 0;
                case L_F_GETFL: {
                    int r = g_sys.fds[fd].acc_flags | (g_sys.fds[fd].append ? L_O_APPEND : 0);
                    LeaveCriticalSection(&g_sys.lock);
                    return r;
                }
                case L_F_SETFL:
                    g_sys.fds[fd].append = (a3 & L_O_APPEND) != 0;
                    LeaveCriticalSection(&g_sys.lock);
                    return 0;
                case L_F_DUPFD:
                case L_F_DUPFD_CLOEXEC: {
                    int minfd = (int)a3;
                    if (minfd < 0 || minfd >= RW_MAX_FDS) {
                        LeaveCriticalSection(&g_sys.lock);
                        return -L_EINVAL;
                    }
                    int slot = -1;
                    for (int i = minfd; i < RW_MAX_FDS; i++) {
                        if (!g_sys.fds[i].used) { slot = i; break; }
                    }
                    if (slot < 0) { LeaveCriticalSection(&g_sys.lock); return -L_EMFILE; }
                    HANDLE dup_h = INVALID_HANDLE_VALUE;
                    if (!DuplicateHandle(GetCurrentProcess(), g_sys.fds[fd].handle,
                            GetCurrentProcess(), &dup_h, 0, FALSE, DUPLICATE_SAME_ACCESS)) {
                        DWORD err = GetLastError();
                        LeaveCriticalSection(&g_sys.lock);
                        return -rw_winerr_to_errno(err);
                    }
                    g_sys.fds[slot] = g_sys.fds[fd];
                    g_sys.fds[slot].handle = dup_h;
                    g_sys.fds[slot].owned = true;
                    g_sys.fds[slot].cloexec = (cmd == L_F_DUPFD_CLOEXEC);
                    LeaveCriticalSection(&g_sys.lock);
                    return slot;
                }
                default:
                    LeaveCriticalSection(&g_sys.lock);
                    return -L_EINVAL;
            }
        }

        case L_SYS_ioctl:
            return -L_ENOTTY;

        case L_SYS_mmap:
            return sys_mmap_impl(a1, a2, (int)a3, (int)a4, (int)a5, (int64_t)a6);

        case L_SYS_mprotect: {
            if ((a1 & (RW_PAGE_SIZE - 1ULL)) != 0 || a2 == 0) return -L_EINVAL;
            uint64_t aligned_len = 0;
            if (!align_up_checked(a2, RW_PAGE_SIZE, &aligned_len) || a1 > UINT64_MAX - aligned_len) {
                return -L_EINVAL;
            }
            DWORD oldp = 0;
            if (!VirtualProtect((LPVOID)(uintptr_t)a1, (SIZE_T)aligned_len, prot_to_win((int)a3), &oldp)) {
                return -rw_winerr_to_errno(GetLastError());
            }
            EnterCriticalSection(&g_sys.lock);
            uint64_t end = a1 + aligned_len;
            for (int i = 0; i < RW_MAX_MAPS; i++) {
                if (g_sys.vmas[i].used && g_sys.vmas[i].start >= a1 && g_sys.vmas[i].end <= end) {
                    g_sys.vmas[i].prot = (int)a3;
                }
            }
            LeaveCriticalSection(&g_sys.lock);
            if ((int)a3 & L_PROT_EXEC) {
                FlushInstructionCache(GetCurrentProcess(), (LPCVOID)(uintptr_t)a1, (SIZE_T)aligned_len);
            }
            return 0;
        }

        case L_SYS_munmap:
            return sys_munmap_impl(a1, a2, (uint64_t)ctx->Rsp);

        case L_SYS_madvise:
            return 0;

        case L_SYS_brk: {
            EnterCriticalSection(&g_sys.lock);
            if (g_sys.brk_base == 0) {
                void *b = VirtualAlloc(NULL, (SIZE_T)RW_MAX_BRK_SIZE, MEM_RESERVE, PAGE_NOACCESS);
                if (!b) { LeaveCriticalSection(&g_sys.lock); return 0; }
                g_sys.brk_base = (uint64_t)(uintptr_t)b;
                g_sys.brk_cur = g_sys.brk_base;
                g_sys.brk_end = g_sys.brk_base + RW_MAX_BRK_SIZE;
            }
            if (a1 == 0 || a1 < g_sys.brk_base || a1 > g_sys.brk_end) {
                uint64_t cur = g_sys.brk_cur;
                LeaveCriticalSection(&g_sys.lock);
                return (int64_t)cur;
            }
            uint64_t old_top = align_up(g_sys.brk_cur, RW_PAGE_SIZE);
            uint64_t new_top = align_up(a1, RW_PAGE_SIZE);
            if (new_top > old_top) {
                if (!VirtualAlloc((LPVOID)(uintptr_t)old_top, (SIZE_T)(new_top - old_top), MEM_COMMIT, PAGE_READWRITE)) {
                    uint64_t cur = g_sys.brk_cur;
                    LeaveCriticalSection(&g_sys.lock);
                    return (int64_t)cur;
                }
            } else if (new_top < old_top) {
                VirtualFree((LPVOID)(uintptr_t)new_top, (SIZE_T)(old_top - new_top), MEM_DECOMMIT);
            }
            g_sys.brk_cur = a1;
            LeaveCriticalSection(&g_sys.lock);
            return (int64_t)a1;
        }

        case L_SYS_sysinfo: {
            if (!check_user_buf(a1, sizeof(LinuxSysinfo), true, true)) return -L_EFAULT;
            LinuxSysinfo *si = (LinuxSysinfo *)(uintptr_t)a1;
            memset(si, 0, sizeof(*si));
            MEMORYSTATUSEX ms;
            ms.dwLength = sizeof(ms);
            if (GlobalMemoryStatusEx(&ms)) {
                si->totalram = ms.ullTotalPhys;
                si->freeram = ms.ullAvailPhys;
                si->totalswap = ms.ullTotalPageFile > ms.ullTotalPhys ? (ms.ullTotalPageFile - ms.ullTotalPhys) : 0;
                si->freeswap = ms.ullAvailPageFile > ms.ullAvailPhys ? (ms.ullAvailPageFile - ms.ullAvailPhys) : 0;
            } else {
                si->totalram = 4ULL * 1024ULL * 1024ULL * 1024ULL;
                si->freeram = 2ULL * 1024ULL * 1024ULL * 1024ULL;
            }
            si->uptime = (int64_t)(GetTickCount64() / 1000ULL);
            si->procs = 1;
            si->mem_unit = 1;
            return 0;
        }

        case L_SYS_getrlimit:
        case L_SYS_prlimit64: {
            int res = (nr == L_SYS_prlimit64) ? (int)a2 : (int)a1;
            uint64_t old_addr = (nr == L_SYS_prlimit64) ? a4 : a2;
            if (old_addr != 0) {
                if (!check_user_buf(old_addr, sizeof(LinuxRlimit64), true, true)) return -L_EFAULT;
                LinuxRlimit64 *old_lim = (LinuxRlimit64 *)(uintptr_t)old_addr;
                if (res == L_RLIMIT_STACK) {
                    old_lim->r_cur = RW_GUEST_STACK_SIZE;
                    old_lim->r_max = RW_GUEST_STACK_SIZE;
                } else if (res == L_RLIMIT_NOFILE) {
                    old_lim->r_cur = RW_MAX_FDS;
                    old_lim->r_max = RW_MAX_FDS;
                } else {
                    old_lim->r_cur = UINT64_MAX;
                    old_lim->r_max = UINT64_MAX;
                }
            }
            return 0;
        }

        case L_SYS_rt_sigprocmask: {
            int how = (int)a1;
            uint64_t set_ptr = a2;
            uint64_t oldset_ptr = a3;
            uint64_t sigsetsize = a4;
            if (sigsetsize != 8) return -L_EINVAL;
            /* Check readability of set_ptr (do NOT commit for probe-only invalid how==3)
             * and writeability of oldset_ptr before touching memory. */
            if (set_ptr != 0 && !check_user_buf(set_ptr, sigsetsize, false, false)) return -L_EFAULT;
            if (oldset_ptr != 0 && !check_user_buf(oldset_ptr, sigsetsize, true, true)) return -L_EFAULT;
            if (how != L_SIG_BLOCK && how != L_SIG_UNBLOCK && how != L_SIG_SETMASK) return -L_EINVAL;
            uint64_t *maskp = ts ? &ts->sigmask : NULL;
            if (!maskp) return -L_EIO;
            /* Read set into local BEFORE writing oldset to handle set_ptr == oldset_ptr aliasing. */
            bool has_new = false;
            uint64_t new_mask = 0;
            if (set_ptr != 0) {
                if (!check_user_buf(set_ptr, sigsetsize, false, true)) return -L_EFAULT;
                memcpy(&new_mask, (const void *)(uintptr_t)set_ptr, 8);
                has_new = true;
            }
            if (oldset_ptr != 0) memcpy((void *)(uintptr_t)oldset_ptr, maskp, 8);
            if (has_new) {
                if (how == L_SIG_BLOCK) *maskp |= new_mask;
                else if (how == L_SIG_UNBLOCK) *maskp &= ~new_mask;
                else *maskp = new_mask;
            }
            return 0;
        }

        case L_SYS_rt_sigaction: {
            int sig = (int)a1;
            if (sig < 1 || sig > 64 || a4 != 8) return -L_EINVAL;
            if (a2 != 0 && !check_user_buf(a2, 32, false, true)) return -L_EFAULT;
            if (a3 != 0 && !check_user_buf(a3, 32, true, true)) return -L_EFAULT;
            uint8_t new_act[32];
            if (a2 != 0) memcpy(new_act, (const void *)(uintptr_t)a2, 32);
            EnterCriticalSection(&g_sys.lock);
            if (a3 != 0) memcpy((void *)(uintptr_t)a3, g_sys.sigactions[sig], 32);
            if (a2 != 0) memcpy(g_sys.sigactions[sig], new_act, 32);
            LeaveCriticalSection(&g_sys.lock);
            return 0;
        }

        case L_SYS_sigaltstack:
            return 0;

        case L_SYS_arch_prctl: {
            if (!ts) return -L_EIO;
            if (a1 == L_ARCH_SET_FS) {
                if (!is_canonical_u64(a2)) return -L_EINVAL;
                ts->fs_base = a2;
                write_fsbase(a2);
                return 0;
            }
            if (a1 == L_ARCH_GET_FS) {
                if (!check_user_buf(a2, 8, true, true)) return -L_EFAULT;
                *(uint64_t *)(uintptr_t)a2 = ts->fs_base;
                return 0;
            }
            return -L_EINVAL;
        }

        case L_SYS_clone: {
            uint64_t flags = a1;
            uint64_t child_stack = a2;
            uint64_t parent_tid = a3;
            uint64_t child_tid = a4;
            uint64_t tls_val = a5;
            if ((flags & (L_CLONE_VM | L_CLONE_THREAD)) != (L_CLONE_VM | L_CLONE_THREAD)) {
                return -L_ENOSYS; /* Process fork() not implemented; thread clone supported. */
            }
            if (child_stack == 0) return -L_EINVAL;
            if ((flags & L_CLONE_SETTLS) && !is_canonical_u64(tls_val)) return -L_EINVAL;
            if ((flags & L_CLONE_PARENT_SETTID) &&
                !check_user_buf(parent_tid, 4, true, true)) return -L_EFAULT;
            if ((flags & (L_CLONE_CHILD_SETTID | L_CLONE_CHILD_CLEARTID)) &&
                !check_user_buf(child_tid, 4, true, true)) return -L_EFAULT;

            RwCloneStart *cs = (RwCloneStart *)calloc(1, sizeof(RwCloneStart));
            if (!cs) return -L_ENOMEM;
            cs->ctx.rbx = ctx->Rbx; cs->ctx.rbp = ctx->Rbp;
            cs->ctx.rdi = ctx->Rdi; cs->ctx.rsi = ctx->Rsi;
            cs->ctx.r12 = ctx->R12; cs->ctx.r13 = ctx->R13;
            cs->ctx.r14 = ctx->R14; cs->ctx.r15 = ctx->R15;
            cs->ctx.r8  = ctx->R8;  cs->ctx.r9  = ctx->R9;
            cs->ctx.r10 = ctx->R10; cs->ctx.r11 = ctx->R11;
            cs->ctx.rcx = ctx->Rcx; cs->ctx.rdx = ctx->Rdx;
            cs->ctx.rsp = child_stack;
            cs->ctx.rip = resume_rip;
            memcpy(cs->ctx.xmm, &ctx->Xmm0, sizeof(cs->ctx.xmm));
            cs->fs_base = (flags & L_CLONE_SETTLS) ? tls_val : (ts ? ts->fs_base : 0);
            cs->clear_tid_addr = (flags & L_CLONE_CHILD_CLEARTID) ? child_tid : 0;

            InterlockedExchange(&g_sys.ever_threaded, 1);
            DWORD win_tid = 0;
            /* Create suspended so parent_tid/child_tid are populated before either thread observes them. */
            HANDLE th = CreateThread(NULL, 0, child_thread_proc, cs, CREATE_SUSPENDED, &win_tid);
            if (!th) {
                DWORD err = GetLastError();
                free(cs);
                return -rw_winerr_to_errno(err);
            }
            if ((flags & L_CLONE_PARENT_SETTID) && parent_tid != 0) {
                *(uint32_t *)(uintptr_t)parent_tid = (uint32_t)win_tid;
            }
            if ((flags & L_CLONE_CHILD_SETTID) && child_tid != 0) {
                *(uint32_t *)(uintptr_t)child_tid = (uint32_t)win_tid;
            }
            ResumeThread(th);
            CloseHandle(th);
            return (int64_t)win_tid;
        }

        case L_SYS_set_tid_address:
            if (ts) ts->clear_tid_addr = a1;
            return (int64_t)GetCurrentThreadId();

        case L_SYS_getpid:
        case L_SYS_getppid:
            return (int64_t)GetCurrentProcessId();

        case L_SYS_gettid:
            return (int64_t)GetCurrentThreadId();

        case L_SYS_getuid:
        case L_SYS_geteuid:
        case L_SYS_getgid:
        case L_SYS_getegid:
            return 1000;

        case L_SYS_uname: {
            if (!check_user_buf(a1, sizeof(LinuxUtsname), true, true)) return -L_EFAULT;
            LinuxUtsname *u = (LinuxUtsname *)(uintptr_t)a1;
            memset(u, 0, sizeof(*u));
            strcpy(u->sysname, "Linux");
            strcpy(u->nodename, "rattle-win");
            strcpy(u->release, "6.8.0-rattle-win");
            strcpy(u->version, "#1 SMP rattle-win");
            strcpy(u->machine, "x86_64");
            return 0;
        }

        case L_SYS_sched_yield:
            SwitchToThread();
            return 0;

        case L_SYS_sched_getaffinity: {
            size_t len = (size_t)a2;
            if (len == 0) return -L_EINVAL;
            if (!check_user_buf(a3, len, true, true)) return -L_EFAULT;
            uint8_t *mask = (uint8_t *)(uintptr_t)a3;
            memset(mask, 0, len);
            SYSTEM_INFO si;
            GetSystemInfo(&si);
            DWORD n = si.dwNumberOfProcessors;
            if (n > len * 8) n = (DWORD)(len * 8);
            for (DWORD i = 0; i < n; i++) mask[i / 8] |= (uint8_t)(1u << (i % 8));
            return (int64_t)len;
        }

        case L_SYS_clock_gettime: {
            if (!check_user_buf(a2, sizeof(LinuxTimespec), true, true)) return -L_EFAULT;
            LinuxTimespec *ts_out = (LinuxTimespec *)(uintptr_t)a2;
            if (a1 == L_CLOCK_REALTIME) {
                FILETIME ft;
                GetSystemTimePreciseAsFileTime(&ft);
                filetime_to_timespec(&ft, ts_out);
                return 0;
            }
            if (a1 == L_CLOCK_MONOTONIC) {
                LARGE_INTEGER freq, cnt;
                QueryPerformanceFrequency(&freq);
                QueryPerformanceCounter(&cnt);
                ts_out->tv_sec = cnt.QuadPart / freq.QuadPart;
                ts_out->tv_nsec = ((cnt.QuadPart % freq.QuadPart) * 1000000000LL) / freq.QuadPart;
                return 0;
            }
            return -L_EINVAL;
        }

        case L_SYS_clock_getres: {
            if (a2 != 0) {
                if (!check_user_buf(a2, sizeof(LinuxTimespec), true, true)) return -L_EFAULT;
                LinuxTimespec *ts_out = (LinuxTimespec *)(uintptr_t)a2;
                ts_out->tv_sec = 0;
                ts_out->tv_nsec = 100;
            }
            return 0;
        }

        case L_SYS_nanosleep: {
            if (!check_user_buf(a1, sizeof(LinuxTimespec), false, true)) return -L_EFAULT;
            DWORD ms = 0;
            int64_t err = timespec_to_ms_checked((const LinuxTimespec *)(uintptr_t)a1, &ms);
            if (err < 0) return err;
            Sleep(ms);
            if (a2 != 0) {
                if (!check_user_buf(a2, sizeof(LinuxTimespec), true, true)) return -L_EFAULT;
                memset((void *)(uintptr_t)a2, 0, sizeof(LinuxTimespec));
            }
            return 0;
        }

        case L_SYS_getrandom: {
            if (a2 > RW_MAX_RW_CHUNK) a2 = RW_MAX_RW_CHUNK;
            if (!check_user_buf(a1, a2, true, true)) return -L_EFAULT;
            NTSTATUS st = BCryptGenRandom(NULL, (PUCHAR)(uintptr_t)a1, (ULONG)a2, BCRYPT_USE_SYSTEM_PREFERRED_RNG);
            return (st == 0) ? (int64_t)a2 : -L_EIO;
        }

        case L_SYS_futex: {
            if (!check_user_buf(a1, 4, false, true)) return -L_EFAULT;
            volatile uint32_t *uaddr = (volatile uint32_t *)(uintptr_t)a1;
            int op = (int)(a2 & (uint64_t)L_FUTEX_CMD_MASK);
            uint32_t val = (uint32_t)a3;
            if (op == L_FUTEX_WAIT) {
                DWORD timeout_ms = INFINITE;
                if (a4 != 0) {
                    if (!check_user_buf(a4, sizeof(LinuxTimespec), false, true)) return -L_EFAULT;
                    int64_t err = timespec_to_ms_checked((const LinuxTimespec *)(uintptr_t)a4, &timeout_ms);
                    if (err < 0) return err;
                }
                if (*uaddr != val) return -L_EAGAIN;
                BOOL ok = WaitOnAddress((volatile VOID *)uaddr, &val, sizeof(val), timeout_ms);
                if (!ok && GetLastError() == ERROR_TIMEOUT) return -L_ETIMEDOUT;
                return 0;
            }
            if (op == L_FUTEX_WAKE) {
                if (val == 0) return 0;
                if (val == 1) WakeByAddressSingle((PVOID)uaddr);
                else WakeByAddressAll((PVOID)uaddr);
                return (int64_t)val;
            }
            return -L_ENOSYS;
        }

        case L_SYS_statx:
            return -L_ENOSYS;

        case L_SYS_exit:
            if (ts && !ts->is_main) {
                ts->exit_thread = true;
                return 0;
            }
            if (InterlockedCompareExchange(&g_sys.ever_threaded, 0, 0) != 0) {
                /* Do not tear down guest memory while sibling threads may still be running. */
                ExitThread((DWORD)(a1 & 0xffu));
            }
            InterlockedExchange(&g_sys.in_exit_group, 1);
            g_sys.exit_code = (int)(a1 & 0xffu);
            return 0;

        case L_SYS_exit_group:
            g_sys.exit_code = (int)(a1 & 0xffu);
            if (InterlockedCompareExchange(&g_sys.ever_threaded, 0, 0) != 0) {
                ExitProcess((UINT)g_sys.exit_code);
            }
            InterlockedExchange(&g_sys.in_exit_group, 1);
            return 0;

        default:
            if (g_sys.opts.strict_syscalls || g_sys.opts.trace_syscalls) {
                fprintf(stderr, "[rattle-win] unimplemented syscall %llu\n", (unsigned long long)nr);
            }
            return -L_ENOSYS;
    }
}

static bool try_demand_commit(uint64_t fault_addr) {
    if (!is_demand_commit_page(fault_addr)) return false;
    uint64_t page = align_down(fault_addr, RW_PAGE_SIZE);
    MEMORY_BASIC_INFORMATION mbi;
    if (VirtualQuery((LPCVOID)(uintptr_t)page, &mbi, sizeof(mbi)) == 0) return false;
    if (mbi.State != MEM_RESERVE) return false;
    return VirtualAlloc((LPVOID)(uintptr_t)page, (SIZE_T)RW_PAGE_SIZE, MEM_COMMIT, PAGE_READWRITE) != NULL;
}

static LONG CALLBACK rw_veh_handler(EXCEPTION_POINTERS *ep) {
    EXCEPTION_RECORD *er = ep->ExceptionRecord;
    CONTEXT *ctx = ep->ContextRecord;
    RwThreadState *ts = current_thread_state();

    if (er->ExceptionCode == EXCEPTION_ACCESS_VIOLATION && er->NumberParameters >= 2) {
        /* Never commit demand-zero BSS/stack pages as RW for instruction fetch faults (param0 == 8). */
        if (er->ExceptionInformation[0] != 8) {
            uint64_t fault_addr = (uint64_t)er->ExceptionInformation[1];
            if (try_demand_commit(fault_addr)) {
                if (ts && ts->fs_base != 0) write_fsbase(ts->fs_base);
                return EXCEPTION_CONTINUE_EXECUTION;
            }
        }
        return EXCEPTION_CONTINUE_SEARCH;
    }

    if (er->ExceptionCode == EXCEPTION_ILLEGAL_INSTRUCTION) {
        uint64_t rip = (uint64_t)ctx->Rip;
        const RwSyscallSite *site = rw_syscall_table_find(&g_sys.syscalls, rip);
        if (site != NULL) {
            uint64_t next_rip = rip + site->total_len;
            int64_t ret = dispatch_syscall(ctx, next_rip);
            if (ts && ts->exit_thread) {
                ctx->Rcx = ts->saved_host_rsp;
                ctx->Rdx = 0;
                ctx->Rip = (uint64_t)(uintptr_t)&rw_return_to_host;
                return EXCEPTION_CONTINUE_EXECUTION;
            }
            if (InterlockedCompareExchange(&g_sys.in_exit_group, 0, 0) != 0 && ts && ts->is_main) {
                ctx->Rcx = ts->saved_host_rsp;
                ctx->Rdx = (uint64_t)(uint32_t)g_sys.exit_code;
                ctx->Rip = (uint64_t)(uintptr_t)&rw_return_to_host;
                return EXCEPTION_CONTINUE_EXECUTION;
            }
            if (ts && ts->fs_base != 0) write_fsbase(ts->fs_base);
            ctx->Rax = (uint64_t)ret;
            ctx->Rip = next_rip;
            return EXCEPTION_CONTINUE_EXECUTION;
        }
    }

    return EXCEPTION_CONTINUE_SEARCH;
}

static bool build_initial_stack(
    const RwElfImage *img,
    uint64_t load_bias,
    int argc,
    const char *const *argv,
    const char *const *envp,
    uint64_t *out_rsp
) {
    if (argc < 0) return false;
    int envc = 0;
    if (envp) {
        while (envp[envc]) envc++;
    }

    /* Calculate exact bytes needed for strings + pointers + auxv so large Windows envs fit. */
    size_t str_bytes = 0;
    for (int i = 0; i < argc; i++) {
        size_t n = strlen(argv[i]) + 1;
        if (n > SIZE_MAX - str_bytes) return false;
        str_bytes += n;
    }
    for (int i = 0; i < envc; i++) {
        size_t n = strlen(envp[i]) + 1;
        if (n > SIZE_MAX - str_bytes) return false;
        str_bytes += n;
    }
    size_t ptr_slots = 1 + (size_t)argc + 1 + (size_t)envc + 1 + 16 * 2;
    if (ptr_slots > SIZE_MAX / sizeof(uint64_t)) return false;
    size_t frame_bytes = ptr_slots * sizeof(uint64_t);
    if (frame_bytes > SIZE_MAX - str_bytes || str_bytes + frame_bytes > SIZE_MAX - 0x10000ULL) return false;
    size_t needed = str_bytes + frame_bytes + 0x10000ULL;
    uint64_t init_commit = 256ULL * 1024ULL;
    if (needed > init_commit) {
        if (!align_up_checked(needed, RW_WIN_ALLOC_GRAN, &init_commit)) return false;
    }
    if (init_commit > RW_GUEST_STACK_SIZE / 2) return false;

    uint64_t total_stack = RW_GUEST_STACK_SIZE + RW_GUEST_STACK_PAD;
    void *base = VirtualAlloc(NULL, (SIZE_T)total_stack, MEM_RESERVE, PAGE_NOACCESS);
    if (!base) return false;

    g_sys.stack_alloc_base = (uint64_t)(uintptr_t)base;
    g_sys.stack_guard_end  = g_sys.stack_alloc_base + RW_PAGE_SIZE;
    g_sys.stack_top        = g_sys.stack_alloc_base + total_stack;

    if (!VirtualAlloc((LPVOID)(uintptr_t)(g_sys.stack_top - init_commit), (SIZE_T)init_commit,
            MEM_COMMIT, PAGE_READWRITE)) {
        return false;
    }

    uint64_t sp = g_sys.stack_top - 0x4000ULL;
    uint64_t str_bottom = g_sys.stack_top - init_commit + 0x4000ULL;
    if (sp <= str_bottom) return false;

    uint64_t *argv_ptrs = (uint64_t *)calloc((size_t)(argc + 1), sizeof(uint64_t));
    uint64_t *envp_ptrs = (uint64_t *)calloc((size_t)(envc + 1), sizeof(uint64_t));
    if (!argv_ptrs || !envp_ptrs) {
        free(argv_ptrs);
        free(envp_ptrs);
        return false;
    }

    for (int i = envc - 1; i >= 0; i--) {
        size_t n = strlen(envp[i]) + 1;
        if (n > sp - str_bottom) { free(argv_ptrs); free(envp_ptrs); return false; }
        sp -= n;
        memcpy((void *)(uintptr_t)sp, envp[i], n);
        envp_ptrs[i] = sp;
    }
    for (int i = argc - 1; i >= 0; i--) {
        size_t n = strlen(argv[i]) + 1;
        if (n > sp - str_bottom) { free(argv_ptrs); free(envp_ptrs); return false; }
        sp -= n;
        memcpy((void *)(uintptr_t)sp, argv[i], n);
        argv_ptrs[i] = sp;
    }

    sp = align_down(sp, 16);
    if (16 > sp - str_bottom) { free(argv_ptrs); free(envp_ptrs); return false; }
    sp -= 16;
    uint64_t at_random = sp;
    if (BCryptGenRandom(NULL, (PUCHAR)(uintptr_t)at_random, 16, BCRYPT_USE_SYSTEM_PREFERRED_RNG) != 0) {
        memset((void *)(uintptr_t)at_random, 0x5a, 16);
    }

    typedef struct { uint64_t k, v; } AuxvEntry;
    AuxvEntry auxv[16];
    size_t ac = 0;
    uint64_t phdr_rt = img->has_phdr_vaddr ? (load_bias + img->phdr_vaddr) : 0;
    if (phdr_rt) {
        auxv[ac++] = (AuxvEntry){ L_AT_PHDR,  phdr_rt };
        auxv[ac++] = (AuxvEntry){ L_AT_PHENT, img->ehdr.e_phentsize };
        auxv[ac++] = (AuxvEntry){ L_AT_PHNUM, img->ehdr.e_phnum };
    }
    auxv[ac++] = (AuxvEntry){ L_AT_PAGESZ, RW_PAGE_SIZE };
    auxv[ac++] = (AuxvEntry){ L_AT_BASE,   0 };
    auxv[ac++] = (AuxvEntry){ L_AT_FLAGS,  0 };
    auxv[ac++] = (AuxvEntry){ L_AT_ENTRY,  load_bias + img->ehdr.e_entry };
    auxv[ac++] = (AuxvEntry){ L_AT_UID,    1000 };
    auxv[ac++] = (AuxvEntry){ L_AT_EUID,   1000 };
    auxv[ac++] = (AuxvEntry){ L_AT_GID,    1000 };
    auxv[ac++] = (AuxvEntry){ L_AT_EGID,   1000 };
    auxv[ac++] = (AuxvEntry){ L_AT_SECURE, 0 };
    auxv[ac++] = (AuxvEntry){ L_AT_RANDOM, at_random };
    if (argc > 0) auxv[ac++] = (AuxvEntry){ L_AT_EXECFN, argv_ptrs[0] };
    auxv[ac++] = (AuxvEntry){ L_AT_NULL,   0 };

    size_t actual_slots = 1 + (size_t)argc + 1 + (size_t)envc + 1 + ac * 2;
    size_t actual_bytes = actual_slots * sizeof(uint64_t);
    if (actual_bytes + 16 > sp - str_bottom) {
        free(argv_ptrs);
        free(envp_ptrs);
        return false;
    }
    sp = align_down(sp - actual_bytes, 16);

    uint64_t *w = (uint64_t *)(uintptr_t)sp;
    *w++ = (uint64_t)argc;
    for (int i = 0; i < argc; i++) *w++ = argv_ptrs[i];
    *w++ = 0;
    for (int i = 0; i < envc; i++) *w++ = envp_ptrs[i];
    *w++ = 0;
    for (size_t i = 0; i < ac; i++) {
        *w++ = auxv[i].k;
        *w++ = auxv[i].v;
    }

    free(argv_ptrs);
    free(envp_ptrs);
    *out_rsp = sp;
    return true;
}

static void init_std_fds(void) {
    struct { int fd; DWORD std_id; int acc; } stds[3] = {
        { 0, STD_INPUT_HANDLE,  L_O_RDONLY },
        { 1, STD_OUTPUT_HANDLE, L_O_WRONLY },
        { 2, STD_ERROR_HANDLE,  L_O_WRONLY },
    };
    for (int i = 0; i < 3; i++) {
        HANDLE h = GetStdHandle(stds[i].std_id);
        if (h != NULL && h != INVALID_HANDLE_VALUE) {
            g_sys.fds[stds[i].fd].used = true;
            g_sys.fds[stds[i].fd].handle = h;
            g_sys.fds[stds[i].fd].owned = false;
            g_sys.fds[stds[i].fd].acc_flags = stds[i].acc;
        }
    }
}

static void cleanup_sys_state(void) {
    if (g_sys.veh_handle) {
        RemoveVectoredExceptionHandler(g_sys.veh_handle);
        g_sys.veh_handle = NULL;
    }
    for (int i = 0; i < RW_MAX_FDS; i++) {
        if (g_sys.fds[i].used && g_sys.fds[i].owned &&
            g_sys.fds[i].handle != NULL && g_sys.fds[i].handle != INVALID_HANDLE_VALUE) {
            CloseHandle(g_sys.fds[i].handle);
        }
    }
    for (int i = 0; i < RW_MAX_MAPS; i++) {
        if (g_sys.blocks[i].base != 0) {
            VirtualFree((LPVOID)(uintptr_t)g_sys.blocks[i].base, 0, MEM_RELEASE);
        }
    }
    if (g_sys.brk_base) VirtualFree((LPVOID)(uintptr_t)g_sys.brk_base, 0, MEM_RELEASE);
    if (g_sys.stack_alloc_base) VirtualFree((LPVOID)(uintptr_t)g_sys.stack_alloc_base, 0, MEM_RELEASE);
    if (g_sys.image_base) VirtualFree((LPVOID)(uintptr_t)g_sys.image_base, 0, MEM_RELEASE);
    rw_syscall_table_free(&g_sys.syscalls);
    if (g_sys.tls_slot != TLS_OUT_OF_INDEXES) {
        RwThreadState *ts = (RwThreadState *)TlsGetValue(g_sys.tls_slot);
        free(ts);
        TlsFree(g_sys.tls_slot);
        g_sys.tls_slot = TLS_OUT_OF_INDEXES;
    }
    if (g_sys.initialized) DeleteCriticalSection(&g_sys.lock);
    memset(&g_sys, 0, sizeof(g_sys));
    g_sys.tls_slot = TLS_OUT_OF_INDEXES;
}

static bool scan_exec_segment_with_gaps(
    const RwElfImage *img,
    const RwElf64Phdr *p,
    uint64_t load_bias,
    RwSyscallTable *tbl
) {
    uint64_t seg_start = p->p_vaddr;
    uint64_t seg_end = p->p_vaddr + p->p_filesz;
    uint64_t cursor = seg_start;
    size_t errs = 0;

    /* Scan sorted STT_FUNC ranges strictly, and linearly scan any uncovered gaps
     * (catches zero-size asm labels such as musl's __set_thread_area / __unmapself). */
    for (size_t i = 0; i < img->func_count; i++) {
        uint64_t fs = img->func_ranges[i].start;
        uint64_t fe = img->func_ranges[i].end;
        if (fe <= seg_start || fs >= seg_end) continue;
        if (fs < seg_start) fs = seg_start;
        if (fs < cursor) fs = cursor;
        if (fe > seg_end) fe = seg_end;
        if (fe <= fs) continue;
        if (fs > cursor) {
            uint64_t gaddr = load_bias + cursor;
            if (!rw_x86_scan_and_patch((uint8_t *)(uintptr_t)gaddr, (size_t)(fs - cursor), gaddr, true, tbl, &errs)) {
                return false;
            }
        }
        uint64_t faddr = load_bias + fs;
        if (!rw_x86_scan_and_patch((uint8_t *)(uintptr_t)faddr, (size_t)(fe - fs), faddr, true, tbl, &errs)) {
            return false;
        }
        if (fe > cursor) cursor = fe;
    }
    if (cursor < seg_end) {
        uint64_t gaddr = load_bias + cursor;
        if (!rw_x86_scan_and_patch((uint8_t *)(uintptr_t)gaddr, (size_t)(seg_end - cursor), gaddr, true, tbl, &errs)) {
            return false;
        }
    }
    return true;
}

int rw_run_elf(
    const uint8_t *elf_bytes,
    size_t elf_size,
    const char *exec_path,
    int guest_argc,
    const char *const *guest_argv,
    const char *const *guest_envp,
    const RwRunOptions *opts
) {
    RwElfImage img;
    RwElfError err = rw_elf_parse(elf_bytes, elf_size, &img);
    if (err != RW_ELF_OK) {
        fprintf(stderr, "rattle-win: invalid ELF: %s\n", rw_elf_strerror(err));
        return -1;
    }

    memset(&g_sys, 0, sizeof(g_sys));
    g_sys.tls_slot = TLS_OUT_OF_INDEXES;
    InitializeCriticalSection(&g_sys.lock);
    g_sys.initialized = true;
    g_sys.tls_slot = TlsAlloc();
    RwThreadState *main_ts = (RwThreadState *)calloc(1, sizeof(RwThreadState));
    if (g_sys.tls_slot == TLS_OUT_OF_INDEXES || !main_ts) {
        free(main_ts);
        rw_elf_free(&img);
        cleanup_sys_state();
        return -1;
    }
    main_ts->is_main = true;
    TlsSetValue(g_sys.tls_slot, main_ts);

    if (opts) g_sys.opts = *opts;
    if (exec_path) {
        strncpy(g_sys.self_exe, exec_path, sizeof(g_sys.self_exe) - 1);
    }
    init_std_fds();

    uint64_t span = img.max_vaddr - img.min_vaddr;
    void *preferred = img.is_pie ? NULL : (LPVOID)(uintptr_t)img.min_vaddr;
    void *base = VirtualAlloc(preferred, (SIZE_T)span, MEM_RESERVE, PAGE_NOACCESS);
    if (!base) {
        fprintf(stderr, "rattle-win: VirtualAlloc reserve (%llu bytes) failed (err=%lu)\n",
            (unsigned long long)span, (unsigned long)GetLastError());
        rw_elf_free(&img);
        cleanup_sys_state();
        return -2;
    }

    g_sys.image_base = (uint64_t)(uintptr_t)base;
    g_sys.image_end  = g_sys.image_base + span;
    uint64_t load_bias = g_sys.image_base - img.min_vaddr;
    if (!img.is_pie && load_bias != 0) {
        fprintf(stderr, "rattle-win: ET_EXEC could not be mapped at its fixed virtual address\n");
        rw_elf_free(&img);
        cleanup_sys_state();
        return -2;
    }

    /* Track exact per-segment eager_end so loop 2 VirtualProtect always matches loop 1 commits. */
    uint64_t *seg_eager_ends = (uint64_t *)calloc(img.ehdr.e_phnum, sizeof(uint64_t));
    if (!seg_eager_ends) {
        rw_elf_free(&img);
        cleanup_sys_state();
        return -3;
    }

    /* Copy PT_LOAD file-backed contents into writable pages and record exact demand-commit BSS ranges. */
    for (uint16_t i = 0; i < img.ehdr.e_phnum; i++) {
        const RwElf64Phdr *p = &img.phdrs[i];
        if (p->p_type != RW_PT_LOAD || p->p_memsz == 0) continue;

        uint64_t seg_start = align_down(load_bias + p->p_vaddr, RW_PAGE_SIZE);
        uint64_t file_end  = align_up(load_bias + p->p_vaddr + p->p_filesz, RW_PAGE_SIZE);
        uint64_t mem_end   = align_up(load_bias + p->p_vaddr + p->p_memsz, RW_PAGE_SIZE);
        uint64_t eager_end = file_end;
        if (mem_end > file_end) {
            uint64_t bss_eager = file_end + (1024ULL * 1024ULL);
            eager_end = (bss_eager < mem_end) ? bss_eager : mem_end;
            if ((p->p_flags & RW_PF_W) && mem_end > eager_end) {
                if (g_sys.bss_range_count < RW_MAX_BSS_RANGES) {
                    g_sys.bss_ranges[g_sys.bss_range_count].start = eager_end;
                    g_sys.bss_ranges[g_sys.bss_range_count].end = mem_end;
                    g_sys.bss_range_count++;
                } else {
                    eager_end = mem_end;
                }
            }
        }
        seg_eager_ends[i] = eager_end;
        if (eager_end > seg_start) {
            if (!VirtualAlloc((LPVOID)(uintptr_t)seg_start, (SIZE_T)(eager_end - seg_start),
                    MEM_COMMIT, PAGE_READWRITE)) {
                fprintf(stderr, "rattle-win: VirtualAlloc commit failed (err=%lu)\n", (unsigned long)GetLastError());
                free(seg_eager_ends);
                rw_elf_free(&img);
                cleanup_sys_state();
                return -3;
            }
        }
        if (p->p_filesz > 0) {
            memcpy((void *)(uintptr_t)(load_bias + p->p_vaddr),
                elf_bytes + p->p_offset, (size_t)p->p_filesz);
        }
    }

    /* Scan and patch every PF_X segment (func_ranges + uncovered gaps). */
    for (uint16_t i = 0; i < img.ehdr.e_phnum; i++) {
        const RwElf64Phdr *p = &img.phdrs[i];
        if (p->p_type != RW_PT_LOAD || (p->p_flags & RW_PF_X) == 0 || p->p_filesz == 0) continue;
        if (!scan_exec_segment_with_gaps(&img, p, load_bias, &g_sys.syscalls)) {
            fprintf(stderr, "rattle-win: out of memory scanning syscalls\n");
            free(seg_eager_ends);
            rw_elf_free(&img);
            cleanup_sys_state();
            return -4;
        }
    }
    rw_syscall_table_sort(&g_sys.syscalls);

    /* Apply final segment protections (checked!) and flush instruction cache. */
    for (uint16_t i = 0; i < img.ehdr.e_phnum; i++) {
        const RwElf64Phdr *p = &img.phdrs[i];
        if (p->p_type != RW_PT_LOAD || p->p_memsz == 0) continue;
        uint64_t seg_start = align_down(load_bias + p->p_vaddr, RW_PAGE_SIZE);
        uint64_t eager_end = seg_eager_ends[i];
        if (eager_end > seg_start) {
            DWORD oldp = 0;
            if (!VirtualProtect((LPVOID)(uintptr_t)seg_start, (SIZE_T)(eager_end - seg_start),
                    elf_flags_to_win(p->p_flags), &oldp)) {
                fprintf(stderr, "rattle-win: VirtualProtect failed (err=%lu)\n", (unsigned long)GetLastError());
                free(seg_eager_ends);
                rw_elf_free(&img);
                cleanup_sys_state();
                return -3;
            }
        }
        if (p->p_flags & RW_PF_X) {
            FlushInstructionCache(GetCurrentProcess(),
                (LPCVOID)(uintptr_t)(load_bias + p->p_vaddr), (SIZE_T)p->p_filesz);
        }
    }
    free(seg_eager_ends);

    uint64_t guest_rsp = 0;
    if (!build_initial_stack(&img, load_bias, guest_argc, guest_argv, guest_envp, &guest_rsp)) {
        fprintf(stderr, "rattle-win: failed to initialize guest Linux stack\n");
        rw_elf_free(&img);
        cleanup_sys_state();
        return -5;
    }

    uint64_t entry_rip = load_bias + img.ehdr.e_entry;
    rw_elf_free(&img);

    g_sys.veh_handle = AddVectoredExceptionHandler(1, rw_veh_handler);
    if (!g_sys.veh_handle) {
        fprintf(stderr, "rattle-win: AddVectoredExceptionHandler failed (err=%lu)\n", (unsigned long)GetLastError());
        cleanup_sys_state();
        return -6;
    }

    rw_enter_guest(entry_rip, guest_rsp, &main_ts->saved_host_rsp);

    int code = g_sys.exit_code;
    cleanup_sys_state();
    return code;
}
