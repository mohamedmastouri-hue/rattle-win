#ifndef RATTLE_WIN_BUNDLE_FMT_H
#define RATTLE_WIN_BUNDLE_FMT_H

#include <stdint.h>
#include <stddef.h>

#define RW_BUNDLE_MAGIC   "RTTLWIN1"
#define RW_BUNDLE_VERSION 1u

#pragma pack(push, 1)
typedef struct {
    uint64_t payload_offset;
    uint64_t payload_size;
    uint64_t payload_fnv1a64;
    uint32_t version;
    uint32_t reserved;
    char     magic[8];
} RwBundleFooter;
#pragma pack(pop)

_Static_assert(sizeof(RwBundleFooter) == 40, "RwBundleFooter must be 40 bytes");

static inline uint64_t rw_fnv1a64(const uint8_t *data, size_t len) {
    uint64_t h = 14695981039346656037ULL;
    for (size_t i = 0; i < len; i++) {
        h ^= (uint64_t)data[i];
        h *= 1099511628211ULL;
    }
    return h;
}

#endif
