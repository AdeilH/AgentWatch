#pragma once
/* Wire structs shared by kernel/sensor.bpf.c and the userspace loader (B4).
 * POD only; bump AW_WIRE_VERSION when a field changes. */
#if !defined(__VMLINUX_H__)
#include <linux/types.h>
#endif

#define AW_WIRE_VERSION 1
#define AW_ARGV_BYTES 512 /* up to 8 args x 64 bytes, NUL-separated blob */
#define AW_PATH_LEN 256
#define AW_DENY_NAME_LEN 64 /* blocked-command key: zero-padded basename */

enum aw_event_kind {
  AW_EV_EXEC = 1,
  AW_EV_CONNECT = 2,
  AW_EV_OPEN = 3,
  AW_EV_DENIED = 4 /* D39: exec refused by the bpf LSM deny list */
};

struct aw_wire_event {
  __u32 version;
  __u8 kind;
  __u8 pad0[3];
  __u32 pid;    /* tgid of the watched process */
  __s64 flags;  /* openat flags for open events */
  __u32 family; /* AF_INET / AF_INET6 for connect events */
  __u16 port;   /* host byte order */
  __u16 pad1;
  __u8 dst[16]; /* v4: first 4 bytes; v6: full address */
  char path[AW_PATH_LEN];
  char argv[AW_ARGV_BYTES];
};

#define AW_SUFFIX_LEN 64 /* sensitive suffix storage (12.2) */

struct aw_suffix {
  __u8 len;
  char str[AW_SUFFIX_LEN];
};

struct aw_path_scratch {
  char path[AW_PATH_LEN];
};

/* D39: key of the deny_bins map — the executable basename, zero-padded.
 * Kernel and userspace build identical keys; lookup is exact-byte. */
struct aw_deny_key {
  char name[AW_DENY_NAME_LEN];
};

/* D41: key of the allow_paths map — the full absolute shim-script path,
 * zero-padded. Exact-byte lookup; checked before the deny map so a blocked
 * basename may run as a message shim under one exact path only. */
struct aw_allow_key {
  char path[AW_PATH_LEN];
};
