#ifndef RS_PROTO_H
#define RS_PROTO_H

#include <stdint.h>

#define RS_SU_MAGIC         0x52535355U /* "RSSU" */
#define RS_SU_PROTO_VER     1U
#define RS_SU_VER_STR       "142857:ModulesToolbox"
#define RS_SU_VER_CODE      "800"

#define RS_SU_FLAG_LOGIN        (1U << 0)
#define RS_SU_FLAG_PRESERVE_ENV (1U << 1)
#define RS_SU_FLAG_MOUNT_MASTER (1U << 2)

#define RS_SU_MAX_SHELL     256U
#define RS_SU_MAX_CTX       128U
#define RS_SU_MAX_CWD       4096U
#define RS_SU_MAX_CMD       65536U
#define RS_SU_MAX_ARGS      128U
#define RS_SU_MAX_ENV       256U
#define RS_SU_MAX_ITEM      65536U
#define RS_SU_MAX_SUPP      32U

#define RS_SU_SLOT_LEN      36U

struct rs_su_hdr {
    uint32_t magic;
    uint32_t version;
    uint32_t target_uid;
    uint32_t target_gid;
    uint32_t supp_count;
    uint32_t flags;
    uint32_t umask_val;
    uint32_t shell_len;
    uint32_t cwd_len;
    uint32_t cmd_len;
    uint32_t argc;
    uint32_t envc;
    uint32_t ctx_len;
};

#endif
