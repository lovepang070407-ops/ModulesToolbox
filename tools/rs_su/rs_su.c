#define _GNU_SOURCE
#include "rs_proto.h"

#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <limits.h>
#include <signal.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

extern char **environ;

static char g_sock_slot[RS_SU_SLOT_LEN] __attribute__((used, aligned(8))) =
    "RS_SU_SOCK_SLOT_0000000000000000";

static ssize_t write_all(int fd, const void *buf, size_t len) {
    const uint8_t *p = (const uint8_t *)buf;
    size_t off = 0;
    while (off < len) {
        ssize_t n = send(fd, p + off, len - off, MSG_NOSIGNAL);
        if (n < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (n == 0) return -1;
        off += (size_t)n;
    }
    return (ssize_t)off;
}

static ssize_t read_all(int fd, void *buf, size_t len) {
    uint8_t *p = (uint8_t *)buf;
    size_t off = 0;
    while (off < len) {
        ssize_t n = recv(fd, p + off, len - off, 0);
        if (n < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (n == 0) return -1;
        off += (size_t)n;
    }
    return (ssize_t)off;
}

static bool write_lp_str(int fd, const char *s) {
    uint32_t len = (uint32_t)strnlen(s, RS_SU_MAX_ITEM);
    if (write_all(fd, &len, sizeof(len)) < 0) return false;
    if (len > 0 && write_all(fd, s, len) < 0) return false;
    return true;
}

static bool parse_id(const char *s, uint32_t *out, bool is_user) {
    if (!s || !*s) return false;
    if (is_user && strcmp(s, "root") == 0) { *out = 0; return true; }
    if (!is_user && strcmp(s, "root") == 0) { *out = 0; return true; }
    if (strcmp(s, "shell") == 0) { *out = 2000; return true; }
    char *end = NULL;
    unsigned long v = strtoul(s, &end, 10);
    if (!end || *end != '\0' || v > 0x7fffffffUL) return false;
    *out = (uint32_t)v;
    return true;
}

static void print_usage(void) {
    fprintf(stderr,
        "Usage: su [options] [user [arg...]]\n"
        "Options:\n"
        "  -c, --command CMD          Pass CMD to shell via -c\n"
        "  -s, --shell SHELL          Use SHELL instead of /system/bin/sh\n"
        "  -l, --login, -             Start a login shell\n"
        "  -p, -m, --preserve-environment\n"
        "  -M, -mm, --mount-master    Run in PID 1 mount namespace\n"
        "  -u, --user UID             Target UID (default: 0)\n"
        "  -g, --group GID            Primary GID\n"
        "  -G, --supp-group GID       Supplementary GID\n"
        "  -v, --version              Print version\n"
        "  -V                         Print version code\n");
}

static int ensure_valid_fd(int target_fd, int *opened_fd) {
    *opened_fd = -1;
    if (fcntl(target_fd, F_GETFD) >= 0) return target_fd;
    int null_fd = open("/dev/null", O_RDWR | O_CLOEXEC);
    *opened_fd = null_fd;
    return null_fd;
}

static int run_local_root_shim(uint32_t target_uid, uint32_t target_gid,
                               const uint32_t *supp_gids, uint32_t supp_count,
                               uint32_t flags, const char *shell,
                               const char *cmd, const char *ctx,
                               char *const *extra_args, uint32_t extra_argc) {
    if (ctx && ctx[0]) {
        int efd = open("/proc/self/attr/exec", O_WRONLY | O_CLOEXEC);
        if (efd >= 0) {
            ssize_t wr = write(efd, ctx, strnlen(ctx, RS_SU_MAX_CTX - 1));
            (void)wr;
            close(efd);
        }
    }

    if (supp_count > 0) {
        gid_t gs[RS_SU_MAX_SUPP];
        for (uint32_t i = 0; i < supp_count; i++) gs[i] = (gid_t)supp_gids[i];
        (void)setgroups(supp_count, gs);
    } else {
        (void)setgroups(0, NULL);
    }
    (void)setgid((gid_t)target_gid);
    (void)setuid((uid_t)target_uid);

    if (!(flags & RS_SU_FLAG_PRESERVE_ENV)) {
        unsetenv("LD_PRELOAD");
        unsetenv("LD_LIBRARY_PATH");
        setenv("SHELL", shell, 1);
        if (!getenv("PATH")) {
            setenv("PATH", "/system/bin:/system/xbin:/vendor/bin:/product/bin:/apex/com.android.runtime/bin:/apex/com.android.art/bin", 1);
        }
        if (target_uid == 0) {
            setenv("HOME", "/", 1);
            setenv("USER", "root", 1);
            setenv("LOGNAME", "root", 1);
        } else if (target_uid == 2000) {
            setenv("USER", "shell", 1);
            setenv("LOGNAME", "shell", 1);
        }
    }

    char arg0[RS_SU_MAX_SHELL + 2];
    if (flags & RS_SU_FLAG_LOGIN) {
        const char *base = strrchr(shell, '/');
        base = base ? base + 1 : shell;
        snprintf(arg0, sizeof(arg0), "-%s", base);
    } else {
        snprintf(arg0, sizeof(arg0), "%s", shell);
    }

    char *exec_argv[RS_SU_MAX_ARGS + 4];
    size_t ai = 0;
    exec_argv[ai++] = arg0;
    if (cmd) {
        exec_argv[ai++] = "-c";
        exec_argv[ai++] = (char *)cmd;
    }
    for (uint32_t i = 0; i < extra_argc; i++) {
        exec_argv[ai++] = extra_args[i];
    }
    exec_argv[ai] = NULL;
    execv(shell, exec_argv);
    fprintf(stderr, "su: exec %s failed: %s\n", shell, strerror(errno));
    return 127;
}

int main(int argc, char **argv) {
    const char *sock_name = g_sock_slot;
    bool unconfigured = (strncmp(sock_name, "RS_SU_SOCK_", 11) == 0 &&
                         strncmp(sock_name + 11, "SLOT_", 5) == 0);
    if (unconfigured && (getuid() != 0 || geteuid() != 0)) {
        fprintf(stderr, "su: client not configured\n");
        return 1;
    }

    uint32_t target_uid = 0;
    uint32_t target_gid = 0;
    bool gid_set = false;
    uint32_t supp_gids[RS_SU_MAX_SUPP];
    uint32_t supp_count = 0;
    uint32_t flags = 0;
    const char *shell = "/system/bin/sh";
    const char *cmd = NULL;
    const char *ctx = NULL;
    char *extra_args[RS_SU_MAX_ARGS];
    uint32_t extra_argc = 0;
    bool got_user = false;
    bool end_opts = false;

    for (int i = 1; i < argc; i++) {
        const char *a = argv[i];
        if (!end_opts && strcmp(a, "--") == 0) {
            end_opts = true;
            continue;
        }
        if (!end_opts && strcmp(a, "-") == 0) {
            flags |= RS_SU_FLAG_LOGIN;
            continue;
        }
        if (!end_opts && a[0] == '-' && a[1] != '\0') {
            if (strcmp(a, "-v") == 0 || strcmp(a, "--version") == 0) {
                puts(RS_SU_VER_STR);
                return 0;
            } else if (strcmp(a, "-V") == 0) {
                puts(RS_SU_VER_CODE);
                return 0;
            } else if (strcmp(a, "-h") == 0 || strcmp(a, "--help") == 0) {
                print_usage();
                return 0;
            } else if (strcmp(a, "-l") == 0 || strcmp(a, "--login") == 0) {
                flags |= RS_SU_FLAG_LOGIN;
            } else if (strcmp(a, "-p") == 0 || strcmp(a, "-m") == 0 ||
                       strcmp(a, "--preserve-environment") == 0) {
                flags |= RS_SU_FLAG_PRESERVE_ENV;
            } else if (strcmp(a, "-M") == 0 || strcmp(a, "-mm") == 0 ||
                       strcmp(a, "--mount-master") == 0) {
                flags |= RS_SU_FLAG_MOUNT_MASTER;
            } else if (strcmp(a, "-c") == 0 || strcmp(a, "--command") == 0) {
                if (i + 1 >= argc) {
                    fprintf(stderr, "su: -c requires an argument\n");
                    return 2;
                }
                cmd = argv[++i];
                for (int j = i + 1; j < argc && extra_argc < RS_SU_MAX_ARGS; j++) {
                    extra_args[extra_argc++] = argv[j];
                }
                break;
            } else if (strcmp(a, "-s") == 0 || strcmp(a, "--shell") == 0) {
                if (i + 1 >= argc) {
                    fprintf(stderr, "su: -s requires an argument\n");
                    return 2;
                }
                shell = argv[++i];
            } else if (strcmp(a, "-u") == 0 || strcmp(a, "--user") == 0) {
                if (i + 1 >= argc || !parse_id(argv[++i], &target_uid, true)) {
                    fprintf(stderr, "su: invalid user\n");
                    return 2;
                }
                got_user = true;
            } else if (strcmp(a, "-g") == 0 || strcmp(a, "--group") == 0) {
                if (i + 1 >= argc || !parse_id(argv[++i], &target_gid, false)) {
                    fprintf(stderr, "su: invalid group\n");
                    return 2;
                }
                gid_set = true;
            } else if (strcmp(a, "-G") == 0 || strcmp(a, "--supp-group") == 0) {
                if (i + 1 >= argc) {
                    fprintf(stderr, "su: -G requires an argument\n");
                    return 2;
                }
                char buf[256];
                snprintf(buf, sizeof(buf), "%s", argv[++i]);
                char *save = NULL;
                for (char *tok = strtok_r(buf, ",", &save); tok; tok = strtok_r(NULL, ",", &save)) {
                    uint32_t g = 0;
                    if (parse_id(tok, &g, false) && supp_count < RS_SU_MAX_SUPP) {
                        supp_gids[supp_count++] = g;
                    }
                }
            } else if (strcmp(a, "-Z") == 0 || strcmp(a, "--context") == 0) {
                if (i + 1 < argc) ctx = argv[++i];
            } else if (a[1] != '-' && a[1] != 'c' &&
                       strspn(a + 1, "lpmM") == strlen(a + 1)) {
                for (const char *p = a + 1; *p; p++) {
                    if (*p == 'l') flags |= RS_SU_FLAG_LOGIN;
                    else if (*p == 'p' || *p == 'm') flags |= RS_SU_FLAG_PRESERVE_ENV;
                    else if (*p == 'M') flags |= RS_SU_FLAG_MOUNT_MASTER;
                }
            } else if (strncmp(a, "-c", 2) == 0 && a[2] != '\0') {
                cmd = a + 2;
                for (int j = i + 1; j < argc && extra_argc < RS_SU_MAX_ARGS; j++) {
                    extra_args[extra_argc++] = argv[j];
                }
                break;
            } else {
                fprintf(stderr, "su: unknown option: %s\n", a);
                return 2;
            }
            continue;
        }

        if (!got_user && parse_id(a, &target_uid, true)) {
            got_user = true;
            continue;
        }
        if (extra_argc < RS_SU_MAX_ARGS) {
            extra_args[extra_argc++] = argv[i];
        }
    }

    if (!gid_set) target_gid = target_uid;

    if (unconfigured) {
        return run_local_root_shim(target_uid, target_gid, supp_gids, supp_count,
                                   flags, shell, cmd, ctx, extra_args, extra_argc);
    }

    char cwd[RS_SU_MAX_CWD];
    cwd[0] = '\0';
    if (!getcwd(cwd, sizeof(cwd))) cwd[0] = '\0';

    mode_t cur_umask = umask(0022);
    umask(cur_umask);

    uint32_t envc = 0;
    if (environ) {
        while (environ[envc] && envc < RS_SU_MAX_ENV) envc++;
    }

    struct rs_su_hdr hdr;
    memset(&hdr, 0, sizeof(hdr));
    hdr.magic = RS_SU_MAGIC;
    hdr.version = RS_SU_PROTO_VER;
    hdr.target_uid = target_uid;
    hdr.target_gid = target_gid;
    hdr.supp_count = supp_count;
    hdr.flags = flags;
    hdr.umask_val = (uint32_t)cur_umask;
    hdr.shell_len = (uint32_t)strnlen(shell, RS_SU_MAX_SHELL - 1);
    hdr.cwd_len = (uint32_t)strnlen(cwd, RS_SU_MAX_CWD - 1);
    hdr.cmd_len = cmd ? (uint32_t)strnlen(cmd, RS_SU_MAX_CMD - 1) : 0;
    hdr.argc = extra_argc;
    hdr.envc = envc;
    hdr.ctx_len = (ctx && ctx[0]) ? (uint32_t)strnlen(ctx, RS_SU_MAX_CTX - 1) : 0;

    size_t sock_len = strnlen(sock_name, RS_SU_SLOT_LEN - 1);
    if (sock_len == 0) {
        fprintf(stderr, "su: empty socket name\n");
        return 1;
    }

    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        perror("su: socket");
        return 1;
    }

    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    addr.sun_path[0] = '\0';
    memcpy(addr.sun_path + 1, sock_name, sock_len);
    socklen_t addrlen = (socklen_t)(offsetof(struct sockaddr_un, sun_path) + 1 + sock_len);

    if (connect(fd, (struct sockaddr *)&addr, addrlen) < 0) {
        fprintf(stderr, "su: connect failed: %s (errno=%d)\n", strerror(errno), errno);
        close(fd);
        return 1;
    }

    signal(SIGINT, SIG_IGN);
    signal(SIGQUIT, SIG_IGN);
    signal(SIGPIPE, SIG_IGN);

    int o0 = -1, o1 = -1, o2 = -1;
    int fds[3];
    fds[0] = ensure_valid_fd(0, &o0);
    fds[1] = ensure_valid_fd(1, &o1);
    fds[2] = ensure_valid_fd(2, &o2);
    if (fds[0] < 0 || fds[1] < 0 || fds[2] < 0) {
        fprintf(stderr, "su: failed preparing stdio fds\n");
        close(fd);
        return 1;
    }

    struct iovec iov = { .iov_base = &hdr, .iov_len = sizeof(hdr) };
    union {
        char buf[CMSG_SPACE(sizeof(fds))];
        struct cmsghdr align;
    } cmsg_buf;
    memset(&cmsg_buf, 0, sizeof(cmsg_buf));

    struct msghdr msg;
    memset(&msg, 0, sizeof(msg));
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cmsg_buf.buf;
    msg.msg_controllen = sizeof(cmsg_buf.buf);

    struct cmsghdr *cm = CMSG_FIRSTHDR(&msg);
    cm->cmsg_level = SOL_SOCKET;
    cm->cmsg_type = SCM_RIGHTS;
    cm->cmsg_len = CMSG_LEN(sizeof(fds));
    memcpy(CMSG_DATA(cm), fds, sizeof(fds));

    ssize_t sent;
    do {
        sent = sendmsg(fd, &msg, MSG_NOSIGNAL);
    } while (sent < 0 && errno == EINTR);

    if (o0 >= 0) close(o0);
    if (o1 >= 0) close(o1);
    if (o2 >= 0) close(o2);

    if (sent != (ssize_t)sizeof(hdr)) {
        fprintf(stderr, "su: sendmsg failed: sent=%zd %s (errno=%d)\n", sent, strerror(errno), errno);
        close(fd);
        return 1;
    }

    if (supp_count > 0 && write_all(fd, supp_gids, supp_count * sizeof(uint32_t)) < 0) goto fail;
    if (hdr.shell_len > 0 && write_all(fd, shell, hdr.shell_len) < 0) goto fail;
    if (hdr.cwd_len > 0 && write_all(fd, cwd, hdr.cwd_len) < 0) goto fail;
    if (hdr.cmd_len > 0 && write_all(fd, cmd, hdr.cmd_len) < 0) goto fail;
    if (hdr.ctx_len > 0 && write_all(fd, ctx, hdr.ctx_len) < 0) goto fail;
    for (uint32_t i = 0; i < extra_argc; i++) {
        if (!write_lp_str(fd, extra_args[i])) goto fail;
    }
    for (uint32_t i = 0; i < envc; i++) {
        if (!write_lp_str(fd, environ[i])) goto fail;
    }

    uint32_t exit_code = 1;
    if (read_all(fd, &exit_code, sizeof(exit_code)) != (ssize_t)sizeof(exit_code)) {
        close(fd);
        return 1;
    }
    close(fd);
    return (int)(exit_code & 0xffU);

fail:
    fprintf(stderr, "su: protocol error\n");
    close(fd);
    return 1;
}
