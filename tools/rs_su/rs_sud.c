#define _GNU_SOURCE
#include "rs_proto.h"

#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <poll.h>
#include <sched.h>
#include <signal.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <termios.h>
#include <unistd.h>

#define MAX_ALLOW_UIDS 512

static char g_allow_path[512] = "";
static char g_bin_dir[512] = "";
static uid_t g_allow_uids[MAX_ALLOW_UIDS];
static size_t g_allow_count = 0;
static struct timespec g_allow_mtime = {0, 0};
static ino_t g_allow_ino = 0;
static off_t g_allow_size = -1;
static volatile sig_atomic_t g_stop = 0;
static volatile sig_atomic_t g_reap = 0;
static int g_worker_chld_pipe[2] = { -1, -1 };

static void on_term(int sig) { (void)sig; g_stop = 1; }
static void on_chld(int sig) { (void)sig; g_reap = 1; }
static void on_worker_chld(int sig) {
    int saved = errno;
    char b = 1;
    if (g_worker_chld_pipe[1] >= 0) {
        ssize_t r = write(g_worker_chld_pipe[1], &b, 1);
        (void)r;
    }
    errno = saved;
    (void)sig;
}

static void reload_allow_list(void) {
    struct stat st;
    if (stat(g_allow_path, &st) != 0) {
        g_allow_count = 0;
        g_allow_ino = 0;
        g_allow_size = -1;
        return;
    }
    if (st.st_ino == g_allow_ino &&
        st.st_size == g_allow_size &&
        st.st_mtim.tv_sec == g_allow_mtime.tv_sec &&
        st.st_mtim.tv_nsec == g_allow_mtime.tv_nsec) {
        return;
    }

    FILE *fp = fopen(g_allow_path, "re");
    if (!fp) {
        g_allow_count = 0;
        return;
    }
    size_t count = 0;
    char line[128];
    while (fgets(line, sizeof(line), fp) && count < MAX_ALLOW_UIDS) {
        char *p = line;
        while (*p == ' ' || *p == '\t') p++;
        if (*p == '\0' || *p == '\n' || *p == '#') continue;
        char *end = NULL;
        unsigned long v = strtoul(p, &end, 10);
        if (end != p && v > 0 && v <= 0x7fffffffUL) {
            g_allow_uids[count++] = (uid_t)v;
        }
    }
    fclose(fp);
    g_allow_count = count;
    g_allow_ino = st.st_ino;
    g_allow_size = st.st_size;
    g_allow_mtime = st.st_mtim;
}

static bool is_uid_allowed(uid_t uid) {
    if (uid == 0) return true;
    reload_allow_list();
    for (size_t i = 0; i < g_allow_count; i++) {
        if (g_allow_uids[i] == uid) return true;
    }
    return false;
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

static bool write_fd_all(int fd, const uint8_t *buf, size_t len) {
    size_t off = 0;
    while (off < len) {
        ssize_t n = write(fd, buf + off, len - off);
        if (n < 0) {
            if (errno == EINTR) continue;
            return false;
        }
        if (n == 0) return false;
        off += (size_t)n;
    }
    return true;
}

static char *read_lp_str(int fd, size_t max_len) {
    uint32_t len = 0;
    if (read_all(fd, &len, sizeof(len)) != (ssize_t)sizeof(len)) return NULL;
    if (len > max_len) return NULL;
    char *s = (char *)malloc(len + 1);
    if (!s) return NULL;
    if (len > 0 && read_all(fd, s, len) != (ssize_t)len) {
        free(s);
        return NULL;
    }
    s[len] = '\0';
    return s;
}

static char *read_fixed_str(int fd, uint32_t len, size_t max_len) {
    if (len > max_len) return NULL;
    char *s = (char *)malloc((size_t)len + 1);
    if (!s) return NULL;
    if (len > 0 && read_all(fd, s, len) != (ssize_t)len) {
        free(s);
        return NULL;
    }
    s[len] = '\0';
    return s;
}

extern char **environ;

static char *find_self_env_entry(const char *prefix) {
    size_t plen = strlen(prefix);
    if (!environ) return NULL;
    for (size_t i = 0; environ[i]; i++) {
        if (strncmp(environ[i], prefix, plen) == 0) return environ[i];
    }
    return NULL;
}

static bool is_kept_env_key(const char *entry) {
    static const char *const keys[] = {
        "TERM=", "LANG=", "LC_ALL=", "TZ=",
        "ANDROID_DATA=", "ANDROID_ROOT=",
        "ANDROID_RUNTIME_ROOT=", "ANDROID_ART_ROOT=",
        "ANDROID_TZDATA_ROOT=", "ANDROID_I18N_ROOT=",
        "ANDROID_ASSETS=", "ANDROID_STORAGE=",
        "EXTERNAL_STORAGE=", "DOWNLOAD_CACHE=", "ASEC_MOUNTPOINT=",
        "BOOTCLASSPATH=", "DEX2OATBOOTCLASSPATH=",
        "SYSTEMSERVERCLASSPATH=", "STANDALONE_SYSTEMSERVER_JARS=",
        NULL
    };
    for (int i = 0; keys[i]; i++) {
        if (strncmp(entry, keys[i], strlen(keys[i])) == 0) return true;
    }
    return false;
}

static int alloc_pty_pair(int *ptm_out, char *pts_path, size_t pts_sz,
                          uid_t owner_uid, gid_t owner_gid) {
    int ptm = open("/dev/ptmx", O_RDWR | O_NOCTTY | O_CLOEXEC);
    if (ptm < 0) return -1;
    int unlock = 0;
    if (ioctl(ptm, TIOCSPTLCK, &unlock) != 0) {
        close(ptm);
        return -1;
    }
    unsigned int ptn = 0;
    if (ioctl(ptm, TIOCGPTN, &ptn) != 0) {
        close(ptm);
        return -1;
    }
    snprintf(pts_path, pts_sz, "/dev/pts/%u", ptn);
    if (owner_uid != 0) {
        (void)chown(pts_path, owner_uid, owner_gid);
        (void)chmod(pts_path, 0600);
    }
    *ptm_out = ptm;
    return 0;
}

static void drain_chld_pipe(void) {
    if (g_worker_chld_pipe[0] < 0) return;
    char buf[64];
    while (read(g_worker_chld_pipe[0], buf, sizeof(buf)) > 0) {}
}

static bool terminate_child(pid_t pid, bool use_pgrp, int *status) {
    pid_t target = use_pgrp ? -pid : pid;
    (void)kill(target, SIGTERM);
    for (int i = 0; i < 20; i++) {
        pid_t wp = waitpid(pid, status, WNOHANG);
        if (wp == pid) return true;
        if (wp < 0 && errno != EINTR) return false;
        if (g_worker_chld_pipe[0] >= 0) {
            struct pollfd pfd = { .fd = g_worker_chld_pipe[0], .events = POLLIN, .revents = 0 };
            int pr = poll(&pfd, 1, 50);
            if (pr > 0) drain_chld_pipe();
        } else {
            usleep(50000);
        }
    }
    (void)kill(target, SIGKILL);
    while (waitpid(pid, status, 0) < 0 && errno == EINTR) {}
    return true;
}

static bool wait_child_or_disconnect(pid_t pid, int conn_fd, bool use_pgrp, int *status) {
    if (g_worker_chld_pipe[0] < 0) {
        while (waitpid(pid, status, 0) < 0 && errno == EINTR) {}
        return true;
    }
    for (;;) {
        pid_t wp = waitpid(pid, status, WNOHANG);
        if (wp == pid) return true;
        if (wp < 0 && errno != EINTR) return false;

        struct pollfd pfds[2];
        pfds[0].fd = conn_fd;
        pfds[0].events = POLLRDHUP;
        pfds[0].revents = 0;
        pfds[1].fd = g_worker_chld_pipe[0];
        pfds[1].events = POLLIN;
        pfds[1].revents = 0;

        int pr = poll(pfds, 2, -1);
        if (pr < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (pfds[1].revents & POLLIN) {
            drain_chld_pipe();
            continue;
        }
        if (pfds[0].revents & (POLLRDHUP | POLLHUP | POLLERR | POLLNVAL)) {
            return terminate_child(pid, use_pgrp, status);
        }
    }
    return false;
}

static void relay_pty(int ptm, int caller_in, int caller_out, int conn_fd, bool *conn_dead) {
    struct winsize last_ws;
    memset(&last_ws, 0, sizeof(last_ws));
    if (conn_dead) *conn_dead = false;
    if (ioctl(caller_in, TIOCGWINSZ, &last_ws) == 0) {
        (void)ioctl(ptm, TIOCSWINSZ, &last_ws);
    }

    struct pollfd pfds[3];
    bool in_open = true;
    uint8_t buf[4096];

    for (;;) {
        pfds[0].fd = ptm;
        pfds[0].events = POLLIN;
        pfds[0].revents = 0;
        pfds[1].fd = in_open ? caller_in : -1;
        pfds[1].events = POLLIN;
        pfds[1].revents = 0;
        pfds[2].fd = conn_fd;
        pfds[2].events = POLLRDHUP;
        pfds[2].revents = 0;

        int pr = poll(pfds, 3, 400);
        if (pr < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (pfds[2].revents & (POLLRDHUP | POLLHUP | POLLERR | POLLNVAL)) {
            if (conn_dead) *conn_dead = true;
            break;
        }

        struct winsize cur_ws;
        if (ioctl(caller_in, TIOCGWINSZ, &cur_ws) == 0 &&
            (cur_ws.ws_row != last_ws.ws_row || cur_ws.ws_col != last_ws.ws_col)) {
            last_ws = cur_ws;
            (void)ioctl(ptm, TIOCSWINSZ, &cur_ws);
        }

        if (pfds[0].revents & POLLIN) {
            ssize_t n = read(ptm, buf, sizeof(buf));
            if (n > 0) {
                (void)write_fd_all(caller_out, buf, (size_t)n);
            } else if (n == 0 || (n < 0 && errno != EINTR && errno != EAGAIN)) {
                break;
            }
        } else if (pfds[0].revents & (POLLHUP | POLLERR | POLLNVAL)) {
            break;
        }

        if (in_open && (pfds[1].revents & POLLIN)) {
            ssize_t n = read(caller_in, buf, sizeof(buf));
            if (n > 0) {
                (void)write_fd_all(ptm, buf, (size_t)n);
            } else if (n == 0 || (n < 0 && errno != EINTR && errno != EAGAIN)) {
                in_open = false;
            }
        } else if (in_open && (pfds[1].revents & (POLLHUP | POLLERR | POLLNVAL))) {
            in_open = false;
        }
    }
}

static void handle_client(int conn_fd) {
    struct ucred cred;
    socklen_t clen = sizeof(cred);
    if (getsockopt(conn_fd, SOL_SOCKET, SO_PEERCRED, &cred, &clen) != 0) {
        close(conn_fd);
        _exit(1);
    }

    struct rs_su_hdr hdr;
    struct iovec iov = { .iov_base = &hdr, .iov_len = sizeof(hdr) };
    union {
        char buf[CMSG_SPACE(sizeof(int) * 3)];
        struct cmsghdr align;
    } cmsg_buf;
    memset(&cmsg_buf, 0, sizeof(cmsg_buf));

    struct msghdr msg;
    memset(&msg, 0, sizeof(msg));
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cmsg_buf.buf;
    msg.msg_controllen = sizeof(cmsg_buf.buf);

    ssize_t rn;
    do {
        rn = recvmsg(conn_fd, &msg, MSG_CMSG_CLOEXEC);
    } while (rn < 0 && errno == EINTR);

    int fds[3] = { -1, -1, -1 };
    struct cmsghdr *cm = CMSG_FIRSTHDR(&msg);
    if (cm && cm->cmsg_level == SOL_SOCKET && cm->cmsg_type == SCM_RIGHTS &&
        cm->cmsg_len >= CMSG_LEN(sizeof(int) * 3)) {
        memcpy(fds, CMSG_DATA(cm), sizeof(fds));
    }

    if (rn != (ssize_t)sizeof(hdr) || hdr.magic != RS_SU_MAGIC ||
        hdr.version != RS_SU_PROTO_VER || fds[0] < 0 || fds[1] < 0 || fds[2] < 0 ||
        hdr.supp_count > RS_SU_MAX_SUPP || hdr.argc > RS_SU_MAX_ARGS ||
        hdr.envc > RS_SU_MAX_ENV) {
        for (int i = 0; i < 3; i++) if (fds[i] >= 0) close(fds[i]);
        close(conn_fd);
        _exit(1);
    }

    if (!is_uid_allowed(cred.uid)) {
        const char *deny = "Permission denied\n";
        ssize_t ignored = write(fds[2], deny, strlen(deny));
        (void)ignored;
        uint32_t rc = 1;
        (void)write_all(conn_fd, &rc, sizeof(rc));
        for (int i = 0; i < 3; i++) close(fds[i]);
        close(conn_fd);
        _exit(0);
    }

    uint32_t supp_gids[RS_SU_MAX_SUPP];
    if (hdr.supp_count > 0 &&
        read_all(conn_fd, supp_gids, hdr.supp_count * sizeof(uint32_t)) < 0) {
        _exit(1);
    }

    char *shell = read_fixed_str(conn_fd, hdr.shell_len, RS_SU_MAX_SHELL);
    char *cwd = read_fixed_str(conn_fd, hdr.cwd_len, RS_SU_MAX_CWD);
    char *cmd = read_fixed_str(conn_fd, hdr.cmd_len, RS_SU_MAX_CMD);
    char *ctx = read_fixed_str(conn_fd, hdr.ctx_len, RS_SU_MAX_CTX);
    if (!shell || !cwd || !cmd || !ctx) _exit(1);
    if (!shell[0]) {
        free(shell);
        shell = strdup("/system/bin/sh");
    }

    char *extra_args[RS_SU_MAX_ARGS];
    for (uint32_t i = 0; i < hdr.argc; i++) {
        extra_args[i] = read_lp_str(conn_fd, RS_SU_MAX_ITEM);
        if (!extra_args[i]) _exit(1);
    }

    char *in_env[RS_SU_MAX_ENV];
    for (uint32_t i = 0; i < hdr.envc; i++) {
        in_env[i] = read_lp_str(conn_fd, RS_SU_MAX_ITEM);
        if (!in_env[i]) _exit(1);
    }

    int ptm = -1;
    char pts_path[64];
    pts_path[0] = '\0';
    bool use_pty = (hdr.cmd_len == 0 && hdr.argc == 0 && isatty(fds[0]) && isatty(fds[1]));
    if (use_pty) {
        uid_t pty_uid = cred.uid;
        gid_t pty_gid = cred.gid;
        struct stat tty_st;
        if (fstat(fds[0], &tty_st) == 0 && tty_st.st_uid != 0) {
            pty_uid = tty_st.st_uid;
            pty_gid = tty_st.st_gid;
        }
        if (alloc_pty_pair(&ptm, pts_path, sizeof(pts_path), pty_uid, pty_gid) != 0) {
            use_pty = false;
            ptm = -1;
        }
    }

    struct termios orig_tio;
    bool restore_tio = false;
    if (use_pty && tcgetattr(fds[0], &orig_tio) == 0) {
        struct termios raw_tio = orig_tio;
        cfmakeraw(&raw_tio);
        if (tcsetattr(fds[0], TCSANOW, &raw_tio) == 0) {
            restore_tio = true;
        }
    }

    bool use_pgrp = (!use_pty && !isatty(fds[0]) && !isatty(fds[1]));
    if (pipe2(g_worker_chld_pipe, O_CLOEXEC | O_NONBLOCK) != 0) {
        g_worker_chld_pipe[0] = -1;
        g_worker_chld_pipe[1] = -1;
    }
    struct sigaction chld_sa;
    memset(&chld_sa, 0, sizeof(chld_sa));
    chld_sa.sa_handler = (g_worker_chld_pipe[0] >= 0) ? on_worker_chld : SIG_DFL;
    chld_sa.sa_flags = SA_NOCLDSTOP;
    sigaction(SIGCHLD, &chld_sa, NULL);

    pid_t pid = fork();
    if (pid < 0) {
        if (restore_tio) (void)tcsetattr(fds[0], TCSANOW, &orig_tio);
        if (ptm >= 0) close(ptm);
        uint32_t rc = 127;
        (void)write_all(conn_fd, &rc, sizeof(rc));
        _exit(1);
    }

    if (pid == 0) {
        signal(SIGINT, SIG_DFL);
        signal(SIGQUIT, SIG_DFL);
        signal(SIGTERM, SIG_DFL);
        signal(SIGPIPE, SIG_DFL);
        signal(SIGCHLD, SIG_DFL);
        if (g_worker_chld_pipe[0] >= 0) { close(g_worker_chld_pipe[0]); g_worker_chld_pipe[0] = -1; }
        if (g_worker_chld_pipe[1] >= 0) { close(g_worker_chld_pipe[1]); g_worker_chld_pipe[1] = -1; }
        if (use_pgrp) (void)setpgid(0, 0);

        if (hdr.flags & RS_SU_FLAG_MOUNT_MASTER) {
            int nsfd = open("/proc/1/ns/mnt", O_RDONLY | O_CLOEXEC);
            if (nsfd >= 0) {
                (void)setns(nsfd, CLONE_NEWNS);
                close(nsfd);
            }
        }

        if (use_pty) {
            close(ptm);
            for (int i = 0; i < 3; i++) close(fds[i]);
            setsid();
            int pts_fd = open(pts_path, O_RDWR);
            if (pts_fd < 0) _exit(126);
            (void)ioctl(pts_fd, TIOCSCTTY, 0);
            dup2(pts_fd, 0);
            dup2(pts_fd, 1);
            dup2(pts_fd, 2);
            if (pts_fd > 2) close(pts_fd);
        } else {
            int src0 = fds[0], src1 = fds[1], src2 = fds[2];
            dup2(src0, 0);
            dup2(src1, 1);
            dup2(src2, 2);
            if (src0 > 2) close(src0);
            if (src1 > 2 && src1 != src0) close(src1);
            if (src2 > 2 && src2 != src0 && src2 != src1) close(src2);
        }
        close(conn_fd);

        umask((mode_t)(hdr.umask_val & 0777U));
        if (cwd[0]) (void)chdir(cwd);

        if (ctx[0]) {
            int efd = open("/proc/self/attr/exec", O_WRONLY | O_CLOEXEC);
            if (efd >= 0) {
                ssize_t wr = write(efd, ctx, strlen(ctx));
                (void)wr;
                close(efd);
            }
        }

        if (hdr.supp_count > 0) {
            gid_t gs[RS_SU_MAX_SUPP];
            for (uint32_t i = 0; i < hdr.supp_count; i++) gs[i] = (gid_t)supp_gids[i];
            (void)setgroups(hdr.supp_count, gs);
        } else {
            (void)setgroups(0, NULL);
        }
        (void)setgid((gid_t)hdr.target_gid);
        (void)setuid((uid_t)hdr.target_uid);

        char arg0[RS_SU_MAX_SHELL + 2];
        if (hdr.flags & RS_SU_FLAG_LOGIN) {
            const char *base = strrchr(shell, '/');
            base = base ? base + 1 : shell;
            snprintf(arg0, sizeof(arg0), "-%s", base);
        } else {
            snprintf(arg0, sizeof(arg0), "%s", shell);
        }

        char *exec_argv[RS_SU_MAX_ARGS + 4];
        size_t ai = 0;
        exec_argv[ai++] = arg0;
        if (hdr.cmd_len > 0) {
            exec_argv[ai++] = "-c";
            exec_argv[ai++] = cmd;
        }
        for (uint32_t i = 0; i < hdr.argc; i++) {
            exec_argv[ai++] = extra_args[i];
        }
        exec_argv[ai] = NULL;

        char *exec_env[RS_SU_MAX_ENV + 16];
        size_t ei = 0;
        const char *orig_path = NULL;
        if (hdr.flags & RS_SU_FLAG_PRESERVE_ENV) {
            for (uint32_t i = 0; i < hdr.envc && ei < RS_SU_MAX_ENV; i++) {
                if (strncmp(in_env[i], "LD_PRELOAD=", 11) == 0 ||
                    strncmp(in_env[i], "LD_LIBRARY_PATH=", 16) == 0) {
                    continue;
                }
                if (strncmp(in_env[i], "PATH=", 5) == 0) {
                    orig_path = in_env[i] + 5;
                    continue;
                }
                exec_env[ei++] = in_env[i];
            }
        } else {
            for (uint32_t i = 0; i < hdr.envc && ei < RS_SU_MAX_ENV; i++) {
                if (is_kept_env_key(in_env[i])) {
                    exec_env[ei++] = in_env[i];
                }
            }
            if (hdr.target_uid == 0) {
                exec_env[ei++] = "HOME=/";
                exec_env[ei++] = "USER=root";
                exec_env[ei++] = "LOGNAME=root";
            }
        }
        static const char *const fallback_keys[] = {
            "BOOTCLASSPATH=",
            "DEX2OATBOOTCLASSPATH=",
            "SYSTEMSERVERCLASSPATH=",
            "STANDALONE_SYSTEMSERVER_JARS=",
            NULL
        };
        for (int k = 0; k < 4; k++) {
            size_t plen = strlen(fallback_keys[k]);
            bool present = false;
            for (size_t i = 0; i < ei; i++) {
                if (strncmp(exec_env[i], fallback_keys[k], plen) == 0) {
                    present = true;
                    break;
                }
            }
            if (!present) {
                char *e = find_self_env_entry(fallback_keys[k]);
                if (e) exec_env[ei++] = e;
            }
        }
        char shell_env[RS_SU_MAX_SHELL + 8];
        snprintf(shell_env, sizeof(shell_env), "SHELL=%s", shell);
        exec_env[ei++] = shell_env;
        char path_env[1024];
        if (orig_path && orig_path[0]) {
            if (g_bin_dir[0] && hdr.target_uid == 0 && !strstr(orig_path, g_bin_dir)) {
                snprintf(path_env, sizeof(path_env), "PATH=%s:%s", orig_path, g_bin_dir);
            } else {
                snprintf(path_env, sizeof(path_env), "PATH=%s", orig_path);
            }
        } else if (g_bin_dir[0] && hdr.target_uid == 0) {
            snprintf(path_env, sizeof(path_env),
                     "PATH=%s:/system/bin:/system/xbin:/vendor/bin:/product/bin:/apex/com.android.runtime/bin:/apex/com.android.art/bin",
                     g_bin_dir);
        } else {
            snprintf(path_env, sizeof(path_env),
                     "PATH=/system/bin:/system/xbin:/vendor/bin:/product/bin:/apex/com.android.runtime/bin:/apex/com.android.art/bin");
        }
        exec_env[ei++] = path_env;
        exec_env[ei] = NULL;

        execve(shell, exec_argv, exec_env);
        _exit(127);
    }

    if (use_pgrp) (void)setpgid(pid, pid);

    int status = 0;
    bool reaped = false;
    bool conn_dead = false;
    if (use_pty) {
        relay_pty(ptm, fds[0], fds[1], conn_fd, &conn_dead);
        close(ptm);
        if (restore_tio) (void)tcsetattr(fds[0], TCSANOW, &orig_tio);
        for (int i = 0; i < 3; i++) close(fds[i]);
        if (conn_dead) {
            reaped = terminate_child(pid, false, &status);
        }
    } else {
        for (int i = 0; i < 3; i++) close(fds[i]);
        reaped = wait_child_or_disconnect(pid, conn_fd, use_pgrp, &status);
    }

    if (!reaped) {
        while (waitpid(pid, &status, 0) < 0 && errno == EINTR) {}
    }
    if (g_worker_chld_pipe[0] >= 0) { close(g_worker_chld_pipe[0]); g_worker_chld_pipe[0] = -1; }
    if (g_worker_chld_pipe[1] >= 0) { close(g_worker_chld_pipe[1]); g_worker_chld_pipe[1] = -1; }
    uint32_t rc = 1;
    if (WIFEXITED(status)) rc = (uint32_t)WEXITSTATUS(status);
    else if (WIFSIGNALED(status)) rc = (uint32_t)(128 + WTERMSIG(status));

    (void)write_all(conn_fd, &rc, sizeof(rc));
    close(conn_fd);
    _exit(0);
}

static int patch_client(const char *src_path, const char *dst_path, const char *sock_name) {
    char needle[33];
    memcpy(needle, "RS_SU_SOCK_", 11);
    memcpy(needle + 11, "SLOT_0000000000000000", 21);
    needle[32] = '\0';

    size_t slen = strlen(sock_name);
    if (slen == 0 || slen >= RS_SU_SLOT_LEN) {
        fprintf(stderr, "rs_sud: invalid sock name len\n");
        return 1;
    }

    int sfd = open(src_path, O_RDONLY | O_CLOEXEC);
    if (sfd < 0) { perror("open src"); return 1; }
    struct stat st;
    if (fstat(sfd, &st) != 0 || st.st_size <= 0 || st.st_size > 16 * 1024 * 1024) {
        close(sfd);
        return 1;
    }
    size_t fsz = (size_t)st.st_size;
    uint8_t *buf = (uint8_t *)malloc(fsz);
    if (!buf) { close(sfd); return 1; }

    size_t off = 0;
    while (off < fsz) {
        ssize_t n = read(sfd, buf + off, fsz - off);
        if (n <= 0) { free(buf); close(sfd); return 1; }
        off += (size_t)n;
    }
    close(sfd);

    size_t found_pos = 0;
    int found_cnt = 0;
    for (size_t i = 0; i + 32 <= fsz; i++) {
        if (memcmp(buf + i, needle, 32) == 0) {
            found_pos = i;
            found_cnt++;
        }
    }
    if (found_cnt != 1) {
        fprintf(stderr, "rs_sud: slot count=%d (expected 1)\n", found_cnt);
        free(buf);
        return 1;
    }

    memset(buf + found_pos, 0, RS_SU_SLOT_LEN);
    memcpy(buf + found_pos, sock_name, slen);

    char tmp_path[1024];
    snprintf(tmp_path, sizeof(tmp_path), "%s.rs_new", dst_path);
    int dfd = open(tmp_path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0755);
    if (dfd < 0) { perror("open dst"); free(buf); return 1; }

    off = 0;
    while (off < fsz) {
        ssize_t n = write(dfd, buf + off, fsz - off);
        if (n <= 0) { close(dfd); unlink(tmp_path); free(buf); return 1; }
        off += (size_t)n;
    }
    free(buf);
    if (fchmod(dfd, 0755) != 0 || close(dfd) != 0) {
        unlink(tmp_path);
        return 1;
    }
    if (rename(tmp_path, dst_path) != 0) {
        unlink(tmp_path);
        perror("rename");
        return 1;
    }
    return 0;
}

static int run_pty_standalone(int argc, char **argv) {
    bool mount_master = false;
    unsigned short cols = 80, rows = 24;
    const char *shell = "/system/bin/sh";
    const char *bin_dir = "";

    for (int i = 2; i < argc; i++) {
        if (strcmp(argv[i], "--mount-master") == 0) {
            mount_master = true;
        } else if (strcmp(argv[i], "--cols") == 0 && i + 1 < argc) {
            long v = strtol(argv[++i], NULL, 10);
            if (v >= 20 && v <= 400) cols = (unsigned short)v;
        } else if (strcmp(argv[i], "--rows") == 0 && i + 1 < argc) {
            long v = strtol(argv[++i], NULL, 10);
            if (v >= 6 && v <= 200) rows = (unsigned short)v;
        } else if (strcmp(argv[i], "--shell") == 0 && i + 1 < argc) {
            shell = argv[++i];
        } else if (strcmp(argv[i], "--bin-dir") == 0 && i + 1 < argc) {
            bin_dir = argv[++i];
        }
    }

    int ptm = -1;
    char pts_path[64];
    pts_path[0] = '\0';
    if (alloc_pty_pair(&ptm, pts_path, sizeof(pts_path), 0, 0) != 0) {
        perror("rs_sud --pty: alloc_pty_pair");
        return 1;
    }

    struct winsize ws;
    memset(&ws, 0, sizeof(ws));
    ws.ws_row = rows;
    ws.ws_col = cols;
    (void)ioctl(ptm, TIOCSWINSZ, &ws);

    if (pipe2(g_worker_chld_pipe, O_CLOEXEC | O_NONBLOCK) != 0) {
        g_worker_chld_pipe[0] = -1;
        g_worker_chld_pipe[1] = -1;
    }
    signal(SIGPIPE, SIG_IGN);
    struct sigaction chld_sa;
    memset(&chld_sa, 0, sizeof(chld_sa));
    chld_sa.sa_handler = (g_worker_chld_pipe[0] >= 0) ? on_worker_chld : SIG_DFL;
    chld_sa.sa_flags = SA_NOCLDSTOP;
    sigaction(SIGCHLD, &chld_sa, NULL);

    pid_t pid = fork();
    if (pid < 0) {
        perror("rs_sud --pty: fork");
        close(ptm);
        return 1;
    }

    if (pid == 0) {
        signal(SIGINT, SIG_DFL);
        signal(SIGQUIT, SIG_DFL);
        signal(SIGTERM, SIG_DFL);
        signal(SIGPIPE, SIG_DFL);
        signal(SIGCHLD, SIG_DFL);
        if (g_worker_chld_pipe[0] >= 0) { close(g_worker_chld_pipe[0]); g_worker_chld_pipe[0] = -1; }
        if (g_worker_chld_pipe[1] >= 0) { close(g_worker_chld_pipe[1]); g_worker_chld_pipe[1] = -1; }
        close(ptm);

        if (mount_master) {
            int nsfd = open("/proc/1/ns/mnt", O_RDONLY | O_CLOEXEC);
            if (nsfd >= 0) {
                (void)setns(nsfd, CLONE_NEWNS);
                close(nsfd);
            }
        }

        setsid();
        int pts_fd = open(pts_path, O_RDWR);
        if (pts_fd < 0) _exit(126);
        (void)ioctl(pts_fd, TIOCSCTTY, 0);
        dup2(pts_fd, 0);
        dup2(pts_fd, 1);
        dup2(pts_fd, 2);
        if (pts_fd > 2) close(pts_fd);

        (void)chdir("/");
        umask(0022);

        char arg0[RS_SU_MAX_SHELL + 2];
        const char *base = strrchr(shell, '/');
        base = base ? base + 1 : shell;
        snprintf(arg0, sizeof(arg0), "-%s", base);
        char *exec_argv[] = { arg0, NULL };

        char *exec_env[RS_SU_MAX_ENV + 16];
        size_t ei = 0;
        if (environ) {
            for (size_t i = 0; environ[i] && ei < RS_SU_MAX_ENV; i++) {
                if (strncmp(environ[i], "TERM=", 5) == 0 ||
                    strncmp(environ[i], "HOME=", 5) == 0 ||
                    strncmp(environ[i], "USER=", 5) == 0 ||
                    strncmp(environ[i], "LOGNAME=", 8) == 0 ||
                    strncmp(environ[i], "PATH=", 5) == 0 ||
                    strncmp(environ[i], "SHELL=", 6) == 0 ||
                    strncmp(environ[i], "LD_PRELOAD=", 11) == 0 ||
                    strncmp(environ[i], "LD_LIBRARY_PATH=", 16) == 0) {
                    continue;
                }
                if (is_kept_env_key(environ[i])) {
                    exec_env[ei++] = environ[i];
                }
            }
        }
        exec_env[ei++] = "TERM=xterm-256color";
        exec_env[ei++] = "COLORTERM=truecolor";
        exec_env[ei++] = "HOME=/";
        exec_env[ei++] = "USER=root";
        exec_env[ei++] = "LOGNAME=root";

        char shell_env[RS_SU_MAX_SHELL + 8];
        snprintf(shell_env, sizeof(shell_env), "SHELL=%s", shell);
        exec_env[ei++] = shell_env;

        char path_env[1024];
        if (bin_dir[0]) {
            snprintf(path_env, sizeof(path_env),
                     "PATH=%s:/system/bin:/system/xbin:/vendor/bin:/product/bin:/apex/com.android.runtime/bin:/apex/com.android.art/bin",
                     bin_dir);
        } else {
            snprintf(path_env, sizeof(path_env),
                     "PATH=/system/bin:/system/xbin:/vendor/bin:/product/bin:/apex/com.android.runtime/bin:/apex/com.android.art/bin");
        }
        exec_env[ei++] = path_env;
        exec_env[ei] = NULL;

        execve(shell, exec_argv, exec_env);
        _exit(127);
    }

    static const char rsz_pfx[] = "\x1b]777;resize;";
    const size_t rsz_pfx_len = sizeof(rsz_pfx) - 1;
    char ctrl_buf[48];
    size_t ctrl_len = 0;

    bool in_open = true;
    bool ptm_open = true;
    int status = 0;
    bool reaped = false;
    uint8_t buf[4096];

    while (ptm_open) {
        pid_t wp = waitpid(pid, &status, WNOHANG);
        if (wp == pid) {
            reaped = true;
        }

        struct pollfd pfds[3];
        pfds[0].fd = ptm;
        pfds[0].events = POLLIN;
        pfds[0].revents = 0;
        pfds[1].fd = in_open ? STDIN_FILENO : -1;
        pfds[1].events = POLLIN;
        pfds[1].revents = 0;
        pfds[2].fd = g_worker_chld_pipe[0];
        pfds[2].events = POLLIN;
        pfds[2].revents = 0;

        int timeout_ms = (ctrl_len > 0) ? 15 : (reaped ? 20 : -1);
        int pr = poll(pfds, 3, timeout_ms);
        if (pr < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (pr == 0) {
            if (ctrl_len > 0) {
                (void)write_fd_all(ptm, (const uint8_t *)ctrl_buf, ctrl_len);
                ctrl_len = 0;
            }
            if (reaped) break;
            continue;
        }
        if (pfds[2].revents & POLLIN) {
            drain_chld_pipe();
            if (waitpid(pid, &status, WNOHANG) == pid) reaped = true;
        }
        if (pfds[0].revents & POLLIN) {
            ssize_t n = read(ptm, buf, sizeof(buf));
            if (n > 0) {
                (void)write_fd_all(STDOUT_FILENO, buf, (size_t)n);
            } else if (n == 0 || (n < 0 && errno != EINTR && errno != EAGAIN)) {
                ptm_open = false;
            }
        } else if (pfds[0].revents & (POLLHUP | POLLERR | POLLNVAL)) {
            ptm_open = false;
        }

        if (in_open && (pfds[1].revents & POLLIN)) {
            ssize_t n = read(STDIN_FILENO, buf, sizeof(buf));
            if (n > 0) {
                size_t pass_start = 0;
                for (size_t i = 0; i < (size_t)n; i++) {
                    uint8_t ch = buf[i];
                    if (ctrl_len > 0) {
                        ctrl_buf[ctrl_len++] = (char)ch;
                        if (ctrl_len <= rsz_pfx_len) {
                            if (memcmp(ctrl_buf, rsz_pfx, ctrl_len) != 0) {
                                (void)write_fd_all(ptm, (const uint8_t *)ctrl_buf, ctrl_len);
                                ctrl_len = 0;
                            }
                        } else if (ch == '\x07') {
                            ctrl_buf[ctrl_len - 1] = '\0';
                            int rr = 0, cc = 0;
                            if (sscanf(ctrl_buf + rsz_pfx_len, "%d;%d", &rr, &cc) == 2 &&
                                rr >= 6 && rr <= 200 && cc >= 20 && cc <= 400) {
                                struct winsize nws;
                                memset(&nws, 0, sizeof(nws));
                                nws.ws_row = (unsigned short)rr;
                                nws.ws_col = (unsigned short)cc;
                                (void)ioctl(ptm, TIOCSWINSZ, &nws);
                            } else {
                                ctrl_buf[ctrl_len - 1] = '\x07';
                                (void)write_fd_all(ptm, (const uint8_t *)ctrl_buf, ctrl_len);
                            }
                            ctrl_len = 0;
                        } else if (((ch < '0' || ch > '9') && ch != ';') ||
                                   ctrl_len >= sizeof(ctrl_buf) - 1) {
                            (void)write_fd_all(ptm, (const uint8_t *)ctrl_buf, ctrl_len);
                            ctrl_len = 0;
                        }
                        pass_start = i + 1;
                    } else if (ch == 0x1b) {
                        if (i > pass_start) {
                            (void)write_fd_all(ptm, buf + pass_start, i - pass_start);
                        }
                        ctrl_buf[0] = (char)ch;
                        ctrl_len = 1;
                        pass_start = i + 1;
                    }
                }
                if (ctrl_len == 0 && (size_t)n > pass_start) {
                    (void)write_fd_all(ptm, buf + pass_start, (size_t)n - pass_start);
                }
            } else if (n == 0 || (n < 0 && errno != EINTR && errno != EAGAIN)) {
                in_open = false;
                break;
            }
        } else if (in_open && (pfds[1].revents & (POLLHUP | POLLERR | POLLNVAL))) {
            in_open = false;
            break;
        }
    }

    close(ptm);
    if (!reaped) {
        (void)kill(-pid, SIGHUP);
        reaped = terminate_child(pid, true, &status);
    }
    if (!reaped) {
        while (waitpid(pid, &status, 0) < 0 && errno == EINTR) {}
    }
    if (g_worker_chld_pipe[0] >= 0) { close(g_worker_chld_pipe[0]); g_worker_chld_pipe[0] = -1; }
    if (g_worker_chld_pipe[1] >= 0) { close(g_worker_chld_pipe[1]); g_worker_chld_pipe[1] = -1; }
    if (WIFEXITED(status)) return WEXITSTATUS(status);
    if (WIFSIGNALED(status)) return 128 + WTERMSIG(status);
    return 0;
}

int main(int argc, char **argv) {
    if (argc >= 2 && strcmp(argv[1], "--pty") == 0) {
        return run_pty_standalone(argc, argv);
    }
    if (argc == 5 && strcmp(argv[1], "--patch-client") == 0) {
        return patch_client(argv[2], argv[3], argv[4]);
    }

    const char *sock_name = NULL;
    const char *pidfile = NULL;
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--sock") == 0 && i + 1 < argc) {
            sock_name = argv[++i];
        } else if (strcmp(argv[i], "--allow") == 0 && i + 1 < argc) {
            snprintf(g_allow_path, sizeof(g_allow_path), "%s", argv[++i]);
        } else if (strcmp(argv[i], "--pidfile") == 0 && i + 1 < argc) {
            pidfile = argv[++i];
        } else if (strcmp(argv[i], "--bin-dir") == 0 && i + 1 < argc) {
            snprintf(g_bin_dir, sizeof(g_bin_dir), "%s", argv[++i]);
        }
    }

    if (!sock_name || !sock_name[0] || strlen(sock_name) >= RS_SU_SLOT_LEN) {
        fprintf(stderr, "Usage: rs_sud --sock NAME [--allow PATH] [--pidfile PATH]\n");
        return 1;
    }

    signal(SIGPIPE, SIG_IGN);
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = on_term;
    sigaction(SIGTERM, &sa, NULL);
    sigaction(SIGINT, &sa, NULL);
    sa.sa_handler = on_chld;
    sa.sa_flags = 0;
    sigaction(SIGCHLD, &sa, NULL);

    int lfd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (lfd < 0) { perror("socket"); return 1; }

    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    addr.sun_path[0] = '\0';
    size_t slen = strlen(sock_name);
    memcpy(addr.sun_path + 1, sock_name, slen);
    socklen_t addrlen = (socklen_t)(offsetof(struct sockaddr_un, sun_path) + 1 + slen);

    if (bind(lfd, (struct sockaddr *)&addr, addrlen) < 0) {
        perror("bind");
        close(lfd);
        return 1;
    }
    if (listen(lfd, 32) < 0) {
        perror("listen");
        close(lfd);
        return 1;
    }

    if (pidfile) {
        FILE *pf = fopen(pidfile, "we");
        if (pf) {
            fprintf(pf, "%d\n", (int)getpid());
            fclose(pf);
        }
    }

    reload_allow_list();

    while (!g_stop) {
        if (g_reap) {
            g_reap = 0;
            while (waitpid(-1, NULL, WNOHANG) > 0) {}
        }
        int cfd = accept4(lfd, NULL, NULL, SOCK_CLOEXEC);
        if (cfd < 0) {
            if (errno == EINTR) continue;
            break;
        }
        pid_t child = fork();
        if (child == 0) {
            close(lfd);
            handle_client(cfd);
            _exit(0);
        }
        close(cfd);
    }

    close(lfd);
    if (pidfile) unlink(pidfile);
    return 0;
}
