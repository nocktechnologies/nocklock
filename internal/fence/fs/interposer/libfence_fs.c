/*
 * libfence_fs.c — NockLock filesystem fence via LD_PRELOAD
 *
 * This shared library intercepts libc file operations and blocks access
 * to paths outside the allowed directory tree. It is loaded into child
 * processes via LD_PRELOAD by the NockLock Go parent process.
 *
 * Configuration is read from the NOCKLOCK_FS_ALLOWED environment variable
 * on the first intercepted call (lazy init, thread-safe via pthread_once).
 *
 * Blocked mutating/open calls set errno = EACCES and return -1 (or NULL for
 * fopen/realpath). A path that is missing inside the fence gives ENOENT, as
 * without the fence (see refuse_unresolved). Blocked stat-family calls return ENOENT so restricted paths
 * cannot be enumerated by existence probes.
 * Events are reported as newline-delimited JSON over a Unix domain socket.
 */
#define _GNU_SOURCE

#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <pthread.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#ifdef __linux__
#include <sys/syscall.h>
#endif
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

/* ------------------------------------------------------------------ */
/* Configuration                                                       */
/* ------------------------------------------------------------------ */

#define MAX_PATHS 256
#define FIELD_SEP '\x1f'
#define ACK_FIELD "!ack"
#define ACK_TIMEOUT_MS 250
#define BRIDGE_ABSTRACT_TAG "nocklock-proxy-bridge:"
#ifndef SOCK_TYPE_MASK
#define SOCK_TYPE_MASK 0xf
#endif

typedef struct {
    char root[PATH_MAX];
    int  mode_rw;          /* 1=read-write, 0=read-only */
    char socket_path[PATH_MAX];
    char allow[MAX_PATHS][PATH_MAX];
    int  allow_count;
    char allow_rw[MAX_PATHS][PATH_MAX];
    int  allow_rw_count;
    char deny[MAX_PATHS][PATH_MAX];
    int  deny_count;
    int  wait_ack;         /* 1 = wait for the listener's ack after a report */
    char proxy_unix_socket[PATH_MAX];
    char proxy_tcp_host[INET6_ADDRSTRLEN];
    unsigned short proxy_tcp_port;
    int proxy_bridge_enabled;
    int  initialized;
    int  deny_all;  /* 1 = block everything (config error, fail closed) */
} fence_config_t;

/* nocklock reads this text from the file, without loading the library, and
 * refuses a library from another version (internal/cli/fence_library_version.go).
 * The build passes the version as a quoted string; without one it is empty. */
#ifndef NOCKLOCK_VERSION
#define NOCKLOCK_VERSION ""
#endif
/* Exported: a linker that drops unused sections still keeps an exported name. */
__attribute__((used, visibility("default")))
const char nocklock_fence_fs_version[] = "NOCKLOCK_FENCE_FS_VERSION=" NOCKLOCK_VERSION;

static fence_config_t g_config;
static pthread_once_t g_init_once = PTHREAD_ONCE_INIT;
static unsigned long g_bridge_socket_seq;

/* ------------------------------------------------------------------ */
/* Real function pointers                                              */
/* ------------------------------------------------------------------ */

typedef int    (*real_open_t)(const char *, int, ...);
typedef int    (*real_openat_t)(int, const char *, int, ...);
typedef FILE * (*real_fopen_t)(const char *, const char *);
typedef int    (*real_access_t)(const char *, int);
typedef int    (*real_unlink_t)(const char *);
typedef int    (*real_rename_t)(const char *, const char *);
typedef int    (*real_mkdir_t)(const char *, mode_t);
typedef int    (*real_rmdir_t)(const char *);
typedef ssize_t (*real_readlink_t)(const char *, char *, size_t);
typedef char * (*real_realpath_t)(const char *, char *);
typedef int    (*real_socket_t)(int, int, int);
typedef int    (*real_bind_t)(int, const struct sockaddr *, socklen_t);
typedef int    (*real_connect_t)(int, const struct sockaddr *, socklen_t);
typedef int    (*real_setsockopt_t)(int, int, int, const void *, socklen_t);
typedef int    (*real_getsockopt_t)(int, int, int, void *, socklen_t *);
typedef int    (*real_getsockname_t)(int, struct sockaddr *, socklen_t *);
typedef int    (*real_getpeername_t)(int, struct sockaddr *, socklen_t *);
typedef int    (*real_fcntl_t)(int, int, ...);
typedef int    (*real_close_t)(int);

/* 64-bit variants */
typedef int    (*real_open64_t)(const char *, int, ...);
typedef int    (*real_openat64_t)(int, const char *, int, ...);
typedef FILE * (*real_fopen64_t)(const char *, const char *);

/* *at family */
typedef int    (*real_unlinkat_t)(int, const char *, int);
typedef int    (*real_renameat_t)(int, const char *, int, const char *);
typedef int    (*real_renameat2_t)(int, const char *, int, const char *, unsigned int);
typedef int    (*real_mkdirat_t)(int, const char *, mode_t);
typedef int    (*real_symlinkat_t)(const char *, int, const char *);
typedef int    (*real_linkat_t)(int, const char *, int, const char *, int);

/* Other important functions */
typedef int    (*real_creat_t)(const char *, mode_t);
typedef int    (*real_symlink_t)(const char *, const char *);
typedef int    (*real_link_t)(const char *, const char *);
typedef int    (*real_chmod_t)(const char *, mode_t);
typedef int    (*real_fchmod_t)(int, mode_t);
typedef int    (*real_fchmodat_t)(int, const char *, mode_t, int);
typedef int    (*real_chown_t)(const char *, uid_t, gid_t);
typedef int    (*real_fchown_t)(int, uid_t, gid_t);
typedef int    (*real_fchownat_t)(int, const char *, uid_t, gid_t, int);
typedef int    (*real_truncate_t)(const char *, off_t);
typedef int    (*real_futimens_t)(int, const struct timespec *);
typedef int    (*real_utimensat_t)(int, const char *, const struct timespec *, int);

/* chdir family */
typedef int    (*real_chdir_t)(const char *);
typedef int    (*real_fchdir_t)(int);

static real_open_t     real_open;
static real_openat_t   real_openat;
static real_fopen_t    real_fopen;
static real_access_t   real_access;
static real_unlink_t   real_unlink;
static real_rename_t   real_rename;
static real_mkdir_t    real_mkdir;
static real_rmdir_t    real_rmdir;
static real_readlink_t real_readlink;
static real_realpath_t real_realpath;
static real_socket_t   real_socket;
static real_bind_t     real_bind;
static real_connect_t  real_connect;
static real_setsockopt_t real_setsockopt;
static real_getsockopt_t real_getsockopt;
static real_getsockname_t real_getsockname;
static real_getpeername_t real_getpeername;
static real_fcntl_t real_fcntl;
static real_close_t real_close;

/* 64-bit variants */
static real_open64_t   real_open64;
static real_openat64_t real_openat64;
static real_fopen64_t  real_fopen64;

/* *at family */
static real_unlinkat_t   real_unlinkat;
static real_renameat_t   real_renameat;
static real_renameat2_t  real_renameat2;
static real_mkdirat_t    real_mkdirat;
static real_symlinkat_t  real_symlinkat;
static real_linkat_t     real_linkat;

/* Other important functions */
static real_creat_t    real_creat;
static real_symlink_t  real_symlink;
static real_link_t     real_link;
static real_chmod_t    real_chmod;
static real_fchmod_t   real_fchmod;
static real_fchmodat_t real_fchmodat;
static real_chown_t    real_chown;
static real_fchown_t   real_fchown;
static real_fchownat_t real_fchownat;
static real_truncate_t real_truncate;
static real_futimens_t real_futimens;
static real_utimensat_t real_utimensat;

/* chdir family */
static real_chdir_t    real_chdir;
static real_fchdir_t   real_fchdir;

/* ------------------------------------------------------------------ */
/* Helpers                                                             */
/* ------------------------------------------------------------------ */

/*
 * path_starts_with checks that `path` starts with `prefix` and the character
 * immediately after the prefix is either '\0' or '/'. This prevents
 * "/tmp" from matching "/tmpfoo".
 */
static int path_starts_with(const char *path, const char *prefix)
{
    size_t plen = strlen(prefix);

    if (plen == 0) return 0;  /* Empty prefix never matches. */

    /* Root "/" matches all absolute paths. */
    if (plen == 1 && prefix[0] == '/')
        return 1;

    if (strncmp(path, prefix, plen) != 0)
        return 0;
    /* After matching the prefix, the next char must be end-of-string or '/'. */
    char next = path[plen];
    return (next == '\0' || next == '/');
}

static int resolve_lstat_path(const char *path, char *resolved);
static int resolve_openat_lstat_path(int dirfd, const char *pathname, char *resolved);
static int resolve_fd_path(int fd, char *resolved);
static int fd_target_is_path(const char *resolved);
static int is_null_pathname(const char *pathname);

/*
 * resolve_path resolves `path` to an absolute path. For existing paths we use
 * realpath(). For non-existing paths (e.g. O_CREAT targets) we resolve the
 * parent directory and append the basename.
 *
 * Returns 0 on success, -1 on failure (resolved is left unchanged).
 */
static int resolve_path(const char *path, char *resolved)
{
    if (!real_realpath) {
        /* Cannot resolve paths without realpath — fail closed. */
        return -1;
    }

    /* Try realpath first (works for existing paths). */
    if (real_realpath(path, resolved) != NULL)
        return 0;

    /* Path does not exist — resolve parent + basename. */
    char tmp[PATH_MAX];

    /* Handle relative paths with no slash: prepend cwd. */
    if (path[0] != '/') {
        char cwd[PATH_MAX];
        if (getcwd(cwd, sizeof(cwd)) == NULL)
            return -1;
        if (strchr(path, '/') == NULL) {
            /* Simple filename, parent is cwd. */
            if (real_realpath(cwd, tmp) == NULL)
                return -1;
            size_t cwdlen = strlen(tmp);
            size_t pathlen = strlen(path);
            if (cwdlen + 1 + pathlen >= PATH_MAX)
                return -1;
            memcpy(resolved, tmp, cwdlen);
            resolved[cwdlen] = '/';
            memcpy(resolved + cwdlen + 1, path, pathlen + 1);
            return 0;
        }
        /* Has slashes but is relative. Build absolute from cwd. */
        size_t cwdlen = strlen(cwd);
        size_t pathlen = strlen(path);
        if (cwdlen + 1 + pathlen >= PATH_MAX)
            return -1;
        memcpy(tmp, cwd, cwdlen);
        tmp[cwdlen] = '/';
        memcpy(tmp + cwdlen + 1, path, pathlen + 1);
    } else {
        if (strlen(path) >= PATH_MAX)
            return -1;
        strncpy(tmp, path, PATH_MAX);
        tmp[PATH_MAX - 1] = '\0';
    }

    /* Find last slash to split parent/basename. */
    char *last_slash = strrchr(tmp, '/');
    if (last_slash == NULL)
        return -1;

    /* Extract basename. */
    const char *basename = last_slash + 1;
    size_t blen = strlen(basename);

    /* Temporarily null-terminate to get parent path. */
    if (last_slash == tmp) {
        /* Parent is root "/". */
        resolved[0] = '/';
        memcpy(resolved + 1, basename, blen + 1);
        return 0;
    }

    *last_slash = '\0';
    char parent_resolved[PATH_MAX];
    if (real_realpath(tmp, parent_resolved) == NULL) {
        *last_slash = '/'; /* Restore. */
        return -1;
    }
    *last_slash = '/'; /* Restore. */

    size_t plen = strlen(parent_resolved);
    if (plen + 1 + blen >= PATH_MAX)
        return -1;
    memcpy(resolved, parent_resolved, plen);
    resolved[plen] = '/';
    memcpy(resolved + plen + 1, basename, blen + 1);
    return 0;
}

/*
 * resolve_openat_path resolves a pathname relative to a directory file
 * descriptor. If pathname is absolute or dirfd is AT_FDCWD, falls through
 * to resolve_path directly. Otherwise reads /proc/self/fd/<dirfd> to
 * determine the directory and builds the full path before resolving.
 *
 * Returns 0 on success, -1 on failure.
 */
static int resolve_openat_path(int dirfd, const char *pathname, char *resolved)
{
    if (pathname[0] == '/' || dirfd == AT_FDCWD)
        return resolve_path(pathname, resolved);

    if (!real_readlink) return -1;

    char fdpath[64];
    char dirpath[PATH_MAX];
    snprintf(fdpath, sizeof(fdpath), "/proc/self/fd/%d", dirfd);
    ssize_t n = real_readlink(fdpath, dirpath, sizeof(dirpath) - 1);
    if (n <= 0)
        return -1;
    dirpath[n] = '\0';

    char fullpath[PATH_MAX];
    size_t dlen = (size_t)n;
    size_t plen = strlen(pathname);
    if (dlen + 1 + plen >= PATH_MAX)
        return -1;
    memcpy(fullpath, dirpath, dlen);
    fullpath[dlen] = '/';
    memcpy(fullpath + dlen + 1, pathname, plen + 1);

    return resolve_path(fullpath, resolved);
}

/* O_TMPFILE contains O_DIRECTORY, so compare all of its bits. */
static int is_tmpfile_open(int flags)
{
#ifdef O_TMPFILE
    return (flags & O_TMPFILE) == O_TMPFILE;
#else
    (void)flags;
    return 0;
#endif
}

/*
 * is_write_open returns 1 if the open flags indicate a write operation.
 */
static int is_write_open(int flags)
{
    if ((flags & O_WRONLY) || (flags & O_RDWR))
        return 1;
    if ((flags & O_CREAT) || (flags & O_TRUNC) || (flags & O_APPEND))
        return 1;
    return is_tmpfile_open(flags);
}

/*
 * is_write_fopen returns 1 if the fopen mode string indicates a write.
 */
static int is_write_fopen(const char *mode)
{
    if (mode == NULL)
        return 0;
    if (strchr(mode, 'w') || strchr(mode, 'a') || strchr(mode, '+'))
        return 1;
    return 0;
}

static int is_null_pathname(const char *pathname)
{
    return (uintptr_t)pathname == (uintptr_t)NULL;
}

/* ------------------------------------------------------------------ */
/* Event reporting                                                     */
/* ------------------------------------------------------------------ */

/*
 * json_escape writes a JSON-safe version of `src` into `dst` (max `dstlen`).
 * Escapes backslash and double-quote characters.
 */
static void json_escape(const char *src, char *dst, size_t dstlen)
{
    size_t di = 0;
    for (size_t si = 0; src[si] != '\0' && di + 6 < dstlen; si++) {
        unsigned char c = (unsigned char)src[si];
        if (c == '"' || c == '\\') {
            dst[di++] = '\\';
            dst[di++] = (char)c;
        } else if (c == '\n') {
            dst[di++] = '\\';
            dst[di++] = 'n';
        } else if (c == '\r') {
            dst[di++] = '\\';
            dst[di++] = 'r';
        } else if (c == '\t') {
            dst[di++] = '\\';
            dst[di++] = 't';
        } else if (c < 0x20) {
            /* Other control characters: emit \uXXXX. */
            int written = snprintf(dst + di, dstlen - di, "\\u%04x", c);
            if (written < 0 || (size_t)written >= dstlen - di)
                break;
            di += (size_t)written;
        } else {
            dst[di++] = (char)c;
        }
    }
    dst[di] = '\0';
}

/*
 * wait_for_ack waits up to ACK_TIMEOUT_MS for the listener's one-byte ack. On
 * timeout the caller still denies the open; the ordering guarantee is lost,
 * which is a stated limit.
 */
static void wait_for_ack(int fd)
{
    struct pollfd pfd;
    pfd.fd = fd;
    pfd.events = POLLIN;
    pfd.revents = 0;
    struct timespec start, now;
    clock_gettime(CLOCK_MONOTONIC, &start);
    for (;;) {
        clock_gettime(CLOCK_MONOTONIC, &now);
        long left = ACK_TIMEOUT_MS -
            ((long)(now.tv_sec - start.tv_sec) * 1000L +
             (now.tv_nsec - start.tv_nsec) / 1000000L);
        if (left <= 0)
            return;
        int rc = poll(&pfd, 1, (int)left);
        if (rc > 0) {
            char b;
            ssize_t n = read(fd, &b, 1);
            (void)n;
            return;
        }
        if (rc == 0 || errno != EINTR)
            return;
    }
}

/*
 * report_blocked sends a blocked-event JSON message to the Unix domain socket.
 * Best-effort: if the socket connection fails, we silently continue.
 */
static void report_blocked(const char *path, const char *operation,
                           const char *reason)
{
    if (g_config.socket_path[0] == '\0')
        return;
    int saved_errno = errno;

    /* Build timestamp in ISO 8601 UTC. */
    char timestamp[64];
    time_t now = time(NULL);
    struct tm tm;
    gmtime_r(&now, &tm);
    strftime(timestamp, sizeof(timestamp), "%Y-%m-%dT%H:%M:%SZ", &tm);

    /* Escape path and reason for JSON. */
    char escaped_path[PATH_MAX * 2];
    char escaped_reason[512];
    json_escape(path, escaped_path, sizeof(escaped_path));
    json_escape(reason, escaped_reason, sizeof(escaped_reason));

    /* operation is always a compile-time literal — no escaping needed */

    /* Build JSON line. */
    char buf[PATH_MAX * 3];
    int len = snprintf(buf, sizeof(buf),
        "{\"type\":\"fs\",\"action\":\"blocked\",\"path\":\"%s\","
        "\"operation\":\"%s\",\"reason\":\"%s\",\"timestamp\":\"%s\"}\n",
        escaped_path, operation, escaped_reason, timestamp);
    if (len < 0 || (size_t)len >= sizeof(buf)) {
        errno = saved_errno;
        return;
    }

    /* Connect to Unix domain socket and send. */
    /* CLOEXEC: a program the agent starts must not inherit the report socket. */
    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        errno = saved_errno;
        return;
    }

    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    /* snprintf truncates safely and null-terminates (memset zeroed the buffer).
     * The socket path is bounded in practice but GCC can't prove it, so suppress
     * the pedantic format-truncation diagnostic locally. */
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wformat-truncation"
    snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", g_config.socket_path);
#pragma GCC diagnostic pop

    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) == 0) {
        /* Write the full buffer; best-effort. Explicitly ignore the result
         * (checking it satisfies warn_unused_result on modern GCC). */
        ssize_t wr = write(fd, buf, (size_t)len);
        if (wr == (ssize_t)len && g_config.wait_ack)
            wait_for_ack(fd);
    }
    close(fd);
    errno = saved_errno;
}

/* ------------------------------------------------------------------ */
/* Access control                                                      */
/* ------------------------------------------------------------------ */

/*
 * check_path determines whether access to `resolved` is allowed.
 *
 * Returns:
 *   0  = allowed
 *  -1  = blocked (reason is written to `reason_out`, max `reason_len`)
 */
static int check_path(const char *resolved, int is_write,
                      char *reason_out, size_t reason_len)
{
    /* Config was malformed or too large — fail closed, block everything. */
    if (g_config.deny_all) {
        snprintf(reason_out, reason_len,
                 "fence config error - blocking all access");
        return -1;
    }

    /* 1. Check deny list — if path starts with any deny entry, BLOCK. */
    for (int i = 0; i < g_config.deny_count; i++) {
        if (path_starts_with(resolved, g_config.deny[i])) {
            snprintf(reason_out, reason_len, "denied path %s",
                     g_config.deny[i]);
            return -1;
        }
    }

    /* 1b. Standard character devices every program needs. /dev/null and
     * /dev/tty accept reads and writes (git, shells and echo write to them
     * constantly); /dev/zero is read-only. Permitted unconditionally —
     * independent of the allow list, which would otherwise restrict them to
     * reads — but AFTER the deny list, so an explicit deny still wins. Mirrors
     * the baseline device grants in the Landlock ruleset
     * (baselineDeviceRules in internal/fence/fs/landlock/rules.go). */
    if (strcmp(resolved, "/dev/null") == 0 || strcmp(resolved, "/dev/tty") == 0) {
        return 0; /* read + write */
    }
    if ((strcmp(resolved, "/dev/zero") == 0 ||
         strcmp(resolved, "/dev/urandom") == 0 ||
         strcmp(resolved, "/dev/random") == 0) && !is_write) {
        return 0; /* read only */
    }

    /* 2. Check read-write allow list. It may deliberately carve a writable
     * descendant out of a read-only root. Deny entries above still win. */
    for (int i = 0; i < g_config.allow_rw_count; i++) {
        if (path_starts_with(resolved, g_config.allow_rw[i])) {
            return 0;
        }
    }

    /* 3. Check root — if path starts with root, ALLOW (respect mode). */
    if (path_starts_with(resolved, g_config.root)) {
        if (is_write && !g_config.mode_rw) {
            snprintf(reason_out, reason_len,
                     "read-only root, write denied");
            return -1;
        }
        return 0; /* Allowed. */
    }

    /* 4. Check allow list — if path starts with any allow entry, reads only. */
    for (int i = 0; i < g_config.allow_count; i++) {
        if (path_starts_with(resolved, g_config.allow[i])) {
            if (is_write) {
                snprintf(reason_out, reason_len,
                         "write denied on allow-list path %s",
                         g_config.allow[i]);
                return -1;
            }
            return 0; /* Read allowed. */
        }
    }

    /* 5. Default: BLOCK. */
    snprintf(reason_out, reason_len, "outside allowed directory");
    return -1;
}

/* Metadata on canonical ancestors of the project root is needed by path
 * walkers such as Git. This does not permit opening/listing those directories
 * or inspecting siblings. Explicit denies and malformed policy still win. */
static int check_metadata_path(const char *resolved,
                               char *reason_out, size_t reason_len)
{
    int result = check_path(resolved, 0, reason_out, reason_len);
    if (result == 0 || g_config.deny_all ||
        !path_starts_with(g_config.root, resolved))
        return result;
    for (int i = 0; i < g_config.deny_count; i++) {
        if (path_starts_with(resolved, g_config.deny[i]))
            return result;
    }
    return 0;
}

/*
 * missing_inside_fence reports whether pathname, whose parent directory could
 * not be resolved, simply does not exist at a place the policy allows for this
 * operation. It never touches the target: the answer only selects the errno.
 *
 * It resolves the deepest existing ancestor and applies check_path to that
 * ancestor plus the missing names. Every doubtful case returns 0, so the caller
 * keeps refusing: an error other than ENOENT, a dangling symlink on the way (its
 * target may be outside the fence), and "." or ".." among the missing names.
 */
static int missing_inside_fence(int dirfd, const char *pathname, int is_write)
{
    char full[PATH_MAX];
    char prefix[PATH_MAX];
    char joined[PATH_MAX];
    char base[PATH_MAX];
    int n;

    if (!real_realpath || !real_readlink || pathname[0] == '\0')
        return 0;

    if (pathname[0] == '/') {
        n = snprintf(full, sizeof(full), "%s", pathname);
    } else {
        if (dirfd == AT_FDCWD) {
            if (getcwd(base, sizeof(base)) == NULL)
                return 0;
        } else if (resolve_fd_path(dirfd, base) != 0) {
            return 0;
        }
        n = snprintf(full, sizeof(full), "%s/%s", base, pathname);
    }
    if (n < 0 || (size_t)n >= sizeof(full) || full[0] != '/')
        return 0;

    /* Shorten prefix one name at a time until it exists. */
    memcpy(prefix, full, (size_t)n + 1);
    size_t cut = (size_t)n;
    while (real_realpath(prefix, joined) == NULL) {
        if (errno != ENOENT)
            return 0;
        while (cut > 1 && prefix[cut - 1] == '/')
            cut--;
        while (cut > 1 && prefix[cut - 1] != '/')
            cut--;
        prefix[cut] = '\0';
    }

    /* Append the missing names to the canonical ancestor. */
    size_t len = strcmp(joined, "/") == 0 ? 0 : strlen(joined);
    const char *name = full + cut;
    int first = 1;
    for (;;) {
        while (*name == '/')
            name++;
        size_t nlen = strcspn(name, "/");
        if (nlen == 0)
            break;
        if (name[0] == '.' && (nlen == 1 || (nlen == 2 && name[1] == '.')))
            return 0;
        if (len + 1 + nlen >= sizeof(joined))
            return 0;
        joined[len++] = '/';
        memcpy(joined + len, name, nlen);
        len += nlen;
        joined[len] = '\0';
        name += nlen;
        if (first) {
            /* readlink succeeds on a dangling symlink and fails with EINVAL on
             * anything else that exists; only ENOENT means nothing is there. */
            char target[1];
            if (real_readlink(joined, target, sizeof(target)) >= 0 || errno != ENOENT)
                return 0;
            first = 0;
        }
    }
    if (first)
        return 0;

    char reason[512];
    return check_path(joined, is_write, reason, sizeof(reason)) == 0;
}

/*
 * refuse_unresolved finishes a call whose path could not be resolved. A path
 * that is missing inside the fence gets ENOENT, as the kernel would answer, and
 * no event, because nothing was blocked. Programs rely on it: Git creates
 * .git/objects/xx only after open says ENOENT. Anything else is reported and
 * refused with EACCES. Always returns -1.
 */
static int refuse_unresolved(int dirfd, const char *pathname, int is_write,
                             const char *operation)
{
    if (missing_inside_fence(dirfd, pathname, is_write)) {
        errno = ENOENT;
        return -1;
    }
    report_blocked(pathname, operation, "path resolution failed");
    errno = EACCES;
    return -1;
}

/* is_symlink reports whether the last component of path is a symlink. */
static int is_symlink(const char *path)
{
    char target[1];
    return real_readlink && real_readlink(path, target, sizeof(target)) >= 0;
}

/*
 * without_trailing_slash returns path, or a copy in buf without its trailing
 * slashes. mkdir accepts "new/" for a directory that does not exist yet, while
 * resolve_path would take "new" for a missing parent.
 */
static const char *without_trailing_slash(const char *path, char *buf)
{
    size_t len = strlen(path);
    if (len < 2 || path[len - 1] != '/' || len >= PATH_MAX)
        return path;
    while (len > 1 && path[len - 1] == '/')
        len--;
    memcpy(buf, path, len);
    buf[len] = '\0';
    return buf;
}

/* ------------------------------------------------------------------ */
/* Initialization                                                      */
/* ------------------------------------------------------------------ */

static void fence_init(void)
{
    memset(&g_config, 0, sizeof(g_config));

    /* Load real function pointers. */
    real_open     = (real_open_t)dlsym(RTLD_NEXT, "open");
    real_openat   = (real_openat_t)dlsym(RTLD_NEXT, "openat");
    real_fopen    = (real_fopen_t)dlsym(RTLD_NEXT, "fopen");
    real_access   = (real_access_t)dlsym(RTLD_NEXT, "access");
    real_unlink   = (real_unlink_t)dlsym(RTLD_NEXT, "unlink");
    real_rename   = (real_rename_t)dlsym(RTLD_NEXT, "rename");
    real_mkdir    = (real_mkdir_t)dlsym(RTLD_NEXT, "mkdir");
    real_rmdir    = (real_rmdir_t)dlsym(RTLD_NEXT, "rmdir");
    real_readlink = (real_readlink_t)dlsym(RTLD_NEXT, "readlink");
    real_realpath = (real_realpath_t)dlsym(RTLD_NEXT, "realpath");
    real_socket   = (real_socket_t)dlsym(RTLD_NEXT, "socket");
    real_bind     = (real_bind_t)dlsym(RTLD_NEXT, "bind");
    real_connect  = (real_connect_t)dlsym(RTLD_NEXT, "connect");
    real_setsockopt = (real_setsockopt_t)dlsym(RTLD_NEXT, "setsockopt");
    real_getsockopt = (real_getsockopt_t)dlsym(RTLD_NEXT, "getsockopt");
    real_getsockname = (real_getsockname_t)dlsym(RTLD_NEXT, "getsockname");
    real_getpeername = (real_getpeername_t)dlsym(RTLD_NEXT, "getpeername");
    real_fcntl = (real_fcntl_t)dlsym(RTLD_NEXT, "fcntl");
    real_close = (real_close_t)dlsym(RTLD_NEXT, "close");

    /* 64-bit variants (may be NULL on platforms that don't have them). */
    real_open64    = (real_open64_t)dlsym(RTLD_NEXT, "open64");
    real_openat64  = (real_openat64_t)dlsym(RTLD_NEXT, "openat64");
    real_fopen64   = (real_fopen64_t)dlsym(RTLD_NEXT, "fopen64");

    /* *at family */
    real_unlinkat  = (real_unlinkat_t)dlsym(RTLD_NEXT, "unlinkat");
    real_renameat  = (real_renameat_t)dlsym(RTLD_NEXT, "renameat");
    real_renameat2 = (real_renameat2_t)dlsym(RTLD_NEXT, "renameat2");
    real_mkdirat   = (real_mkdirat_t)dlsym(RTLD_NEXT, "mkdirat");
    real_symlinkat = (real_symlinkat_t)dlsym(RTLD_NEXT, "symlinkat");
    real_linkat    = (real_linkat_t)dlsym(RTLD_NEXT, "linkat");

    /* Other important functions */
    real_creat     = (real_creat_t)dlsym(RTLD_NEXT, "creat");
    real_symlink   = (real_symlink_t)dlsym(RTLD_NEXT, "symlink");
    real_link      = (real_link_t)dlsym(RTLD_NEXT, "link");
    real_chmod     = (real_chmod_t)dlsym(RTLD_NEXT, "chmod");
    real_fchmod    = (real_fchmod_t)dlsym(RTLD_NEXT, "fchmod");
    real_fchmodat  = (real_fchmodat_t)dlsym(RTLD_NEXT, "fchmodat");
    real_chown     = (real_chown_t)dlsym(RTLD_NEXT, "chown");
    real_fchown    = (real_fchown_t)dlsym(RTLD_NEXT, "fchown");
    real_fchownat  = (real_fchownat_t)dlsym(RTLD_NEXT, "fchownat");
    real_truncate  = (real_truncate_t)dlsym(RTLD_NEXT, "truncate");
    real_futimens  = (real_futimens_t)dlsym(RTLD_NEXT, "futimens");
    real_utimensat = (real_utimensat_t)dlsym(RTLD_NEXT, "utimensat");

    /* chdir family */
    real_chdir     = (real_chdir_t)dlsym(RTLD_NEXT, "chdir");
    real_fchdir    = (real_fchdir_t)dlsym(RTLD_NEXT, "fchdir");

    const char *proxy_socket = getenv("NOCKLOCK_PROXY_UNIX_SOCKET");
    const char *proxy_addr = getenv("NOCKLOCK_PROXY_TCP_ADDR");
    if (proxy_socket && proxy_socket[0] != '\0' && proxy_addr && proxy_addr[0] != '\0') {
        char addrbuf[256];
        const char *host = addrbuf;
        const char *portstr = NULL;
        size_t hostlen = 0;
        unsigned long port = 0;

        strncpy(g_config.proxy_unix_socket, proxy_socket, PATH_MAX - 1);
        g_config.proxy_unix_socket[PATH_MAX - 1] = '\0';

        strncpy(addrbuf, proxy_addr, sizeof(addrbuf) - 1);
        addrbuf[sizeof(addrbuf) - 1] = '\0';
        if (addrbuf[0] == '[') {
            char *end = strchr(addrbuf, ']');
            if (end && end[1] == ':') {
                *end = '\0';
                host = addrbuf + 1;
                portstr = end + 2;
            }
        } else {
            char *colon = strrchr(addrbuf, ':');
            if (colon) {
                *colon = '\0';
                portstr = colon + 1;
            }
        }
        if (portstr && portstr[0] != '\0') {
            port = strtoul(portstr, NULL, 10);
            hostlen = strlen(host);
            if (hostlen > 0 && hostlen < sizeof(g_config.proxy_tcp_host) &&
                port > 0 && port <= 65535) {
                strncpy(g_config.proxy_tcp_host, host, sizeof(g_config.proxy_tcp_host) - 1);
                g_config.proxy_tcp_host[sizeof(g_config.proxy_tcp_host) - 1] = '\0';
                g_config.proxy_tcp_port = (unsigned short)port;
                g_config.proxy_bridge_enabled = 1;
            }
        }
    }

    /* Parse NOCKLOCK_FS_ALLOWED environment variable. */
    const char *env = getenv("NOCKLOCK_FS_ALLOWED");
    if (env == NULL || env[0] == '\0') {
        /* No config: fence is disabled, all calls pass through. */
        g_config.initialized = 0;
        return;
    }

    /* Copy env value so we can tokenize it.
     * Heap-allocated: the old stack buffer (PATH_MAX * MAX_PATHS, ~1 MB)
     * risked stack overflow in multi-threaded apps with small stacks.
     * Allocating exactly strlen(env)+1 is both safer and more efficient. */
    size_t envlen = strlen(env);
    char *envbuf = malloc(envlen + 1);
    if (!envbuf) {
        /* Allocation failed, fail closed. */
        g_config.deny_all = 1;
        g_config.initialized = 1;
        return;
    }
    memcpy(envbuf, env, envlen + 1);

    /*
     * Split on FIELD_SEP.
     *
     * Size the array for every field the parser below can ACCEPT: 3 header
     * fields (root, mode, socket) plus MAX_PATHS shared between the allow and
     * allow_rw lists plus MAX_PATHS denies. A smaller array silently stopped
     * tokenizing part way, and because Serialize emits denies LAST, denies were
     * what got dropped -- a fence that ignores the operator's deny list with no
     * indication that anything was lost.
     */
    char *fields[2 * MAX_PATHS + 4];
    int field_count = 0;
    char *p = envbuf;
    fields[field_count++] = p;
    while (*p != '\0' && field_count < (int)(sizeof(fields) / sizeof(fields[0]))) {
        if (*p == FIELD_SEP) {
            *p = '\0';
            fields[field_count++] = p + 1;
        }
        p++;
    }
    if (*p != '\0') {
        /*
         * More fields than the array holds. Every other overflow path here
         * fails closed for the same reason: a partially parsed rule set can
         * drop denies and leave dangerous paths reachable.
         */
        g_config.deny_all = 1;
        g_config.initialized = 1;
        free(envbuf);
        return;
    }

    if (field_count < 3) {
        /* Malformed config, fail closed. */
        g_config.deny_all = 1;
        g_config.initialized = 1;
        free(envbuf);
        return;
    }

    /* Field 0: root path. */
    strncpy(g_config.root, fields[0], PATH_MAX - 1);
    g_config.root[PATH_MAX - 1] = '\0';

    /* Field 1: mode. */
    g_config.mode_rw = (strcmp(fields[1], "rw") == 0) ? 1 : 0;

    /* Field 2: socket path. */
    strncpy(g_config.socket_path, fields[2], PATH_MAX - 1);
    g_config.socket_path[PATH_MAX - 1] = '\0';

    /* Fields 3+: +read-only allow / *read-write allow / -deny paths. */
    g_config.allow_count = 0;
    g_config.allow_rw_count = 0;
    g_config.deny_count = 0;
    for (int i = 3; i < field_count; i++) {
        char *f = fields[i];
        if (f[0] == '+') {
            if (g_config.allow_count + g_config.allow_rw_count >= MAX_PATHS) {
                /*
                 * Too many allow paths — fail closed. We cannot silently
                 * drop paths because deny rules (parsed after allow) could
                 * be truncated, leaving dangerous paths accessible.
                 */
                g_config.deny_all = 1;
                g_config.initialized = 1;
                free(envbuf);
                return;
            }
            strncpy(g_config.allow[g_config.allow_count], f + 1, PATH_MAX - 1);
            g_config.allow[g_config.allow_count][PATH_MAX - 1] = '\0';
            g_config.allow_count++;
        } else if (f[0] == '*') {
            if (f[1] == '\0') {
                g_config.deny_all = 1;
                g_config.initialized = 1;
                free(envbuf);
                return;
            }
            if (g_config.allow_count + g_config.allow_rw_count >= MAX_PATHS) {
                /* Too many allow paths — fail closed. */
                g_config.deny_all = 1;
                g_config.initialized = 1;
                free(envbuf);
                return;
            }
            strncpy(g_config.allow_rw[g_config.allow_rw_count], f + 1, PATH_MAX - 1);
            g_config.allow_rw[g_config.allow_rw_count][PATH_MAX - 1] = '\0';
            g_config.allow_rw_count++;
        } else if (strcmp(f, ACK_FIELD) == 0) {
            g_config.wait_ack = 1;
        } else if (f[0] == '-') {
            if (g_config.deny_count >= MAX_PATHS) {
                /*
                 * Too many deny paths — fail closed. Silently dropping
                 * deny rules would leave paths unblocked.
                 */
                g_config.deny_all = 1;
                g_config.initialized = 1;
                free(envbuf);
                return;
            }
            strncpy(g_config.deny[g_config.deny_count], f + 1, PATH_MAX - 1);
            g_config.deny[g_config.deny_count][PATH_MAX - 1] = '\0';
            g_config.deny_count++;
        }
    }

    free(envbuf);
    g_config.initialized = 1;
}

/*
 * ensure_init triggers lazy initialization via pthread_once.
 * Returns 1 if the fence is active (should check paths), 0 if disabled.
 */
static int ensure_init(void)
{
    pthread_once(&g_init_once, fence_init);
    return g_config.initialized;
}

/* ------------------------------------------------------------------ */
/* Intercepted functions                                               */
/* ------------------------------------------------------------------ */

int open(const char *pathname, int flags, ...)
{
    mode_t mode = 0;
    int need_mode = (flags & O_CREAT) || is_tmpfile_open(flags);
    if (need_mode) {
        va_list ap;
        va_start(ap, flags);
        mode = (mode_t)va_arg(ap, int);
        va_end(ap);
    }

    if (!ensure_init()) {
        if (real_open) return real_open(pathname, flags, mode);
        errno = ENOSYS;
        return -1;
    }

    char resolved[PATH_MAX];
    if (resolve_path(pathname, resolved) != 0) {
        return refuse_unresolved(AT_FDCWD, pathname, is_write_open(flags), "open");
    }

    char reason[512];
    if (check_path(resolved, is_write_open(flags), reason, sizeof(reason)) != 0) {
        report_blocked(pathname, "open", reason);
        errno = EACCES;
        return -1;
    }

    if (!real_open) { errno = ENOSYS; return -1; }
    /* Pass the canonical resolved path, not the original pathname, so a symlink
     * swap between check_path and the real call can't redirect the operation
     * outside the fence (TOCTOU). Matches the stat-family hooks. */
    return real_open(resolved, flags, mode);
}

int openat(int dirfd, const char *pathname, int flags, ...)
{
    mode_t mode = 0;
    int need_mode = (flags & O_CREAT) || is_tmpfile_open(flags);
    if (need_mode) {
        va_list ap;
        va_start(ap, flags);
        mode = (mode_t)va_arg(ap, int);
        va_end(ap);
    }

    if (!ensure_init()) {
        if (real_openat) return real_openat(dirfd, pathname, flags, mode);
        errno = ENOSYS;
        return -1;
    }

    char resolved[PATH_MAX];
    if (resolve_openat_path(dirfd, pathname, resolved) != 0) {
        return refuse_unresolved(dirfd, pathname, is_write_open(flags), "openat");
    }

    char reason[512];
    if (check_path(resolved, is_write_open(flags), reason, sizeof(reason)) != 0) {
        report_blocked(pathname, "openat", reason);
        errno = EACCES;
        return -1;
    }

    if (!real_openat) { errno = ENOSYS; return -1; }
    /* resolved is absolute, so dirfd is ignored by the kernel — closes the
     * symlink-swap TOCTOU between check_path and the real call. */
    return real_openat(dirfd, resolved, flags, mode);
}

FILE *fopen(const char *pathname, const char *mode)
{
    if (!ensure_init()) {
        if (real_fopen) return real_fopen(pathname, mode);
        errno = ENOSYS;
        return NULL;
    }

    char resolved[PATH_MAX];
    if (resolve_path(pathname, resolved) != 0) {
        refuse_unresolved(AT_FDCWD, pathname, is_write_fopen(mode), "fopen");
        return NULL;
    }

    char reason[512];
    if (check_path(resolved, is_write_fopen(mode), reason, sizeof(reason)) != 0) {
        report_blocked(pathname, "fopen", reason);
        errno = EACCES;
        return NULL;
    }

    if (!real_fopen) { errno = ENOSYS; return NULL; }
    return real_fopen(resolved, mode);
}

int access(const char *pathname, int amode)
{
    if (!ensure_init()) {
        if (real_access) return real_access(pathname, amode);
        errno = ENOSYS;
        return -1;
    }

    char resolved[PATH_MAX];
    if (resolve_path(pathname, resolved) != 0) {
        return refuse_unresolved(AT_FDCWD, pathname, (amode & W_OK) != 0, "access");
    }

    int is_write = (amode & W_OK) ? 1 : 0;
    char reason[512];
    if (check_path(resolved, is_write, reason, sizeof(reason)) != 0) {
        report_blocked(pathname, "access", reason);
        errno = EACCES;
        return -1;
    }

    if (!real_access) { errno = ENOSYS; return -1; }
    return real_access(pathname, amode);
}

int unlink(const char *pathname)
{
    if (!ensure_init()) {
        if (real_unlink) return real_unlink(pathname);
        errno = ENOSYS;
        return -1;
    }

    char resolved[PATH_MAX];
    if (resolve_path(pathname, resolved) != 0) {
        return refuse_unresolved(AT_FDCWD, pathname, 1, "unlink");
    }

    char reason[512];
    if (check_path(resolved, 1 /* always write */, reason, sizeof(reason)) != 0) {
        report_blocked(pathname, "unlink", reason);
        errno = EACCES;
        return -1;
    }

    if (!real_unlink) { errno = ENOSYS; return -1; }
    return real_unlink(resolved);
}

int rename(const char *oldpath, const char *newpath)
{
    if (!ensure_init()) {
        if (real_rename) return real_rename(oldpath, newpath);
        errno = ENOSYS;
        return -1;
    }

    /* Both paths must be allowed for write. */
    char resolved_old[PATH_MAX];
    char resolved_new[PATH_MAX];
    char reason[512];

    if (resolve_path(oldpath, resolved_old) != 0) {
        return refuse_unresolved(AT_FDCWD, oldpath, 1, "rename");
    }
    if (check_path(resolved_old, 1, reason, sizeof(reason)) != 0) {
        report_blocked(oldpath, "rename", reason);
        errno = EACCES;
        return -1;
    }

    if (resolve_path(newpath, resolved_new) != 0) {
        return refuse_unresolved(AT_FDCWD, newpath, 1, "rename");
    }
    if (check_path(resolved_new, 1, reason, sizeof(reason)) != 0) {
        report_blocked(newpath, "rename", reason);
        errno = EACCES;
        return -1;
    }

    if (!real_rename) { errno = ENOSYS; return -1; }
    return real_rename(resolved_old, resolved_new);
}

int mkdir(const char *pathname, mode_t mode)
{
    if (!ensure_init()) {
        if (real_mkdir) return real_mkdir(pathname, mode);
        errno = ENOSYS;
        return -1;
    }

    char resolved[PATH_MAX];
    char trimmed[PATH_MAX];
    const char *target = without_trailing_slash(pathname, trimmed);
    /* A resolved path that is still a symlink is a dangling one. */
    if (resolve_path(target, resolved) != 0 ||
        (target != pathname && is_symlink(resolved))) {
        return refuse_unresolved(AT_FDCWD, pathname, 1, "mkdir");
    }

    char reason[512];
    if (check_path(resolved, 1 /* always write */, reason, sizeof(reason)) != 0) {
        report_blocked(pathname, "mkdir", reason);
        errno = EACCES;
        return -1;
    }

    if (!real_mkdir) { errno = ENOSYS; return -1; }
    return real_mkdir(resolved, mode);
}

int rmdir(const char *pathname)
{
    if (!ensure_init()) {
        if (real_rmdir) return real_rmdir(pathname);
        errno = ENOSYS;
        return -1;
    }

    char resolved[PATH_MAX];
    if (resolve_path(pathname, resolved) != 0) {
        return refuse_unresolved(AT_FDCWD, pathname, 1, "rmdir");
    }

    char reason[512];
    if (check_path(resolved, 1 /* always write */, reason, sizeof(reason)) != 0) {
        report_blocked(pathname, "rmdir", reason);
        errno = EACCES;
        return -1;
    }

    if (!real_rmdir) { errno = ENOSYS; return -1; }
    return real_rmdir(resolved);
}

ssize_t readlink(const char *pathname, char *buf, size_t bufsiz)
{
    if (!ensure_init()) {
        if (real_readlink) return real_readlink(pathname, buf, bufsiz);
        errno = ENOSYS;
        return -1;
    }

    char resolved[PATH_MAX];
    if (resolve_path(pathname, resolved) != 0) {
        return refuse_unresolved(AT_FDCWD, pathname, 0, "readlink");
    }

    char reason[512];
    if (check_path(resolved, 0 /* read */, reason, sizeof(reason)) != 0) {
        report_blocked(pathname, "readlink", reason);
        errno = EACCES;
        return -1;
    }

    if (!real_readlink) { errno = ENOSYS; return -1; }
    return real_readlink(pathname, buf, bufsiz);
}

char *realpath(const char *path, char *resolved_path)
{
    if (!ensure_init()) {
        if (real_realpath) return real_realpath(path, resolved_path);
        errno = ENOSYS;
        return NULL;
    }

    /* Call real realpath first, then check the result. */
    if (!real_realpath) { errno = ENOSYS; return NULL; }
    char *result = real_realpath(path, resolved_path);
    if (result == NULL)
        return NULL;

    char reason[512];
    if (check_path(result, 0 /* read */, reason, sizeof(reason)) != 0) {
        report_blocked(path, "realpath", reason);
        /*
         * If resolved_path was NULL, real_realpath allocated memory.
         * We must free it before returning NULL.
         */
        if (resolved_path == NULL)
            free(result);
        errno = EACCES;
        return NULL;
    }

    return result;
}

/* ------------------------------------------------------------------ */
/* 64-bit variants                                                     */
/* ------------------------------------------------------------------ */

int open64(const char *pathname, int flags, ...)
{
    mode_t mode = 0;
    int need_mode = (flags & O_CREAT) || is_tmpfile_open(flags);
    if (need_mode) {
        va_list ap;
        va_start(ap, flags);
        mode = (mode_t)va_arg(ap, int);
        va_end(ap);
    }

    if (!ensure_init()) {
        if (real_open64)
            return real_open64(pathname, flags, mode);
        if (real_open)
            return real_open(pathname, flags, mode);
        errno = ENOSYS;
        return -1;
    }

    char resolved[PATH_MAX];
    if (resolve_path(pathname, resolved) != 0) {
        return refuse_unresolved(AT_FDCWD, pathname, is_write_open(flags), "open64");
    }

    char reason[512];
    if (check_path(resolved, is_write_open(flags), reason, sizeof(reason)) != 0) {
        report_blocked(pathname, "open64", reason);
        errno = EACCES;
        return -1;
    }

    if (real_open64)
        return real_open64(resolved, flags, mode);
    if (real_open)
        return real_open(resolved, flags, mode);
    errno = ENOSYS;
    return -1;
}

int openat64(int dirfd, const char *pathname, int flags, ...)
{
    mode_t mode = 0;
    int need_mode = (flags & O_CREAT) || is_tmpfile_open(flags);
    if (need_mode) {
        va_list ap;
        va_start(ap, flags);
        mode = (mode_t)va_arg(ap, int);
        va_end(ap);
    }

    if (!ensure_init()) {
        if (real_openat64)
            return real_openat64(dirfd, pathname, flags, mode);
        if (real_openat)
            return real_openat(dirfd, pathname, flags, mode);
        errno = ENOSYS;
        return -1;
    }

    char resolved[PATH_MAX];
    if (resolve_openat_path(dirfd, pathname, resolved) != 0) {
        return refuse_unresolved(dirfd, pathname, is_write_open(flags), "openat64");
    }

    char reason[512];
    if (check_path(resolved, is_write_open(flags), reason, sizeof(reason)) != 0) {
        report_blocked(pathname, "openat64", reason);
        errno = EACCES;
        return -1;
    }

    if (real_openat64)
        return real_openat64(dirfd, resolved, flags, mode);
    if (real_openat)
        return real_openat(dirfd, resolved, flags, mode);
    errno = ENOSYS;
    return -1;
}

FILE *fopen64(const char *pathname, const char *mode)
{
    if (!ensure_init()) {
        if (real_fopen64)
            return real_fopen64(pathname, mode);
        if (real_fopen)
            return real_fopen(pathname, mode);
        errno = ENOSYS;
        return NULL;
    }

    char resolved[PATH_MAX];
    if (resolve_path(pathname, resolved) != 0) {
        refuse_unresolved(AT_FDCWD, pathname, is_write_fopen(mode), "fopen64");
        return NULL;
    }

    char reason[512];
    if (check_path(resolved, is_write_fopen(mode), reason, sizeof(reason)) != 0) {
        report_blocked(pathname, "fopen64", reason);
        errno = EACCES;
        return NULL;
    }

    if (real_fopen64)
        return real_fopen64(resolved, mode);
    if (real_fopen)
        return real_fopen(resolved, mode);
    errno = ENOSYS;
    return NULL;
}

/* ------------------------------------------------------------------ */
/* *at family variants                                                 */
/* ------------------------------------------------------------------ */

int unlinkat(int dirfd, const char *pathname, int flags)
{
    if (!ensure_init()) {
        if (real_unlinkat)
            return real_unlinkat(dirfd, pathname, flags);
        errno = ENOSYS;
        return -1;
    }

    char resolved[PATH_MAX];
    if (resolve_openat_path(dirfd, pathname, resolved) != 0) {
        return refuse_unresolved(dirfd, pathname, 1, "unlinkat");
    }

    char reason[512];
    if (check_path(resolved, 1 /* always write */, reason, sizeof(reason)) != 0) {
        report_blocked(pathname, "unlinkat", reason);
        errno = EACCES;
        return -1;
    }

    if (!real_unlinkat) { errno = ENOSYS; return -1; }
    return real_unlinkat(dirfd, resolved, flags);
}

int renameat(int olddirfd, const char *oldpath,
             int newdirfd, const char *newpath)
{
    if (!ensure_init()) {
        if (real_renameat)
            return real_renameat(olddirfd, oldpath, newdirfd, newpath);
        errno = ENOSYS;
        return -1;
    }

    char resolved_old[PATH_MAX];
    char resolved_new[PATH_MAX];
    char reason[512];

    if (resolve_openat_path(olddirfd, oldpath, resolved_old) != 0) {
        return refuse_unresolved(olddirfd, oldpath, 1, "renameat");
    }
    if (check_path(resolved_old, 1, reason, sizeof(reason)) != 0) {
        report_blocked(oldpath, "renameat", reason);
        errno = EACCES;
        return -1;
    }

    if (resolve_openat_path(newdirfd, newpath, resolved_new) != 0) {
        return refuse_unresolved(newdirfd, newpath, 1, "renameat");
    }
    if (check_path(resolved_new, 1, reason, sizeof(reason)) != 0) {
        report_blocked(newpath, "renameat", reason);
        errno = EACCES;
        return -1;
    }

    if (!real_renameat) { errno = ENOSYS; return -1; }
    return real_renameat(olddirfd, resolved_old, newdirfd, resolved_new);
}

int renameat2(int olddirfd, const char *oldpath,
              int newdirfd, const char *newpath, unsigned int flags)
{
    if (!ensure_init()) {
        if (real_renameat2)
            return real_renameat2(olddirfd, oldpath, newdirfd, newpath, flags);
        errno = ENOSYS;
        return -1;
    }

    char resolved_old[PATH_MAX];
    char resolved_new[PATH_MAX];
    char reason[512];

    if (resolve_openat_path(olddirfd, oldpath, resolved_old) != 0) {
        return refuse_unresolved(olddirfd, oldpath, 1, "renameat2");
    }
    if (check_path(resolved_old, 1, reason, sizeof(reason)) != 0) {
        report_blocked(oldpath, "renameat2", reason);
        errno = EACCES;
        return -1;
    }

    if (resolve_openat_path(newdirfd, newpath, resolved_new) != 0) {
        return refuse_unresolved(newdirfd, newpath, 1, "renameat2");
    }
    if (check_path(resolved_new, 1, reason, sizeof(reason)) != 0) {
        report_blocked(newpath, "renameat2", reason);
        errno = EACCES;
        return -1;
    }

    if (real_renameat2)
        return real_renameat2(olddirfd, resolved_old, newdirfd, resolved_new, flags);
    errno = ENOSYS;
    return -1;
}

int mkdirat(int dirfd, const char *pathname, mode_t mode)
{
    if (!ensure_init()) {
        if (real_mkdirat)
            return real_mkdirat(dirfd, pathname, mode);
        errno = ENOSYS;
        return -1;
    }

    char resolved[PATH_MAX];
    char trimmed[PATH_MAX];
    const char *target = without_trailing_slash(pathname, trimmed);
    /* A resolved path that is still a symlink is a dangling one. */
    if (resolve_openat_path(dirfd, target, resolved) != 0 ||
        (target != pathname && is_symlink(resolved))) {
        return refuse_unresolved(dirfd, pathname, 1, "mkdirat");
    }

    char reason[512];
    if (check_path(resolved, 1 /* always write */, reason, sizeof(reason)) != 0) {
        report_blocked(pathname, "mkdirat", reason);
        errno = EACCES;
        return -1;
    }

    if (!real_mkdirat) { errno = ENOSYS; return -1; }
    return real_mkdirat(dirfd, resolved, mode);
}

int symlinkat(const char *target, int newdirfd, const char *linkpath)
{
    if (!ensure_init()) {
        if (real_symlinkat)
            return real_symlinkat(target, newdirfd, linkpath);
        errno = ENOSYS;
        return -1;
    }

    /* Resolve the linkpath (where the symlink is created), always write. */
    char resolved[PATH_MAX];
    if (resolve_openat_path(newdirfd, linkpath, resolved) != 0) {
        return refuse_unresolved(newdirfd, linkpath, 1, "symlinkat");
    }

    char reason[512];
    if (check_path(resolved, 1 /* always write */, reason, sizeof(reason)) != 0) {
        report_blocked(linkpath, "symlinkat", reason);
        errno = EACCES;
        return -1;
    }

    /* Check target — resolve relative targets against linkpath's parent directory. */
    char resolved_target[PATH_MAX];
    if (target[0] == '/') {
        /* Absolute target — resolve directly. */
        if (resolve_path(target, resolved_target) != 0) {
            report_blocked(target, "symlinkat", "target path resolution failed");
            errno = EACCES;
            return -1;
        }
    } else {
        /* Relative target — resolve against linkpath's parent. */
        char link_parent[PATH_MAX];
        strncpy(link_parent, resolved, PATH_MAX - 1);
        link_parent[PATH_MAX - 1] = '\0';
        char *slash = strrchr(link_parent, '/');
        if (slash) *slash = '\0';
        char full_target[PATH_MAX];
        /* snprintf truncates safely + null-terminates by design; suppress the
         * pedantic format-truncation diagnostic that modern GCC -Werror raises. */
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wformat-truncation"
        snprintf(full_target, PATH_MAX, "%s/%s", link_parent, target);
#pragma GCC diagnostic pop
        if (resolve_path(full_target, resolved_target) != 0) {
            report_blocked(target, "symlinkat", "target path resolution failed");
            errno = EACCES;
            return -1;
        }
    }
    char target_reason[512];
    if (check_path(resolved_target, 0 /* read */, target_reason, sizeof(target_reason)) != 0) {
        report_blocked(target, "symlinkat", target_reason);
        errno = EACCES;
        return -1;
    }

    if (!real_symlinkat) { errno = ENOSYS; return -1; }
    /* Create the link at the resolved linkpath (TOCTOU). target is the link's
     * CONTENTS, not a path to act on, so it is passed through unchanged. */
    return real_symlinkat(target, newdirfd, resolved);
}

int linkat(int olddirfd, const char *oldpath,
           int newdirfd, const char *newpath, int flags)
{
    if (!ensure_init()) {
        if (real_linkat)
            return real_linkat(olddirfd, oldpath, newdirfd, newpath, flags);
        errno = ENOSYS;
        return -1;
    }

    char resolved_old[PATH_MAX];
    char resolved_new[PATH_MAX];
    char reason[512];

    if (resolve_openat_path(olddirfd, oldpath, resolved_old) != 0) {
        return refuse_unresolved(olddirfd, oldpath, 1, "linkat");
    }
    if (check_path(resolved_old, 1, reason, sizeof(reason)) != 0) {
        report_blocked(oldpath, "linkat", reason);
        errno = EACCES;
        return -1;
    }

    if (resolve_openat_path(newdirfd, newpath, resolved_new) != 0) {
        return refuse_unresolved(newdirfd, newpath, 1, "linkat");
    }
    if (check_path(resolved_new, 1, reason, sizeof(reason)) != 0) {
        report_blocked(newpath, "linkat", reason);
        errno = EACCES;
        return -1;
    }

    if (!real_linkat) { errno = ENOSYS; return -1; }
    return real_linkat(olddirfd, resolved_old, newdirfd, resolved_new, flags);
}

/* ------------------------------------------------------------------ */
/* Other important functions                                           */
/* ------------------------------------------------------------------ */

int creat(const char *pathname, mode_t mode)
{
    if (!ensure_init()) {
        if (real_creat)
            return real_creat(pathname, mode);
        if (real_open)
            return real_open(pathname, O_CREAT | O_WRONLY | O_TRUNC, mode);
        errno = ENOSYS;
        return -1;
    }

    char resolved[PATH_MAX];
    if (resolve_path(pathname, resolved) != 0) {
        return refuse_unresolved(AT_FDCWD, pathname, 1, "creat");
    }

    char reason[512];
    if (check_path(resolved, 1 /* always write */, reason, sizeof(reason)) != 0) {
        report_blocked(pathname, "creat", reason);
        errno = EACCES;
        return -1;
    }

    if (real_creat)
        return real_creat(resolved, mode);
    if (real_open)
        return real_open(resolved, O_CREAT | O_WRONLY | O_TRUNC, mode);
    errno = ENOSYS;
    return -1;
}

int symlink(const char *target, const char *linkpath)
{
    if (!ensure_init()) {
        if (real_symlink)
            return real_symlink(target, linkpath);
        errno = ENOSYS;
        return -1;
    }

    /* Resolve the linkpath (where the symlink is created), always write. */
    char resolved[PATH_MAX];
    if (resolve_path(linkpath, resolved) != 0) {
        return refuse_unresolved(AT_FDCWD, linkpath, 1, "symlink");
    }

    char reason[512];
    if (check_path(resolved, 1 /* always write */, reason, sizeof(reason)) != 0) {
        report_blocked(linkpath, "symlink", reason);
        errno = EACCES;
        return -1;
    }

    /* Check target — resolve relative targets against linkpath's parent directory. */
    char resolved_target[PATH_MAX];
    if (target[0] == '/') {
        /* Absolute target — resolve directly. */
        if (resolve_path(target, resolved_target) != 0) {
            report_blocked(target, "symlink", "target path resolution failed");
            errno = EACCES;
            return -1;
        }
    } else {
        /* Relative target — resolve against linkpath's parent. */
        char link_parent[PATH_MAX];
        strncpy(link_parent, resolved, PATH_MAX - 1);
        link_parent[PATH_MAX - 1] = '\0';
        char *slash = strrchr(link_parent, '/');
        if (slash) *slash = '\0';
        char full_target[PATH_MAX];
        /* snprintf truncates safely + null-terminates by design; suppress the
         * pedantic format-truncation diagnostic that modern GCC -Werror raises. */
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wformat-truncation"
        snprintf(full_target, PATH_MAX, "%s/%s", link_parent, target);
#pragma GCC diagnostic pop
        if (resolve_path(full_target, resolved_target) != 0) {
            report_blocked(target, "symlink", "target path resolution failed");
            errno = EACCES;
            return -1;
        }
    }
    char target_reason[512];
    if (check_path(resolved_target, 0 /* read */, target_reason, sizeof(target_reason)) != 0) {
        report_blocked(target, "symlink", target_reason);
        errno = EACCES;
        return -1;
    }

    if (!real_symlink) { errno = ENOSYS; return -1; }
    /* Create the link at the resolved linkpath (TOCTOU). target is the link's
     * CONTENTS, not a path to act on, so it is passed through unchanged. */
    return real_symlink(target, resolved);
}

int link(const char *oldpath, const char *newpath)
{
    if (!ensure_init()) {
        if (real_link) return real_link(oldpath, newpath);
        errno = ENOSYS;
        return -1;
    }

    char resolved_old[PATH_MAX];
    char resolved_new[PATH_MAX];
    char reason[512];

    if (resolve_path(oldpath, resolved_old) != 0) {
        return refuse_unresolved(AT_FDCWD, oldpath, 1, "link");
    }
    if (check_path(resolved_old, 1, reason, sizeof(reason)) != 0) {
        report_blocked(oldpath, "link", reason);
        errno = EACCES;
        return -1;
    }

    if (resolve_path(newpath, resolved_new) != 0) {
        return refuse_unresolved(AT_FDCWD, newpath, 1, "link");
    }
    if (check_path(resolved_new, 1, reason, sizeof(reason)) != 0) {
        report_blocked(newpath, "link", reason);
        errno = EACCES;
        return -1;
    }

    if (!real_link) { errno = ENOSYS; return -1; }
    return real_link(resolved_old, resolved_new);
}

int chmod(const char *pathname, mode_t mode)
{
    if (!ensure_init()) {
        if (real_chmod) return real_chmod(pathname, mode);
        errno = ENOSYS;
        return -1;
    }

    char resolved[PATH_MAX];
    if (resolve_path(pathname, resolved) != 0) {
        report_blocked(pathname, "chmod", "path resolution failed");
        errno = EACCES;
        return -1;
    }

    char reason[512];
    if (check_path(resolved, 1 /* always write */, reason, sizeof(reason)) != 0) {
        report_blocked(pathname, "chmod", reason);
        errno = EACCES;
        return -1;
    }

    if (!real_chmod) { errno = ENOSYS; return -1; }
    return real_chmod(resolved, mode);
}

int fchmod(int fd, mode_t mode)
{
    if (!ensure_init()) {
        if (real_fchmod) return real_fchmod(fd, mode);
        errno = ENOSYS;
        return -1;
    }

    char resolved[PATH_MAX];
    if (resolve_fd_path(fd, resolved) != 0) {
        if (fcntl(fd, F_GETFD) == -1 && errno == EBADF) {
            return -1;
        }
        report_blocked("(fd)", "fchmod", "fd path resolution failed");
        errno = EACCES;
        return -1;
    }

    if (!fd_target_is_path(resolved)) {
        if (real_fchmod) return real_fchmod(fd, mode);
        errno = ENOSYS;
        return -1;
    }

    char reason[512];
    if (check_path(resolved, 1 /* always write */, reason, sizeof(reason)) != 0) {
        report_blocked(resolved, "fchmod", reason);
        errno = EACCES;
        return -1;
    }

    if (!real_fchmod) { errno = ENOSYS; return -1; }
    return real_fchmod(fd, mode);
}

int fchmodat(int dirfd, const char *pathname, mode_t mode, int flags)
{
    if (!ensure_init()) {
        if (real_fchmodat) return real_fchmodat(dirfd, pathname, mode, flags);
        errno = ENOSYS;
        return -1;
    }

    if (is_null_pathname(pathname)) {
        if (real_fchmodat) return real_fchmodat(dirfd, pathname, mode, flags);
        errno = EFAULT;
        return -1;
    }

    char resolved[PATH_MAX];
    if (pathname[0] == '\0' && (flags & AT_EMPTY_PATH)) {
        if (resolve_fd_path(dirfd, resolved) != 0) {
            if (fcntl(dirfd, F_GETFD) == -1 && errno == EBADF) {
                return -1;
            }
            report_blocked("(fd)", "fchmodat", "fd path resolution failed");
            errno = EACCES;
            return -1;
        }
    } else if (flags & AT_SYMLINK_NOFOLLOW) {
        if (resolve_openat_lstat_path(dirfd, pathname, resolved) != 0) {
            report_blocked(pathname, "fchmodat", "path resolution failed");
            errno = EACCES;
            return -1;
        }
    } else if (resolve_openat_path(dirfd, pathname, resolved) != 0) {
        report_blocked(pathname, "fchmodat", "path resolution failed");
        errno = EACCES;
        return -1;
    }

    if (!fd_target_is_path(resolved)) {
        if (real_fchmodat) return real_fchmodat(dirfd, pathname, mode, flags);
        errno = ENOSYS;
        return -1;
    }

    char reason[512];
    if (check_path(resolved, 1 /* always write */, reason, sizeof(reason)) != 0) {
        report_blocked((pathname[0] == '\0' && (flags & AT_EMPTY_PATH)) ? "(fd)" : pathname,
                       "fchmodat", reason);
        errno = EACCES;
        return -1;
    }

    if (!real_fchmodat) { errno = ENOSYS; return -1; }
    if (pathname[0] == '\0' && (flags & AT_EMPTY_PATH))
        return real_fchmodat(dirfd, pathname, mode, flags);
    return real_fchmodat(AT_FDCWD, resolved, mode, flags & ~AT_EMPTY_PATH);
}

int chown(const char *pathname, uid_t owner, gid_t group)
{
    if (!ensure_init()) {
        if (real_chown) return real_chown(pathname, owner, group);
        errno = ENOSYS;
        return -1;
    }

    char resolved[PATH_MAX];
    if (resolve_path(pathname, resolved) != 0) {
        report_blocked(pathname, "chown", "path resolution failed");
        errno = EACCES;
        return -1;
    }

    char reason[512];
    if (check_path(resolved, 1 /* always write */, reason, sizeof(reason)) != 0) {
        report_blocked(pathname, "chown", reason);
        errno = EACCES;
        return -1;
    }

    if (!real_chown) { errno = ENOSYS; return -1; }
    return real_chown(resolved, owner, group);
}

int fchown(int fd, uid_t owner, gid_t group)
{
    if (!ensure_init()) {
        if (real_fchown) return real_fchown(fd, owner, group);
        errno = ENOSYS;
        return -1;
    }

    char resolved[PATH_MAX];
    if (resolve_fd_path(fd, resolved) != 0) {
        if (fcntl(fd, F_GETFD) == -1 && errno == EBADF) {
            return -1;
        }
        report_blocked("(fd)", "fchown", "fd path resolution failed");
        errno = EACCES;
        return -1;
    }

    if (!fd_target_is_path(resolved)) {
        if (real_fchown) return real_fchown(fd, owner, group);
        errno = ENOSYS;
        return -1;
    }

    char reason[512];
    if (check_path(resolved, 1 /* always write */, reason, sizeof(reason)) != 0) {
        report_blocked(resolved, "fchown", reason);
        errno = EACCES;
        return -1;
    }

    if (!real_fchown) { errno = ENOSYS; return -1; }
    return real_fchown(fd, owner, group);
}

int fchownat(int dirfd, const char *pathname, uid_t owner, gid_t group, int flags)
{
    if (!ensure_init()) {
        if (real_fchownat) return real_fchownat(dirfd, pathname, owner, group, flags);
        errno = ENOSYS;
        return -1;
    }

    if (is_null_pathname(pathname)) {
        if (real_fchownat) return real_fchownat(dirfd, pathname, owner, group, flags);
        errno = EFAULT;
        return -1;
    }

    char resolved[PATH_MAX];
    if (pathname[0] == '\0' && (flags & AT_EMPTY_PATH)) {
        if (resolve_fd_path(dirfd, resolved) != 0) {
            if (fcntl(dirfd, F_GETFD) == -1 && errno == EBADF) {
                return -1;
            }
            report_blocked("(fd)", "fchownat", "fd path resolution failed");
            errno = EACCES;
            return -1;
        }
    } else if (flags & AT_SYMLINK_NOFOLLOW) {
        if (resolve_openat_lstat_path(dirfd, pathname, resolved) != 0) {
            report_blocked(pathname, "fchownat", "path resolution failed");
            errno = EACCES;
            return -1;
        }
    } else if (resolve_openat_path(dirfd, pathname, resolved) != 0) {
        report_blocked(pathname, "fchownat", "path resolution failed");
        errno = EACCES;
        return -1;
    }

    if (!fd_target_is_path(resolved)) {
        if (real_fchownat) return real_fchownat(dirfd, pathname, owner, group, flags);
        errno = ENOSYS;
        return -1;
    }

    char reason[512];
    if (check_path(resolved, 1 /* always write */, reason, sizeof(reason)) != 0) {
        report_blocked((pathname[0] == '\0' && (flags & AT_EMPTY_PATH)) ? "(fd)" : pathname,
                       "fchownat", reason);
        errno = EACCES;
        return -1;
    }

    if (!real_fchownat) { errno = ENOSYS; return -1; }
    if (pathname[0] == '\0' && (flags & AT_EMPTY_PATH))
        return real_fchownat(dirfd, pathname, owner, group, flags);
    return real_fchownat(AT_FDCWD, resolved, owner, group, flags & ~AT_EMPTY_PATH);
}

int truncate(const char *pathname, off_t length)
{
    if (!ensure_init()) {
        if (real_truncate) return real_truncate(pathname, length);
        errno = ENOSYS;
        return -1;
    }

    char resolved[PATH_MAX];
    if (resolve_path(pathname, resolved) != 0) {
        report_blocked(pathname, "truncate", "path resolution failed");
        errno = EACCES;
        return -1;
    }

    char reason[512];
    if (check_path(resolved, 1 /* always write */, reason, sizeof(reason)) != 0) {
        report_blocked(pathname, "truncate", reason);
        errno = EACCES;
        return -1;
    }

    if (!real_truncate) { errno = ENOSYS; return -1; }
    return real_truncate(resolved, length);
}

int futimens(int fd, const struct timespec times[2])
{
    if (!ensure_init()) {
        if (real_futimens) return real_futimens(fd, times);
        errno = ENOSYS;
        return -1;
    }

    char resolved[PATH_MAX];
    if (resolve_fd_path(fd, resolved) != 0) {
        if (fcntl(fd, F_GETFD) == -1 && errno == EBADF) {
            return -1;
        }
        report_blocked("(fd)", "futimens", "fd path resolution failed");
        errno = EACCES;
        return -1;
    }

    if (!fd_target_is_path(resolved)) {
        if (real_futimens) return real_futimens(fd, times);
        errno = ENOSYS;
        return -1;
    }

    char reason[512];
    if (check_path(resolved, 1 /* always write */, reason, sizeof(reason)) != 0) {
        report_blocked(resolved, "futimens", reason);
        errno = EACCES;
        return -1;
    }

    if (!real_futimens) { errno = ENOSYS; return -1; }
    return real_futimens(fd, times);
}

int utimensat(int dirfd, const char *pathname, const struct timespec times[2], int flags)
{
    if (!ensure_init()) {
        if (real_utimensat) return real_utimensat(dirfd, pathname, times, flags);
        errno = ENOSYS;
        return -1;
    }

    if (is_null_pathname(pathname)) {
        if (real_utimensat) return real_utimensat(dirfd, pathname, times, flags);
        errno = EFAULT;
        return -1;
    }

    char resolved[PATH_MAX];
    if (pathname[0] == '\0' && (flags & AT_EMPTY_PATH)) {
        if (resolve_fd_path(dirfd, resolved) != 0) {
            if (fcntl(dirfd, F_GETFD) == -1 && errno == EBADF) {
                return -1;
            }
            report_blocked("(fd)", "utimensat", "fd path resolution failed");
            errno = EACCES;
            return -1;
        }
    } else if (flags & AT_SYMLINK_NOFOLLOW) {
        if (resolve_openat_lstat_path(dirfd, pathname, resolved) != 0) {
            report_blocked(pathname, "utimensat", "path resolution failed");
            errno = EACCES;
            return -1;
        }
    } else if (resolve_openat_path(dirfd, pathname, resolved) != 0) {
        report_blocked(pathname, "utimensat", "path resolution failed");
        errno = EACCES;
        return -1;
    }

    if (!fd_target_is_path(resolved)) {
        if (real_utimensat) return real_utimensat(dirfd, pathname, times, flags);
        errno = ENOSYS;
        return -1;
    }

    char reason[512];
    if (check_path(resolved, 1 /* always write */, reason, sizeof(reason)) != 0) {
        report_blocked((pathname[0] == '\0' && (flags & AT_EMPTY_PATH)) ? "(fd)" : pathname,
                       "utimensat", reason);
        errno = EACCES;
        return -1;
    }

    if (!real_utimensat) { errno = ENOSYS; return -1; }
    if (pathname[0] == '\0' && (flags & AT_EMPTY_PATH))
        return real_utimensat(dirfd, pathname, times, flags);
    return real_utimensat(AT_FDCWD, resolved, times, flags & ~AT_EMPTY_PATH);
}

/* ------------------------------------------------------------------ */
/* chdir family                                                        */
/* ------------------------------------------------------------------ */

int chdir(const char *path)
{
    if (!ensure_init()) {
        if (real_chdir) return real_chdir(path);
        errno = ENOSYS;
        return -1;
    }

    char resolved[PATH_MAX];
    if (resolve_path(path, resolved) != 0) {
        return refuse_unresolved(AT_FDCWD, path, 0, "chdir");
    }

    char reason[512];
    if (check_path(resolved, 0 /* read */, reason, sizeof(reason)) != 0) {
        report_blocked(path, "chdir", reason);
        errno = EACCES;
        return -1;
    }

    if (!real_chdir) { errno = ENOSYS; return -1; }
    return real_chdir(path);
}

int fchdir(int fd)
{
    if (!ensure_init()) {
        if (real_fchdir) return real_fchdir(fd);
        errno = ENOSYS;
        return -1;
    }

    /* Resolve fd to path via /proc/self/fd/ */
    if (!real_readlink) {
        errno = EACCES;
        return -1;
    }
    char fd_link[64], resolved[PATH_MAX];
    snprintf(fd_link, sizeof(fd_link), "/proc/self/fd/%d", fd);
    ssize_t len = real_readlink(fd_link, resolved, sizeof(resolved) - 1);
    if (len < 0) {
        report_blocked("(unknown fd)", "fchdir", "fd resolution failed");
        errno = EACCES;
        return -1;
    }
    resolved[len] = '\0';

    char reason[512];
    if (check_path(resolved, 0 /* read */, reason, sizeof(reason)) != 0) {
        report_blocked(resolved, "fchdir", reason);
        errno = EACCES;
        return -1;
    }

    if (!real_fchdir) { errno = ENOSYS; return -1; }
    return real_fchdir(fd);
}

/* ------------------------------------------------------------------ */
/* stat family (path enumeration prevention)                           */
/* ------------------------------------------------------------------ */

/*
 * The stat family is intercepted to prevent path enumeration outside the
 * allowed tree. Denied calls return ENOENT (not EACCES) so that an attacker
 * cannot distinguish "denied" from "does not exist".
 *
 * faccessat and readlinkat return EACCES, consistent with the existing
 * access() and readlink() hooks.
 *
 * On older glibc, stat() is routed through __xstat(vers, path, buf).
 * We intercept both the modern symbols (stat/lstat/fstatat) and the legacy
 * wrapper symbols (__xstat/__lxstat/__fxstatat). dlsym(RTLD_NEXT, ...)
 * returns NULL for symbols that do not exist on the running system;
 * each hook checks its real pointer before calling and returns ENOSYS
 * if neither symbol is available.
 *
 * statx(2) is guarded by #ifdef __NR_statx since it requires kernel ≥4.11
 * and glibc ≥2.28.
 *
 * lstat interception uses resolve_lstat_path() which resolves only the
 * parent directory, preserving the symlink-no-follow semantics of lstat.
 */

/* New typedefs — stat family */
typedef int    (*real_stat_t)(const char *, struct stat *);
typedef int    (*real_lstat_t)(const char *, struct stat *);
typedef int    (*real_fstat_t)(int, struct stat *);
typedef int    (*real_fstatat_t)(int, const char *, struct stat *, int);
typedef int    (*real_faccessat_t)(int, const char *, int, int);
typedef ssize_t (*real_readlinkat_t)(int, const char *, char *, size_t);

#ifdef __linux__
typedef int    (*real_stat64_t)(const char *, struct stat64 *);
typedef int    (*real_lstat64_t)(const char *, struct stat64 *);
typedef int    (*real_fstat64_t)(int, struct stat64 *);
#endif

/* Legacy glibc wrappers (__xstat/__lxstat/__fxstatat) */
typedef int    (*real___xstat_t)(int, const char *, struct stat *);
typedef int    (*real___lxstat_t)(int, const char *, struct stat *);
typedef int    (*real___fxstatat_t)(int, int, const char *, struct stat *, int);

static real_stat_t       real_stat;
static real_lstat_t      real_lstat;
static real_fstat_t      real_fstat;
static real_fstatat_t    real_fstatat;
static real_faccessat_t  real_faccessat;
static real_readlinkat_t real_readlinkat;

#ifdef __linux__
static real_stat64_t     real_stat64;
static real_lstat64_t    real_lstat64;
static real_fstat64_t    real_fstat64;
#endif

static real___xstat_t    real___xstat;
static real___lxstat_t   real___lxstat;
static real___fxstatat_t real___fxstatat;

/* One-time init for stat family pointers.
 * Called lazily on first use; thread-safe via pthread_once (shares g_init_once). */
static void fence_init_stat(void)
{
    real_stat      = (real_stat_t)dlsym(RTLD_NEXT, "stat");
    real_lstat     = (real_lstat_t)dlsym(RTLD_NEXT, "lstat");
    real_fstat     = (real_fstat_t)dlsym(RTLD_NEXT, "fstat");
    real_fstatat   = (real_fstatat_t)dlsym(RTLD_NEXT, "fstatat");
    real_faccessat = (real_faccessat_t)dlsym(RTLD_NEXT, "faccessat");
    real_readlinkat = (real_readlinkat_t)dlsym(RTLD_NEXT, "readlinkat");

#ifdef __linux__
    real_stat64  = (real_stat64_t)dlsym(RTLD_NEXT, "stat64");
    real_lstat64 = (real_lstat64_t)dlsym(RTLD_NEXT, "lstat64");
    real_fstat64 = (real_fstat64_t)dlsym(RTLD_NEXT, "fstat64");
#endif

    real___xstat    = (real___xstat_t)dlsym(RTLD_NEXT, "__xstat");
    real___lxstat   = (real___lxstat_t)dlsym(RTLD_NEXT, "__lxstat");
    real___fxstatat = (real___fxstatat_t)dlsym(RTLD_NEXT, "__fxstatat");
}

static pthread_once_t g_stat_init_once = PTHREAD_ONCE_INIT;

static int ensure_stat_init(void)
{
    pthread_once(&g_init_once, fence_init);   /* main init first */
    pthread_once(&g_stat_init_once, fence_init_stat);
    return g_config.initialized;
}

static int resolve_fd_path(int fd, char *resolved)
{
    if (!real_readlink)
        return -1;

    char fdpath[64];
    snprintf(fdpath, sizeof(fdpath), "/proc/self/fd/%d", fd);
    ssize_t n = real_readlink(fdpath, resolved, PATH_MAX - 1);
    if (n <= 0)
        return -1;
    resolved[n] = '\0';
    return 0;
}

static int fd_target_is_path(const char *resolved)
{
    if (resolved == NULL || resolved[0] != '/')
        return 0;

    return strncmp(resolved, "socket:[", 8) != 0 &&
           strncmp(resolved, "pipe:[", 6) != 0 &&
           strncmp(resolved, "anon_inode:[", 12) != 0 &&
           strncmp(resolved, "/memfd:", 7) != 0;
}

/*
 * resolve_openat_lstat_path resolves a path for AT_SYMLINK_NOFOLLOW *at
 * operations: applies the same dirfd/absolute/relative logic as
 * resolve_openat_path, but then resolves only the parent directory
 * (does not follow the final symlink component).
 *
 * Returns 0 on success, -1 on failure.
 */
static int resolve_openat_lstat_path(int dirfd, const char *pathname, char *resolved)
{
    if (pathname[0] == '/' || dirfd == AT_FDCWD) {
        /* Already absolute or relative to cwd — delegate to resolve_lstat_path. */
        return resolve_lstat_path(pathname, resolved);
    }

    /* Relative to dirfd: read the dirfd path, build fullpath, then apply lstat resolution. */
    if (!real_readlink) return -1;

    char fdpath[64];
    char dirpath[PATH_MAX];
    snprintf(fdpath, sizeof(fdpath), "/proc/self/fd/%d", dirfd);
    ssize_t n = real_readlink(fdpath, dirpath, sizeof(dirpath) - 1);
    if (n <= 0)
        return -1;
    dirpath[n] = '\0';

    char fullpath[PATH_MAX];
    size_t dlen = (size_t)n;
    size_t plen = strlen(pathname);
    if (dlen + 1 + plen >= PATH_MAX)
        return -1;
    memcpy(fullpath, dirpath, dlen);
    fullpath[dlen] = '/';
    memcpy(fullpath + dlen + 1, pathname, plen + 1);

    return resolve_lstat_path(fullpath, resolved);
}

/*
 * resolve_lstat_path resolves a path for lstat — resolves the parent
 * directory via realpath but does NOT follow the final component (symlink
 * or otherwise). This preserves lstat's semantics of inspecting the link
 * itself rather than its target.
 *
 * Returns 0 on success, -1 on failure.
 */
static int resolve_lstat_path(const char *path, char *resolved)
{
    if (!real_realpath)
        return -1;

    char tmp[PATH_MAX];
    size_t pathlen = strlen(path);
    if (pathlen == 0 || pathlen >= PATH_MAX)
        return -1;
    memcpy(tmp, path, pathlen + 1);

    /* Strip trailing slashes (but keep root "/"). */
    size_t len = pathlen;
    while (len > 1 && tmp[len - 1] == '/')
        tmp[--len] = '\0';

    /* If relative, prepend cwd. */
    if (tmp[0] != '/') {
        char cwd[PATH_MAX];
        if (getcwd(cwd, sizeof(cwd)) == NULL)
            return -1;
        size_t cwdlen = strlen(cwd);
        if (cwdlen + 1 + len >= PATH_MAX)
            return -1;
        memmove(tmp + cwdlen + 1, tmp, len + 1);
        memcpy(tmp, cwd, cwdlen);
        tmp[cwdlen] = '/';
        len += cwdlen + 1;
    }

    /* Split at last slash. */
    char *last_slash = strrchr(tmp, '/');
    if (last_slash == NULL)
        return -1;

    const char *basename_part = last_slash + 1;
    size_t blen = strlen(basename_part);

    if (last_slash == tmp) {
        /* Parent is root "/". */
        if (1 + blen >= PATH_MAX)
            return -1;
        resolved[0] = '/';
        memcpy(resolved + 1, basename_part, blen + 1);
        return 0;
    }

    *last_slash = '\0';
    char parent_resolved[PATH_MAX];
    int ok = (real_realpath(tmp, parent_resolved) != NULL) ? 0 : -1;
    *last_slash = '/';
    if (ok != 0)
        return -1;

    size_t plen = strlen(parent_resolved);
    if (plen + 1 + blen >= PATH_MAX)
        return -1;
    memcpy(resolved, parent_resolved, plen);
    resolved[plen] = '/';
    memcpy(resolved + plen + 1, basename_part, blen + 1);
    return 0;
}

int stat(const char *pathname, struct stat *buf)
{
    if (!ensure_stat_init()) {
        if (real_stat) return real_stat(pathname, buf);
        errno = ENOSYS; return -1;
    }

    char resolved[PATH_MAX];
    if (resolve_path(pathname, resolved) != 0) {
        report_blocked(pathname, "stat", "path resolution failed");
        errno = ENOENT;
        return -1;
    }

    char reason[512];
    if (check_metadata_path(resolved, reason, sizeof(reason)) != 0) {
        report_blocked(pathname, "stat", reason);
        errno = ENOENT;
        return -1;
    }

    /* Use resolved (canonical absolute path) rather than the original pathname.
     * This closes the TOCTOU window: a symlink swap between check_path and the
     * real syscall cannot redirect the stat to a different kernel object. */
    if (real_stat) return real_stat(resolved, buf);
    errno = ENOSYS; return -1;
}

int lstat(const char *pathname, struct stat *buf)
{
    if (!ensure_stat_init()) {
        if (real_lstat) return real_lstat(pathname, buf);
        errno = ENOSYS; return -1;
    }

    /* Use resolve_lstat_path so we do not follow the final symlink component. */
    char resolved[PATH_MAX];
    if (resolve_lstat_path(pathname, resolved) != 0) {
        report_blocked(pathname, "lstat", "path resolution failed");
        errno = ENOENT;
        return -1;
    }

    char reason[512];
    if (check_metadata_path(resolved, reason, sizeof(reason)) != 0) {
        report_blocked(pathname, "lstat", reason);
        errno = ENOENT;
        return -1;
    }

    /* Use resolved (parent-canonical path, final component preserved) to close
     * the TOCTOU window.  lstat semantics are preserved: resolved retains the
     * symlink as the final component; the real call will stat the link itself. */
    if (real_lstat) return real_lstat(resolved, buf);
    errno = ENOSYS; return -1;
}

int fstat(int fd, struct stat *buf)
{
    if (!ensure_stat_init()) {
        if (real_fstat) return real_fstat(fd, buf);
        errno = ENOSYS; return -1;
    }

    char resolved[PATH_MAX];
    if (resolve_fd_path(fd, resolved) != 0) {
        report_blocked("(fd)", "fstat", "fd path resolution failed");
        errno = ENOENT;
        return -1;
    }

    if (!fd_target_is_path(resolved)) {
        if (real_fstat) return real_fstat(fd, buf);
        errno = ENOSYS; return -1;
    }

    char reason[512];
    if (check_metadata_path(resolved, reason, sizeof(reason)) != 0) {
        report_blocked(resolved, "fstat", reason);
        errno = ENOENT;
        return -1;
    }

    if (real_fstat) return real_fstat(fd, buf);
    errno = ENOSYS; return -1;
}

int fstatat(int dirfd, const char *pathname, struct stat *buf, int flags)
{
    if (!ensure_stat_init()) {
        if (real_fstatat) return real_fstatat(dirfd, pathname, buf, flags);
        errno = ENOSYS; return -1;
    }

    if (is_null_pathname(pathname)) {
        if (real_fstatat) return real_fstatat(dirfd, pathname, buf, flags);
        errno = EFAULT;
        return -1;
    }

    char resolved[PATH_MAX];
    /* AT_EMPTY_PATH: operates on dirfd itself — resolve from /proc/self/fd */
    if (pathname[0] == '\0' && (flags & AT_EMPTY_PATH)) {
        /* AT_EMPTY_PATH — check the fd itself */
        if (!real_readlink) { errno = EACCES; return -1; }
        char fdpath[64];
        snprintf(fdpath, sizeof(fdpath), "/proc/self/fd/%d", dirfd);
        ssize_t n = real_readlink(fdpath, resolved, sizeof(resolved) - 1);
        if (n <= 0) { errno = ENOENT; return -1; }
        resolved[n] = '\0';
    } else if (flags & AT_SYMLINK_NOFOLLOW) {
        /* lstat-like: resolve parent only, do not follow final symlink. */
        if (resolve_openat_lstat_path(dirfd, pathname, resolved) != 0) {
            report_blocked(pathname, "fstatat", "path resolution failed");
            errno = ENOENT;
            return -1;
        }
    } else {
        if (resolve_openat_path(dirfd, pathname, resolved) != 0) {
            report_blocked(pathname, "fstatat", "path resolution failed");
            errno = ENOENT;
            return -1;
        }
    }

    if (!fd_target_is_path(resolved)) {
        if (real_fstatat) return real_fstatat(dirfd, pathname, buf, flags);
        errno = ENOSYS; return -1;
    }

    char reason[512];
    if (check_metadata_path(resolved, reason, sizeof(reason)) != 0) {
        report_blocked((pathname[0] == '\0' && (flags & AT_EMPTY_PATH)) ? "(fd)" : pathname,
                       "fstatat", reason);
        errno = ENOENT;
        return -1;
    }

    /* Use resolved + AT_FDCWD.  Strip AT_EMPTY_PATH (only meaningful with
     * empty pathname + dirfd); AT_SYMLINK_NOFOLLOW is preserved so lstat-like
     * callers still get symlink metadata, not the target. */
    if (real_fstatat) return real_fstatat(AT_FDCWD, resolved, buf, flags & ~AT_EMPTY_PATH);
    errno = ENOSYS; return -1;
}

#ifdef __linux__
int stat64(const char *pathname, struct stat64 *buf)
{
    if (!ensure_stat_init()) {
        if (real_stat64) return real_stat64(pathname, buf);
        errno = ENOSYS; return -1;
    }

    char resolved[PATH_MAX];
    if (resolve_path(pathname, resolved) != 0) {
        report_blocked(pathname, "stat64", "path resolution failed");
        errno = ENOENT;
        return -1;
    }

    char reason[512];
    if (check_metadata_path(resolved, reason, sizeof(reason)) != 0) {
        report_blocked(pathname, "stat64", reason);
        errno = ENOENT;
        return -1;
    }

    if (real_stat64) return real_stat64(resolved, buf);
    errno = ENOSYS; return -1;
}

int lstat64(const char *pathname, struct stat64 *buf)
{
    if (!ensure_stat_init()) {
        if (real_lstat64) return real_lstat64(pathname, buf);
        errno = ENOSYS; return -1;
    }

    char resolved[PATH_MAX];
    if (resolve_lstat_path(pathname, resolved) != 0) {
        report_blocked(pathname, "lstat64", "path resolution failed");
        errno = ENOENT;
        return -1;
    }

    char reason[512];
    if (check_metadata_path(resolved, reason, sizeof(reason)) != 0) {
        report_blocked(pathname, "lstat64", reason);
        errno = ENOENT;
        return -1;
    }

    if (real_lstat64) return real_lstat64(resolved, buf);
    errno = ENOSYS; return -1;
}

int fstat64(int fd, struct stat64 *buf)
{
    if (!ensure_stat_init()) {
        if (real_fstat64) return real_fstat64(fd, buf);
        errno = ENOSYS; return -1;
    }

    char resolved[PATH_MAX];
    if (resolve_fd_path(fd, resolved) != 0) {
        report_blocked("(fd)", "fstat64", "fd path resolution failed");
        errno = ENOENT;
        return -1;
    }

    if (!fd_target_is_path(resolved)) {
        if (real_fstat64) return real_fstat64(fd, buf);
        errno = ENOSYS; return -1;
    }

    char reason[512];
    if (check_metadata_path(resolved, reason, sizeof(reason)) != 0) {
        report_blocked(resolved, "fstat64", reason);
        errno = ENOENT;
        return -1;
    }

    if (real_fstat64) return real_fstat64(fd, buf);
    errno = ENOSYS; return -1;
}
#endif

int faccessat(int dirfd, const char *pathname, int amode, int flags)
{
    if (!ensure_stat_init()) {
        if (real_faccessat) return real_faccessat(dirfd, pathname, amode, flags);
        errno = ENOSYS; return -1;
    }

    char resolved[PATH_MAX];
    if (resolve_openat_path(dirfd, pathname, resolved) != 0) {
        return refuse_unresolved(dirfd, pathname, (amode & W_OK) != 0, "faccessat");
    }

    int is_write = (amode & W_OK) ? 1 : 0;
    char reason[512];
    if (check_path(resolved, is_write, reason, sizeof(reason)) != 0) {
        report_blocked(pathname, "faccessat", reason);
        errno = EACCES;
        return -1;
    }

    if (real_faccessat) return real_faccessat(AT_FDCWD, resolved, amode, flags);
    errno = ENOSYS; return -1;
}

ssize_t readlinkat(int dirfd, const char *pathname, char *buf, size_t bufsiz)
{
    if (!ensure_stat_init()) {
        if (real_readlinkat) return real_readlinkat(dirfd, pathname, buf, bufsiz);
        errno = ENOSYS; return -1;
    }

    char resolved[PATH_MAX];
    /* readlinkat reads the symlink itself — do not follow the final component. */
    if (resolve_openat_lstat_path(dirfd, pathname, resolved) != 0) {
        return refuse_unresolved(dirfd, pathname, 0, "readlinkat");
    }

    char reason[512];
    if (check_path(resolved, 0 /* read */, reason, sizeof(reason)) != 0) {
        report_blocked(pathname, "readlinkat", reason);
        errno = EACCES;
        return -1;
    }

    if (real_readlinkat) return real_readlinkat(AT_FDCWD, resolved, buf, bufsiz);
    errno = ENOSYS; return -1;
}

/* ------------------------------------------------------------------ */
/* Legacy glibc stat wrappers (__xstat/__lxstat/__fxstatat)            */
/* ------------------------------------------------------------------ */

/*
 * On glibc < 2.33, user-space stat() calls are compiled to __xstat(vers, path, buf).
 * We intercept these for older glibc compatibility. On modern glibc these
 * symbols may not exist; dlsym returns NULL and the hooks are no-ops.
 */

int __xstat(int vers, const char *pathname, struct stat *buf)
{
    if (!ensure_stat_init()) {
        if (real___xstat) return real___xstat(vers, pathname, buf);
        if (real_stat) return real_stat(pathname, buf);
        errno = ENOSYS; return -1;
    }

    char resolved[PATH_MAX];
    if (resolve_path(pathname, resolved) != 0) {
        report_blocked(pathname, "__xstat", "path resolution failed");
        errno = ENOENT;
        return -1;
    }

    char reason[512];
    if (check_metadata_path(resolved, reason, sizeof(reason)) != 0) {
        report_blocked(pathname, "__xstat", reason);
        errno = ENOENT;
        return -1;
    }

    if (real___xstat) return real___xstat(vers, resolved, buf);
    if (real_stat) return real_stat(resolved, buf);
    errno = ENOSYS; return -1;
}

int __lxstat(int vers, const char *pathname, struct stat *buf)
{
    if (!ensure_stat_init()) {
        if (real___lxstat) return real___lxstat(vers, pathname, buf);
        if (real_lstat) return real_lstat(pathname, buf);
        errno = ENOSYS; return -1;
    }

    char resolved[PATH_MAX];
    if (resolve_lstat_path(pathname, resolved) != 0) {
        report_blocked(pathname, "__lxstat", "path resolution failed");
        errno = ENOENT;
        return -1;
    }

    char reason[512];
    if (check_metadata_path(resolved, reason, sizeof(reason)) != 0) {
        report_blocked(pathname, "__lxstat", reason);
        errno = ENOENT;
        return -1;
    }

    if (real___lxstat) return real___lxstat(vers, resolved, buf);
    if (real_lstat) return real_lstat(resolved, buf);
    errno = ENOSYS; return -1;
}

int __fxstatat(int vers, int dirfd, const char *pathname, struct stat *buf, int flags)
{
    if (!ensure_stat_init()) {
        if (real___fxstatat) return real___fxstatat(vers, dirfd, pathname, buf, flags);
        if (real_fstatat) return real_fstatat(dirfd, pathname, buf, flags);
        errno = ENOSYS; return -1;
    }

    if (is_null_pathname(pathname)) {
        if (real___fxstatat) return real___fxstatat(vers, dirfd, pathname, buf, flags);
        if (real_fstatat) return real_fstatat(dirfd, pathname, buf, flags);
        errno = EFAULT;
        return -1;
    }

    char resolved[PATH_MAX];
    if (pathname[0] == '\0' && (flags & AT_EMPTY_PATH)) {
        /* AT_EMPTY_PATH: operates on dirfd itself — resolve from /proc/self/fd */
        if (!real_readlink) { errno = EACCES; return -1; }
        char fdpath[64];
        snprintf(fdpath, sizeof(fdpath), "/proc/self/fd/%d", dirfd);
        ssize_t n = real_readlink(fdpath, resolved, sizeof(resolved) - 1);
        if (n <= 0) { errno = ENOENT; return -1; }
        resolved[n] = '\0';
    } else if (flags & AT_SYMLINK_NOFOLLOW) {
        /* lstat-like: resolve parent only, do not follow final symlink. */
        if (resolve_openat_lstat_path(dirfd, pathname, resolved) != 0) {
            report_blocked(pathname, "__fxstatat", "path resolution failed");
            errno = ENOENT;
            return -1;
        }
    } else {
        if (resolve_openat_path(dirfd, pathname, resolved) != 0) {
            report_blocked(pathname, "__fxstatat", "path resolution failed");
            errno = ENOENT;
            return -1;
        }
    }

    if (!fd_target_is_path(resolved)) {
        if (real___fxstatat) return real___fxstatat(vers, dirfd, pathname, buf, flags);
        if (real_fstatat) return real_fstatat(dirfd, pathname, buf, flags);
        errno = ENOSYS; return -1;
    }

    char reason[512];
    if (check_metadata_path(resolved, reason, sizeof(reason)) != 0) {
        report_blocked((pathname[0] == '\0' && (flags & AT_EMPTY_PATH)) ? "(fd)" : pathname,
                       "__fxstatat", reason);
        errno = ENOENT;
        return -1;
    }

    if (real___fxstatat) return real___fxstatat(vers, AT_FDCWD, resolved, buf, flags & ~AT_EMPTY_PATH);
    if (real_fstatat) return real_fstatat(AT_FDCWD, resolved, buf, flags & ~AT_EMPTY_PATH);
    errno = ENOSYS; return -1;
}

/* ------------------------------------------------------------------ */
/* statx(2) — kernel 4.11+, glibc 2.28+                               */
/* ------------------------------------------------------------------ */

#if defined(__linux__) && defined(__NR_statx) && defined(STATX_BASIC_STATS)
typedef int (*real_statx_t)(int, const char *, int, unsigned int, struct statx *);
static real_statx_t real_statx;
static pthread_once_t g_statx_init_once = PTHREAD_ONCE_INIT;

static void fence_init_statx(void)
{
    real_statx = (real_statx_t)dlsym(RTLD_NEXT, "statx");
}

int statx(int dirfd, const char *pathname, int flags,
          unsigned int mask, struct statx *statxbuf)
{
    pthread_once(&g_statx_init_once, fence_init_statx);

    if (!ensure_stat_init()) {
        if (real_statx) return real_statx(dirfd, pathname, flags, mask, statxbuf);
        errno = ENOSYS; return -1;
    }

    if (is_null_pathname(pathname)) {
        if (real_statx) return real_statx(dirfd, pathname, flags, mask, statxbuf);
        errno = EFAULT;
        return -1;
    }

    char resolved[PATH_MAX];
    /* AT_EMPTY_PATH: operates on dirfd */
    if (pathname[0] == '\0' && (flags & AT_EMPTY_PATH)) {
        if (!real_readlink) { errno = EACCES; return -1; }
        char fdpath[64];
        snprintf(fdpath, sizeof(fdpath), "/proc/self/fd/%d", dirfd);
        ssize_t n = real_readlink(fdpath, resolved, sizeof(resolved) - 1);
        if (n <= 0) { errno = ENOENT; return -1; }
        resolved[n] = '\0';
    } else if (flags & AT_SYMLINK_NOFOLLOW) {
        /* lstat-like: resolve parent only, do not follow final symlink. */
        if (resolve_openat_lstat_path(dirfd, pathname, resolved) != 0) {
            report_blocked(pathname, "statx", "path resolution failed");
            errno = ENOENT;
            return -1;
        }
    } else {
        if (resolve_openat_path(dirfd, pathname, resolved) != 0) {
            report_blocked(pathname, "statx", "path resolution failed");
            errno = ENOENT;
            return -1;
        }
    }

    if (!fd_target_is_path(resolved)) {
        if (real_statx) return real_statx(dirfd, pathname, flags, mask, statxbuf);
        errno = ENOSYS; return -1;
    }

    char reason[512];
    if (check_metadata_path(resolved, reason, sizeof(reason)) != 0) {
        report_blocked((pathname[0] == '\0' && (flags & AT_EMPTY_PATH)) ? "(fd)" : pathname,
                       "statx", reason);
        errno = ENOENT;
        return -1;
    }

    if (real_statx) return real_statx(AT_FDCWD, resolved, flags & ~AT_EMPTY_PATH, mask, statxbuf);
    errno = ENOSYS; return -1;
}
#endif /* __linux__ && __NR_statx && STATX_BASIC_STATS */

/* ------------------------------------------------------------------ */
/* Network proxy AF_INET -> AF_UNIX bridge                             */
/* ------------------------------------------------------------------ */

static int bridge_expected_v4(const struct sockaddr_in *addr)
{
    struct in_addr expected;

    if (!g_config.proxy_bridge_enabled || !addr)
        return 0;
    if (inet_pton(AF_INET, g_config.proxy_tcp_host, &expected) != 1)
        return 0;
    return addr->sin_addr.s_addr == expected.s_addr &&
           ntohs(addr->sin_port) == g_config.proxy_tcp_port;
}

static int bridge_expected_v6(const struct sockaddr_in6 *addr)
{
    struct in6_addr expected;

    if (!g_config.proxy_bridge_enabled || !addr)
        return 0;
    if (inet_pton(AF_INET6, g_config.proxy_tcp_host, &expected) != 1)
        return 0;
    return memcmp(&addr->sin6_addr, &expected, sizeof(expected)) == 0 &&
           ntohs(addr->sin6_port) == g_config.proxy_tcp_port;
}

static int bridge_bind_abstract_tag(int fd)
{
    struct sockaddr_un un;
    unsigned long seq;
    int n;

    if (!real_bind) {
        errno = ENOSYS;
        return -1;
    }
    memset(&un, 0, sizeof(un));
    un.sun_family = AF_UNIX;
    seq = __sync_add_and_fetch(&g_bridge_socket_seq, 1);
    n = snprintf(&un.sun_path[1], sizeof(un.sun_path) - 1, "%s%ld:%d:%lu",
                 BRIDGE_ABSTRACT_TAG, (long)getpid(), fd, seq);
    if (n <= 0 || (size_t)n >= sizeof(un.sun_path) - 1) {
        errno = ENAMETOOLONG;
        return -1;
    }
    return real_bind(fd, (const struct sockaddr *)&un,
                     (socklen_t)(offsetof(struct sockaddr_un, sun_path) + 1 + (size_t)n));
}

static int bridge_name_has_tag(const struct sockaddr_un *un, socklen_t len)
{
    size_t prefix_len = strlen(BRIDGE_ABSTRACT_TAG);
    size_t payload_len;

    if (!un || len <= (socklen_t)(offsetof(struct sockaddr_un, sun_path) + 1))
        return 0;
    if (un->sun_family != AF_UNIX || un->sun_path[0] != '\0')
        return 0;
    payload_len = (size_t)len - offsetof(struct sockaddr_un, sun_path) - 1;
    return payload_len >= prefix_len &&
           memcmp(&un->sun_path[1], BRIDGE_ABSTRACT_TAG, prefix_len) == 0;
}

static int bridge_fd_tagged(int fd)
{
    int domain = 0;
    socklen_t domain_len = sizeof(domain);
    struct sockaddr_un un;
    socklen_t un_len = sizeof(un);

    if (fd < 0 || !real_getsockopt || !real_getsockname)
        return 0;
    if (real_getsockopt(fd, SOL_SOCKET, SO_DOMAIN, &domain, &domain_len) != 0 ||
        domain_len < (socklen_t)sizeof(domain) || domain != AF_UNIX)
        return 0;
    memset(&un, 0, sizeof(un));
    if (real_getsockname(fd, (struct sockaddr *)&un, &un_len) != 0)
        return 0;
    return bridge_name_has_tag(&un, un_len);
}

static int bridge_dup_tagged_fd(int fd)
{
    int dupfd;

    if (!g_config.proxy_bridge_enabled)
        return -1;
    if (!real_fcntl || !real_close)
        return -1;
    dupfd = real_fcntl(fd, F_DUPFD_CLOEXEC, 0);
    if (dupfd < 0)
        return -1;
    if (!bridge_fd_tagged(dupfd)) {
        real_close(dupfd);
        return -1;
    }
    return dupfd;
}

static int bridge_tcp_int_opt_supported(int optname);

static int bridge_connect_unix(int fd)
{
    struct sockaddr_un un;
    size_t socket_len;

    if (!g_config.proxy_bridge_enabled || g_config.proxy_unix_socket[0] == '\0') {
        errno = EPERM;
        return -1;
    }
    socket_len = strlen(g_config.proxy_unix_socket);
    if (socket_len >= sizeof(un.sun_path)) {
        errno = ENAMETOOLONG;
        return -1;
    }
    memset(&un, 0, sizeof(un));
    un.sun_family = AF_UNIX;
    strncpy(un.sun_path, g_config.proxy_unix_socket, sizeof(un.sun_path) - 1);
    return real_connect(fd, (const struct sockaddr *)&un, sizeof(un));
}

static int bridge_fake_name(struct sockaddr *addr, socklen_t *len)
{
    if (!addr || !len) {
        errno = EINVAL;
        return -1;
    }
    if (strchr(g_config.proxy_tcp_host, ':')) {
        struct sockaddr_in6 in6;
        if (*len < (socklen_t)sizeof(in6)) {
            errno = EINVAL;
            return -1;
        }
        memset(&in6, 0, sizeof(in6));
        in6.sin6_family = AF_INET6;
        in6.sin6_port = htons(g_config.proxy_tcp_port);
        if (inet_pton(AF_INET6, g_config.proxy_tcp_host, &in6.sin6_addr) != 1) {
            errno = EINVAL;
            return -1;
        }
        memcpy(addr, &in6, sizeof(in6));
        *len = sizeof(in6);
        return 0;
    }

    struct sockaddr_in in;
    if (*len < (socklen_t)sizeof(in)) {
        errno = EINVAL;
        return -1;
    }
    memset(&in, 0, sizeof(in));
    in.sin_family = AF_INET;
    in.sin_port = htons(g_config.proxy_tcp_port);
    if (inet_pton(AF_INET, g_config.proxy_tcp_host, &in.sin_addr) != 1) {
        errno = EINVAL;
        return -1;
    }
    memcpy(addr, &in, sizeof(in));
    *len = sizeof(in);
    return 0;
}

int socket(int domain, int type, int protocol)
{
    int swapped;
    int fd;

    pthread_once(&g_init_once, fence_init);

    swapped = g_config.proxy_bridge_enabled &&
              (domain == AF_INET || domain == AF_INET6) &&
              ((type & SOCK_TYPE_MASK) == SOCK_STREAM) &&
              (protocol == 0 || protocol == IPPROTO_TCP);
    if (swapped)
        fd = real_socket(AF_UNIX, type, 0);
    else
        fd = real_socket(domain, type, protocol);
    if (swapped && fd >= 0 && bridge_bind_abstract_tag(fd) != 0) {
        int saved = errno;
        real_close(fd);
        errno = saved;
        return -1;
    }
    return fd;
}

int connect(int fd, const struct sockaddr *addr, socklen_t len)
{
    int bridge_fd;
    int result;
    int saved;

    pthread_once(&g_init_once, fence_init);

    bridge_fd = bridge_dup_tagged_fd(fd);
    if (bridge_fd >= 0) {
        if (addr && addr->sa_family == AF_INET &&
            len >= (socklen_t)sizeof(struct sockaddr_in) &&
            bridge_expected_v4((const struct sockaddr_in *)addr)) {
            result = bridge_connect_unix(bridge_fd);
            saved = errno;
            real_close(bridge_fd);
            errno = saved;
            return result;
        }
        if (addr && addr->sa_family == AF_INET6 &&
            len >= (socklen_t)sizeof(struct sockaddr_in6) &&
            bridge_expected_v6((const struct sockaddr_in6 *)addr)) {
            result = bridge_connect_unix(bridge_fd);
            saved = errno;
            real_close(bridge_fd);
            errno = saved;
            return result;
        }
        real_close(bridge_fd);
        report_blocked("(network)", "connect", "unexpected AF_INET/AF_INET6 proxy bridge target");
        errno = EPERM;
        return -1;
    }
    return real_connect(fd, addr, len);
}

int setsockopt(int fd, int level, int optname, const void *optval, socklen_t optlen)
{
    int bridge_fd;

    pthread_once(&g_init_once, fence_init);

    bridge_fd = bridge_dup_tagged_fd(fd);
    if (bridge_fd >= 0) {
        real_close(bridge_fd);
        if (level != IPPROTO_TCP)
            return real_setsockopt(fd, level, optname, optval, optlen);
        if (!bridge_tcp_int_opt_supported(optname)) {
            errno = ENOPROTOOPT;
            return -1;
        }
        if (!optval) {
            errno = EFAULT;
            return -1;
        }
        if (optlen < (socklen_t)sizeof(int)) {
            errno = EINVAL;
            return -1;
        }
        return 0;
    }
    return real_setsockopt(fd, level, optname, optval, optlen);
}

static int bridge_tcp_int_opt_supported(int optname)
{
    switch (optname) {
    case TCP_NODELAY:
#ifdef TCP_KEEPIDLE
    case TCP_KEEPIDLE:
#endif
#ifdef TCP_KEEPINTVL
    case TCP_KEEPINTVL:
#endif
#ifdef TCP_KEEPCNT
    case TCP_KEEPCNT:
#endif
        return 1;
    default:
        return 0;
    }
}

int getsockopt(int fd, int level, int optname, void *optval, socklen_t *optlen)
{
    int bridge_fd;
    int result;
    int saved;

    pthread_once(&g_init_once, fence_init);

    bridge_fd = bridge_dup_tagged_fd(fd);
    if (bridge_fd >= 0 && level == SOL_SOCKET && optname == SO_ERROR) {
        result = real_getsockopt(bridge_fd, level, optname, optval, optlen);
        saved = errno;
        real_close(bridge_fd);
        errno = saved;
        return result;
    }
    if (bridge_fd >= 0 && level == IPPROTO_TCP) {
        real_close(bridge_fd);
        if (!bridge_tcp_int_opt_supported(optname)) {
            errno = ENOPROTOOPT;
            return -1;
        }
        if (!optval || !optlen) {
            errno = EFAULT;
            return -1;
        }
        if (*optlen < (socklen_t)sizeof(int)) {
            errno = EINVAL;
            return -1;
        }
        *(int *)optval = 1;
        *optlen = sizeof(int);
        return 0;
    }
    if (bridge_fd >= 0)
        real_close(bridge_fd);
    return real_getsockopt(fd, level, optname, optval, optlen);
}

int getsockname(int fd, struct sockaddr *addr, socklen_t *len)
{
    int bridge_fd;

    pthread_once(&g_init_once, fence_init);

    bridge_fd = bridge_dup_tagged_fd(fd);
    if (bridge_fd >= 0) {
        real_close(bridge_fd);
        return bridge_fake_name(addr, len);
    }
    return real_getsockname(fd, addr, len);
}

int getpeername(int fd, struct sockaddr *addr, socklen_t *len)
{
    int bridge_fd;
    struct sockaddr_storage peer;
    socklen_t peer_len = sizeof(peer);
    int result;
    int saved;

    pthread_once(&g_init_once, fence_init);

    bridge_fd = bridge_dup_tagged_fd(fd);
    if (bridge_fd >= 0) {
        result = real_getpeername(bridge_fd, (struct sockaddr *)&peer, &peer_len);
        saved = errno;
        real_close(bridge_fd);
        if (result != 0) {
            errno = saved;
            return -1;
        }
        return bridge_fake_name(addr, len);
    }
    return real_getpeername(fd, addr, len);
}
