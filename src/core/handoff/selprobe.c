/* Freestanding static selinuxfs context/access transaction probe (P4).
 * Built -nostdlib -static (no libc, no C++ ctors) so startup is ~2 ms instead
 * of loading the full C++ native binary. Read-only transactions only:
 * context canonical round-trip and compute_av_user access masks.
 * usage: selprobe [selinuxfs-dir]   (default /sys/fs/selinux)
 */

typedef __SIZE_TYPE__ size_t;

#define SYS_openat 56
#define SYS_close 57
#define SYS_lseek 62
#define SYS_read 63
#define SYS_write 64
#define SYS_exit_group 94

#define AT_FDCWD (-100)
#define O_RDONLY 0
#define O_RDWR 2
#define O_CLOEXEC 0x80000

static inline long sc(long n, long a0, long a1, long a2, long a3)
{
    register long x8 asm("x8") = n;
    register long x0 asm("x0") = a0;
    register long x1 asm("x1") = a1;
    register long x2 asm("x2") = a2;
    register long x3 asm("x3") = a3;
    asm volatile("svc #0" : "+r"(x0)
                 : "r"(x1), "r"(x2), "r"(x3), "r"(x8)
                 : "memory");
    return x0;
}

static long slen(const char *s)
{
    long n = 0;
    while (s[n]) n++;
    return n;
}

static void put_str(char *buf, long *pos, const char *s)
{
    for (long i = 0; s[i]; i++) buf[(*pos)++] = s[i];
}

static void put_int(char *buf, long *pos, long v)
{
    char tmp[24];
    int n = 0;
    unsigned long uv;
    if (v < 0) {
        buf[(*pos)++] = '-';
        uv = (unsigned long)(-(v + 1)) + 1UL;
    } else {
        uv = (unsigned long)v;
    }
    do {
        tmp[n++] = (char)('0' + (int)(uv % 10UL));
        uv /= 10UL;
    } while (uv != 0UL && n < 20);
    while (n > 0) buf[(*pos)++] = tmp[--n];
}

static void write_line(const char *line, long len)
{
    long off = 0;
    while (off < len) {
        long w = sc(SYS_write, 1, (long)(line + off), len - off, 0);
        if (w <= 0) break;
        off += w;
    }
}

static long build_path(char *out, const char *dir, const char *leaf)
{
    long p = 0;
    for (long i = 0; dir[i]; i++) out[p++] = dir[i];
    if (p > 0 && out[p - 1] != '/') out[p++] = '/';
    for (long i = 0; leaf[i]; i++) out[p++] = leaf[i];
    out[p] = 0;
    return p;
}

/* selinuxfs transaction_ops: one write per open fd, lseek(0), read response.
 * Kernel returns negative syscall errno directly (no libc translation needed). */
static void run_tx(const char *dir, const char *node, const char *query,
                   long *rc_out, char *resp)
{
    char path[600];
    build_path(path, dir, node);
    long fd = sc(SYS_openat, AT_FDCWD, (long)path, O_RDWR | O_CLOEXEC, 0);
    if (fd < 0) { *rc_out = fd; resp[0] = 0; return; }

    long qlen = slen(query), off = 0;
    while (off < qlen) {
        long w = sc(SYS_write, fd, (long)(query + off), qlen - off, 0);
        if (w <= 0) {
            *rc_out = (w < 0) ? w : -5;
            sc(SYS_close, fd, 0, 0, 0);
            resp[0] = 0;
            return;
        }
        off += w;
    }
    long l = sc(SYS_lseek, fd, 0, 0, 0);
    if (l < 0) {
        *rc_out = l;
        sc(SYS_close, fd, 0, 0, 0);
        resp[0] = 0;
        return;
    }
    long total = 0;
    while (total < 3900) {
        long n = sc(SYS_read, fd, (long)(resp + total), 3900 - total, 0);
        if (n < 0) {
            *rc_out = n;
            sc(SYS_close, fd, 0, 0, 0);
            resp[0] = 0;
            return;
        }
        if (n == 0) break;
        total += n;
    }
    while (total > 0) {
        char c = resp[total - 1];
        if (c == ' ' || c == '\n' || c == '\r' || c == '\t') total--;
        else break;
    }
    resp[total] = 0;
    *rc_out = 0;
    sc(SYS_close, fd, 0, 0, 0);
}

static long read_class_index(const char *dir, const char *cls)
{
    char leaf[64], path[600];
    long lp = 0;
    put_str(leaf, &lp, "class/");
    for (long i = 0; cls[i]; i++) leaf[lp++] = cls[i];
    leaf[lp] = 0;
    build_path(path, dir, leaf);
    long pl = slen(path);
    const char *ix = "/index";
    for (long i = 0; ix[i]; i++) path[pl++] = ix[i];
    path[pl] = 0;

    long fd = sc(SYS_openat, AT_FDCWD, (long)path, O_RDONLY | O_CLOEXEC, 0);
    if (fd < 0) return fd;
    char b[32];
    long n = sc(SYS_read, fd, (long)b, (long)sizeof(b), 0);
    sc(SYS_close, fd, 0, 0, 0);
    if (n <= 0) return -5;
    long v = 0, any = 0;
    for (long i = 0; i < n; i++) {
        if (b[i] >= '0' && b[i] <= '9') { v = v * 10 + (b[i] - '0'); any = 1; }
        else if (any) break;
    }
    return any ? v : -22;
}

long sel_start(unsigned long *stk)
{
    long argc = (long)stk[0];
    char **argv = (char **)(stk + 1);
    const char *dir = (argc >= 2) ? argv[1] : "/sys/fs/selinux";

    static const char *const kCtx[] = {
        "u:r:kernel:s0", "u:r:shell:s0", "u:r:netd:s0", "u:r:init:s0",
        "u:r:untrusted_app:s0", "u:object_r:unlabeled:s0",
        "u:object_r:netif:s0", "u:object_r:shell_exec:s0",
        "u:object_r:system_file:s0", "u:r:ksu:s0",
    };
    char resp[3904];
    for (long i = 0; i < 10; i++) {
        long rc = 0;
        char line[1024];
        long p = 0;
        run_tx(dir, "context", kCtx[i], &rc, resp);
        put_str(line, &p, "ctx|");
        put_str(line, &p, kCtx[i]);
        put_str(line, &p, "|rc=");
        put_int(line, &p, rc);
        put_str(line, &p, "|");
        put_str(line, &p, (rc == 0 && resp[0]) ? resp : "-");
        put_str(line, &p, "\n");
        write_line(line, p);
    }

    struct AvQ { const char *s; const char *t; const char *cls; };
    static const struct AvQ kAv[] = {
        {"u:r:shell:s0", "u:object_r:netif:s0", "packet"},
        {"u:r:shell:s0", "u:object_r:netif:s0", "netif"},
        {"u:r:netd:s0", "u:object_r:netif:s0", "packet"},
        {"u:r:netd:s0", "u:object_r:netif:s0", "netif"},
        {"u:r:shell:s0", "u:object_r:unlabeled:s0", "packet"},
        {"u:r:shell:s0", "u:object_r:unlabeled:s0", "netif"},
        {"u:r:shell:s0", "u:object_r:unlabeled:s0", "tcp_socket"},
        {"u:r:shell:s0", "u:object_r:unlabeled:s0", "udp_socket"},
        {"u:r:netd:s0", "u:object_r:unlabeled:s0", "packet"},
        {"u:r:netd:s0", "u:object_r:unlabeled:s0", "tcp_socket"},
        {"u:r:untrusted_app:s0", "u:object_r:netif:s0", "packet"},
        {"u:r:shell:s0", "u:object_r:shell_exec:s0", "file"},
    };
    for (long i = 0; i < 12; i++) {
        long idx = read_class_index(dir, kAv[i].cls);
        char q[512], line[1024];
        long qp = 0, lp = 0;
        put_str(q, &qp, kAv[i].s);
        q[qp++] = ' ';
        put_str(q, &qp, kAv[i].t);
        q[qp++] = ' ';
        if (idx > 0) put_int(q, &qp, idx);
        q[qp] = 0;

        put_str(line, &lp, "av|");
        put_str(line, &lp, kAv[i].s);
        line[lp++] = '|';
        put_str(line, &lp, kAv[i].t);
        line[lp++] = '|';
        put_str(line, &lp, kAv[i].cls);
        line[lp++] = '|';
        put_int(line, &lp, idx > 0 ? idx : 0);
        put_str(line, &lp, "|rc=");

        long rc = 0;
        if (idx > 0) {
            run_tx(dir, "access", q, &rc, resp);
        } else {
            rc = (idx < 0) ? idx : -22;
            resp[0] = 0;
        }
        put_int(line, &lp, rc);
        put_str(line, &lp, "|");
        if (rc == 0 && resp[0]) {
            for (long n = 0; resp[n] && resp[n] != ' ' && resp[n] != '\t' &&
                             resp[n] != '\r' && resp[n] != '\n'; n++) {
                line[lp++] = resp[n];
            }
        } else {
            line[lp++] = '0';
        }
        line[lp++] = '\n';
        write_line(line, lp);
    }
    return 0;
}

__asm__(".global _start\n_start:\n mov x0, sp\n bl sel_start\n mov x8, #94\n svc #0\n");
