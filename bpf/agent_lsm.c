#define _GNU_SOURCE
// SPDX-License-Identifier: (GPL-2.0 OR BSD-2-Clause)
// Copyright (c) 2026 Uniontech Software Technology Co., Ltd.
// AgentGateway BPF-LSM loader. Loads the LSM programs, attaches them to the
// `bpf` LSM, writes the default config, and pins maps to /sys/fs/bpf/agentgateway/.
//
// Requires root (CAP_BPF + CAP_SYS_ADMIN). Unprivileged BPF is disabled
// (kernel.unprivileged_bpf_disabled=2) on this host, so sudo is mandatory.
//
// After loading, serves an IPC Unix socket at /run/agentgateway/admit.sock
// so non-root processes (agw-admit.sh) can request agent admission without
// sudo. The daemon performs the two root-only operations:
//   1. BPF_MAP_UPDATE_ELEM on identity_map (bpffs requires CAP_SYS_ADMIN)
//   2. Writing cgroup.procs to move a PID into the agentgateway subtree
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <unistd.h>
#include <fcntl.h>
#include <signal.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/types.h>
#include <sys/syscall.h>
#include <linux/bpf.h>
#include <bpf/libbpf.h>
#include "agent_lsm.skel.h"
#include "agent_common.h"

static const char *PIN_DIR = "/sys/fs/bpf/agentgateway";
static const char *SOCK_PATH = "/run/agentgateway/admit.sock";
static const char *CGROUP_AGENTS = "/sys/fs/cgroup/agentgateway/agents";
static volatile sig_atomic_t g_stop = 0;

static void on_signal(int sig)
{
    (void)sig;
    g_stop = 1;
}

static int bump_rlimit(void)
{
    struct rlimit r = { RLIM_INFINITY, RLIM_INFINITY };
    return setrlimit(RLIMIT_MEMLOCK, &r);
}

/* ─── IPC server: agent admission without sudo ──────────────────────────── */

/* Protocol: newline-terminated JSON, one request per line, one response per line.
 * Request:  {"cmd":"ADMIT","agent_id":"...","session_id":"...","app_name":"...","cgroup":"...","pid":12345}
 * Response: {"ok":true,"cgroup_id":12345}  or  {"ok":false,"error":"..."}
 * Request:  {"cmd":"PING"}
 * Response: {"ok":true}
 */

/* Minimal JSON string field extractor: finds "key": "value" (with optional
 * space after colon) and copies value into out up to outsz-1. Returns 0 on
 * success, -1 if key not found. */
static int json_get_str(const char *json, const char *key, char *out, size_t outsz)
{
    char pattern[64];
    const char *p, *end;
    size_t len;
    /* Match "key": then skip optional whitespace before the opening quote */
    snprintf(pattern, sizeof(pattern), "\"%s\":", key);
    p = strstr(json, pattern);
    if (!p)
        return -1;
    p += strlen(pattern);
    while (*p == ' ' || *p == '\t')
        p++;
    if (*p != '"')
        return -1;
    p++;
    end = strchr(p, '"');
    if (!end)
        return -1;
    len = (size_t)(end - p);
    if (len >= outsz)
        len = outsz - 1;
    memcpy(out, p, len);
    out[len] = 0;
    return 0;
}

/* Extract a JSON integer field "key":value. Returns 0 on success, -1 if not found. */
static int json_get_int(const char *json, const char *key, long *out)
{
    char pattern[64];
    const char *p;
    char *endp;
    snprintf(pattern, sizeof(pattern), "\"%s\":", key);
    p = strstr(json, pattern);
    if (!p)
        return -1;
    p += strlen(pattern);
    while (*p == ' ' || *p == '\t')
        p++;
    *out = strtol(p, &endp, 10);
    if (endp == p)
        return -1;
    return 0;
}

/* Get cgroup id from a cgroup path (same logic as agent_admit.c). */
static int get_cgroup_id(const char *dir, unsigned long long *out)
{
    int fd = open(dir, O_RDONLY | O_DIRECTORY);
    struct {
        struct file_handle h;
        unsigned char space[64];
    } fh;
    int mount_id = 0;

    if (fd < 0)
        return -1;
    memset(&fh, 0, sizeof(fh));
    fh.h.handle_bytes = sizeof(fh.space);
    if (name_to_handle_at(fd, "", &fh.h, &mount_id, AT_EMPTY_PATH) != 0) {
        close(fd);
        return -1;
    }
    close(fd);
    *out = *(unsigned long long *)fh.h.f_handle;
    return 0;
}

/* Write identity to the pinned BPF identity_map. Uses the skeleton's map fd
 * directly (no need to re-open the pinned file). */
static int write_identity_map(struct agent_lsm_bpf *skel,
                              unsigned long long cgid,
                              const char *agent_id,
                              const char *session_id,
                              const char *app_name)
{
    struct agent_identity id;
    memset(&id, 0, sizeof(id));
    snprintf(id.agent_id, sizeof(id.agent_id), "%s", agent_id);
    snprintf(id.session_id, sizeof(id.session_id), "%s", session_id);
    snprintf(id.app_name, sizeof(id.app_name), "%s", app_name);
    id.agent_id_len = (__u32)strlen(id.agent_id);
    id.session_id_len = (__u32)strlen(id.session_id);
    id.app_len = (__u32)strlen(id.app_name);
    return bpf_map__update_elem(skel->maps.identity_map, &cgid, sizeof(cgid),
                                &id, sizeof(id), BPF_ANY);
}

/* Move a PID into a cgroup by writing cgroup.procs. */
static int move_pid_to_cgroup(const char *cgdir, long pid)
{
    char path[512];
    char buf[32];
    int fd;
    snprintf(path, sizeof(path), "%s/cgroup.procs", cgdir);
    fd = open(path, O_WRONLY);
    if (fd < 0)
        return -1;
    snprintf(buf, sizeof(buf), "%ld", pid);
    if (write(fd, buf, strlen(buf)) < 0) {
        close(fd);
        return -1;
    }
    close(fd);
    return 0;
}

static int mkdir_p(const char *path)
{
    char tmp[512], *p;
    snprintf(tmp, sizeof(tmp), "%s", path);
    for (p = tmp + 1; *p; p++) {
        if (*p != '/')
            continue;
        *p = 0;
        if (mkdir(tmp, 0755) != 0 && errno != EEXIST)
            return -1;
        *p = '/';
    }
    if (mkdir(tmp, 0755) != 0 && errno != EEXIST)
        return -1;
    return 0;
}

/* Process one ADMIT request. Returns 0 on success. */
static int handle_admit(struct agent_lsm_bpf *skel, const char *json,
                        char *resp, size_t respsz)
{
    char agent_id[64], session_id[64], app_name[64], cgroup[256];
    char cgdir[512];
    unsigned long long cgid = 0;
    long pid = 0;
    int err;

    if (json_get_str(json, "agent_id", agent_id, sizeof(agent_id)) ||
        json_get_str(json, "session_id", session_id, sizeof(session_id)) ||
        json_get_str(json, "app_name", app_name, sizeof(app_name)) ||
        json_get_str(json, "cgroup", cgroup, sizeof(cgroup)) ||
        json_get_int(json, "pid", &pid)) {
        snprintf(resp, respsz, "{\"ok\":false,\"error\":\"missing fields\"}");
        return -1;
    }

    /* cgroup is relative to CGROUP_AGENTS, e.g. "agent-abc123" */
    snprintf(cgdir, sizeof(cgdir), "%s/%s", CGROUP_AGENTS, cgroup);
    if (mkdir_p(cgdir) != 0) {
        snprintf(resp, respsz, "{\"ok\":false,\"error\":\"mkdir failed: %s\"}", strerror(errno));
        return -1;
    }
    if (get_cgroup_id(cgdir, &cgid) != 0) {
        snprintf(resp, respsz, "{\"ok\":false,\"error\":\"cgroup_id failed\"}");
        return -1;
    }
    err = write_identity_map(skel, cgid, agent_id, session_id, app_name);
    if (err) {
        snprintf(resp, respsz, "{\"ok\":false,\"error\":\"identity_map write: %s\"}", strerror(errno));
        return -1;
    }
    if (pid > 0) {
        err = move_pid_to_cgroup(cgdir, pid);
        if (err) {
            snprintf(resp, respsz, "{\"ok\":false,\"error\":\"cgroup.procs write: %s\"}", strerror(errno));
            return -1;
        }
    }

    snprintf(resp, respsz, "{\"ok\":true,\"cgroup_id\":%llu}", cgid);
    return 0;
}

/* Create and listen on the IPC Unix socket. Returns fd or -1. */
static int create_ipc_socket(void)
{
    int fd;
    struct sockaddr_un addr;

    mkdir("/run/agentgateway", 0755);

    fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0)
        return -1;

    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    strncpy(addr.sun_path, SOCK_PATH, sizeof(addr.sun_path) - 1);

    unlink(SOCK_PATH);

    if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        close(fd);
        return -1;
    }

    chmod(SOCK_PATH, 0666);

    if (listen(fd, 16) < 0) {
        close(fd);
        return -1;
    }

    return fd;
}

/* Serve one client connection: read a line, process, respond. */
static void handle_client(struct agent_lsm_bpf *skel, int cfd)
{
    char buf[1024];
    char resp[512];
    ssize_t n;

    n = read(cfd, buf, sizeof(buf) - 1);
    if (n <= 0) {
        close(cfd);
        return;
    }
    buf[n] = 0;

    char *newline = strchr(buf, '\n');
    if (newline)
        *newline = 0;

    if (strstr(buf, "\"cmd\"") && strstr(buf, "PING")) {
        snprintf(resp, sizeof(resp), "{\"ok\":true}");
    } else if (strstr(buf, "\"cmd\"") && strstr(buf, "ADMIT")) {
        handle_admit(skel, buf, resp, sizeof(resp));
    } else {
        snprintf(resp, sizeof(resp), "{\"ok\":false,\"error\":\"unknown cmd\"}");
    }

    size_t resp_len = strlen(resp);
    resp[resp_len] = '\n';
    write(cfd, resp, resp_len + 1);
    close(cfd);
}

int main(int argc, char **argv)
{
    struct agent_lsm_bpf *skel = NULL;
    struct agent_config cfg = {0};
    __u32 key = 0;
    int err = 1;

    cfg.enable_deny_443 = 0; /* iptables/nftables REDIRECT handles :443; BPF-LSM audit only */
    cfg.audit_file_open = 1;
    cfg.audit_bprm_check = 1;
    cfg.enforce_file_write = 0; /* default off; enable via AGW_ENFORCE_FILE_WRITE=1 */
    {
        const char *allow = getenv("AGW_WRITE_ALLOW");
        if (allow)
            strncpy(cfg.write_allow_dir, allow, sizeof(cfg.write_allow_dir) - 1);
        else
            cfg.write_allow_dir[0] = 0;
    }
    if (getenv("AGW_ENFORCE_FILE_WRITE"))
        cfg.enforce_file_write = 1;

    if (bump_rlimit()) {
        fprintf(stderr, "setrlimit: %s\n", strerror(errno));
        return 1;
    }

    skel = agent_lsm_bpf__open();
    if (!skel) {
        fprintf(stderr, "open failed: %s\n", strerror(errno));
        return 1;
    }

    err = agent_lsm_bpf__load(skel);
    if (err) {
        fprintf(stderr, "load failed: %d\n", err);
        goto out;
    }

    err = bpf_map__update_elem(skel->maps.config_map, &key, sizeof(key),
                               &cfg, sizeof(cfg), BPF_ANY);
    if (err)
        fprintf(stderr, "warning: config write failed: %d\n", err);

    err = agent_lsm_bpf__attach(skel);
    if (err) {
        fprintf(stderr, "attach failed: %d\n", err);
        goto out;
    }

    /* Remove stale pins from previous runs (killed loaders leave pins behind). */
    mkdir(PIN_DIR, 0755); /* ignore EEXIST; bpffs pin dir */
    bpf_object__unpin_maps(skel->obj, PIN_DIR);
    err = bpf_object__pin_maps(skel->obj, PIN_DIR);
    if (err)
        fprintf(stderr, "warning: pin maps failed: %d\n", err);

    /* Make pinned maps world-readable so non-root audit_consumer can open them. */
    {
        char path[256];
        const char *maps[] = {"audit_buf", "config_map", "identity_map", "rules_map"};
        for (int i = 0; i < 4; i++) {
            snprintf(path, sizeof(path), "%s/%s", PIN_DIR, maps[i]);
            chmod(path, 0666);
        }
    }

    printf("[AgentGateway] BPF-LSM loaded, maps pinned to %s\n", PIN_DIR);
    printf("[AgentGateway] hooks: lsm/socket_connect (audit :443), "
           "lsm/file_open, lsm/bprm_check\n");

    /* Create IPC socket for non-root agent admission. */
    int sock_fd = create_ipc_socket();
    if (sock_fd < 0) {
        fprintf(stderr, "[AgentGateway] WARNING: IPC socket creation failed: %s\n",
                strerror(errno));
        fprintf(stderr, "[AgentGateway] Agent admission will require sudo (fallback)\n");
        /* Fall back to pause() if socket fails — BPF hooks still work,
         * just agw-admit.sh needs sudo agent_admit as before. */
        signal(SIGINT, on_signal);
        signal(SIGTERM, on_signal);
        while (!g_stop)
            pause();
    } else {
        printf("[AgentGateway] IPC socket: %s (admission without sudo)\n", SOCK_PATH);

        signal(SIGINT, on_signal);
        signal(SIGTERM, on_signal);

        /* Accept loop: serve admission requests until signaled to stop. */
        while (!g_stop) {
            int cfd = accept(sock_fd, NULL, NULL);
            if (cfd < 0) {
                if (errno == EINTR)
                    continue;
                break;
            }
            handle_client(skel, cfd);
        }
        close(sock_fd);
        unlink(SOCK_PATH);
    }

    err = 0;
out:
    if (skel)
        agent_lsm_bpf__destroy(skel);
    return err;
}
