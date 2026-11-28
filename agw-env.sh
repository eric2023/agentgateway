#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Uniontech Software Technology Co., Ltd.
#
# Shared environment setup for AgentGateway scripts (start.sh, agw-admit.sh).
# Sourced at the top of each script. Handles:
#   - PATH (cargo, BPF toolchain)
#   - Platform detection (V20 cgroup v1 vs V25 cgroup v2)
#   - agw_sudo() helper (for one-time setup only)
#
# This file is sourced, not executed directly.
#
# NOTE: AGW_SUDO_PASS and .agw_sudo_pass have been REMOVED. Agent admission
# on V25 now uses the agent_lsm daemon IPC socket (/run/agentgateway/admit.sock)
# — no sudo, no password, no password file. start.sh still uses sudo for one-time
# setup (iptables, BPF-LSM load, audit_consumer), via agw_sudo().

# ─── Resolve project directory ──────────────────────────────────────────────
# When sourced, ${BASH_SOURCE[0]} points to this file.
_AGW_ENV_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
AGW_PROJECT_DIR="$_AGW_ENV_DIR"

# ─── PATH: cargo + BPF toolchain ────────────────────────────────────────────
# Add cargo bin if present and not already in PATH
if [[ -d "$HOME/.cargo/bin" ]]; then
    case ":$PATH:" in
        *":$HOME/.cargo/bin:"*) ;;
        *) PATH="$HOME/.cargo/bin:$PATH" ;;
    esac
fi

# Add BPF toolchain if present (clang-17, bpftool, libbpf)
_AGW_TOOLCHAIN="$HOME/agentgateway-toolchain"
if [[ -d "$_AGW_TOOLCHAIN/usr/bin" ]]; then
    case ":$PATH:" in
        *":$_AGW_TOOLCHAIN/usr/bin:"*) ;;
        *) PATH="$_AGW_TOOLCHAIN/usr/bin:$PATH" ;;
    esac
fi
export PATH

# ─── Platform detection ────────────────────────────────────────────────────
# V25: cgroup v2 unified (/sys/fs/cgroup is cgroup2fs) → iptables-legacy + BPF-LSM
# V20: cgroup v1 net_cls (/sys/fs/cgroup/net_cls/) → iptables-legacy
is_cgroup_v2() {
    [[ "$(stat -fc %T /sys/fs/cgroup 2>/dev/null)" == "cgroup2fs" ]]
}
is_v25() { is_cgroup_v2; }

# ─── sudo wrapper (one-time setup only) ─────────────────────────────────────
# Used by start.sh for setup operations (iptables, BPF-LSM load, audit_consumer).
# Tries sudo -n first (NOPASSWD or cached). If that fails, falls back to plain
# sudo (may prompt via polkit GUI on UOS/DDE). This is acceptable for one-time
# setup; agw-admit.sh does NOT use this — it uses the IPC socket instead.
agw_sudo() {
    sudo -n "$@" 2>/dev/null || sudo "$@"
}

# Check if sudo is available non-interactively (NOPASSWD or cached credentials)
agw_sudo_ok() {
    sudo -n true 2>/dev/null
}
