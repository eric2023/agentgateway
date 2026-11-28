#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Uniontech Software Technology Co., Ltd.
#
# Shared environment setup for AgentGateway scripts (start.sh, agw-admit.sh).
# Sourced at the top of each script. Handles:
#   - PATH (cargo, BPF toolchain)
#   - AGW_SUDO_PASS (from env or .agw_sudo_pass file)
#   - Platform detection (V20 cgroup v1 vs V25 cgroup v2)
#   - agw_sudo() helper
#
# This file is sourced, not executed directly.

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

# ─── AGW_SUDO_PASS: from env or .agw_sudo_pass file ────────────────────────
# V25 scripts need sudo for cgroup/BPF operations. The password can be set
# via the AGW_SUDO_PASS env var or stored in .agw_sudo_pass (gitignored).
# V20 scripts don't need sudo (cgroup v1 tasks is chmod 666), so this is
# only used on V25.
if [[ -z "${AGW_SUDO_PASS:-}" ]]; then
    if [[ -f "$AGW_PROJECT_DIR/.agw_sudo_pass" ]]; then
        AGW_SUDO_PASS="$(cat "$AGW_PROJECT_DIR/.agw_sudo_pass" 2>/dev/null || true)"
        export AGW_SUDO_PASS
    fi
fi

# ─── Platform detection ────────────────────────────────────────────────────
# V25: cgroup v2 unified (/sys/fs/cgroup is cgroup2fs) → iptables-legacy + BPF-LSM
# V20: cgroup v1 net_cls (/sys/fs/cgroup/net_cls/) → iptables-legacy
is_cgroup_v2() {
    [[ "$(stat -fc %T /sys/fs/cgroup 2>/dev/null)" == "cgroup2fs" ]]
}
is_v25() { is_cgroup_v2; }

# ─── sudo wrapper ───────────────────────────────────────────────────────────
# Uses AGW_SUDO_PASS (sudo -S) if set, else plain sudo (interactive or cached).
agw_sudo() {
    if [[ -n "${AGW_SUDO_PASS:-}" ]]; then
        printf '%s\n' "$AGW_SUDO_PASS" | sudo -S -p '' "$@"
    else
        sudo "$@"
    fi
}

# Check if sudo is available non-interactively (password or NOPASSWD)
agw_sudo_ok() {
    if [[ -n "${AGW_SUDO_PASS:-}" ]]; then
        printf '%s\n' "$AGW_SUDO_PASS" | sudo -S -p '' true 2>/dev/null
    else
        sudo -n true 2>/dev/null
    fi
}
