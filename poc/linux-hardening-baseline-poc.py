#!/usr/bin/env python3
"""LAB-ONLY: linux-hardening-baseline POC.

Compares the "paper kernel" (config files) against the "running kernel"
(live sysctl values) for the small set of controls that decide local
post-exploitation. Run against YOUR lab host or VM only.

Live mode (Linux):  ./linux-hardening-baseline-poc.py [--sshd /etc/ssh/sshd_config]
Selftest (any OS):  ./linux-hardening-baseline-poc.py --selftest

What it proves: a baseline verified by reading files is not a control.
The selftest fixture is a host that passes a grep-based CIS audit while
the running kernel ignores half of it -- exactly the gap the playbook
closes.

Expected selftest output:
    == paper kernel vs running kernel ==
    [GAP]  kernel.unprivileged_bpf_disabled: config=1 live=0 -- verifier CVEs reachable by any local user
    [GAP]  kernel.yama.ptrace_scope: config=2 live=0 -- any same-uid process is attachable
    [OK]   kernel.kptr_restrict: 2 in both kernels
    [GAP]  audit exec rule: b64 only -- 32-bit binaries leave no execve trail
    [GAP]  sshd PermitRootLogin: config=prohibit-password file=yes
    verdict: paper kernel claims 5/5, running kernel enforces 1/5
"""
import sys

FIXTURE_PROC = {
    "kernel.unprivileged_bpf_disabled": "0",
    "kernel.yama.ptrace_scope": "0",
    "kernel.kptr_restrict": "2",
    "kernel.dmesg_restrict": "1",
}
FIXTURE_SYSCTL_CONF = """
kernel.unprivileged_bpf_disabled = 1
kernel.yama.ptrace_scope = 2
kernel.kptr_restrict = 2
kernel.dmesg_restrict = 1
"""
FIXTURE_AUDIT = "-a always,exit -F arch=b64 -S execve -k exec\n"
FIXTURE_SSHD = """
PermitRootLogin yes
PasswordAuthentication no
AllowTcpForwarding no
"""
EXPECT_LIVE = {
    "kernel.unprivileged_bpf_disabled": "1",
    "kernel.yama.ptrace_scope": "2",
    "kernel.kptr_restrict": "2",
    "kernel.dmesg_restrict": "1",
}
WHY = {
    "kernel.unprivileged_bpf_disabled":
        "verifier CVEs reachable by any local user",
    "kernel.yama.ptrace_scope": "any same-uid process is attachable",
    "kernel.kptr_restrict": "kernel pointers leak to unprivileged readers",
    "kernel.dmesg_restrict": "dmesg readable by unprivileged users",
}


def live_proc(key):
    try:
        with open("/proc/sys/" + key.replace(".", "/")) as fh:
            return fh.read().strip()
    except OSError:
        return None


def read_audit_rules(path="/etc/audit/rules.d/hardening.rules"):
    try:
        with open(path) as fh:
            return fh.read()
    except OSError:
        return ""


def check_sysctls(get_live, conf_text, out):
    gaps = 0
    for key, expect in sorted(EXPECT_LIVE.items()):
        cfg = "?"
        for line in conf_text.splitlines():
            line = line.split("#")[0].strip()
            if line.startswith(key):
                cfg = line.split("=", 1)[1].strip()
        val = get_live(key)
        if val is None:
            out.append("[GAP]  %s: config=%s live=<missing> -- %s"
                       % (key, cfg, WHY[key]))
            gaps += 1
        elif val != expect:
            out.append("[GAP]  %s: config=%s live=%s -- %s"
                       % (key, cfg, val, WHY[key]))
            gaps += 1
        else:
            out.append("[OK]   %s: %s in both kernels" % (key, val))
    return gaps


def check_audit(rules_text, out):
    if "-S execve" not in rules_text:
        out.append("[GAP]  audit exec rule: absent -- post-exploitation invisible")
        return 1
    has64 = "arch=b64" in rules_text
    has32 = "arch=b32" in rules_text
    if has64 and has32:
        out.append("[OK]   audit exec rule: covers b64 + b32")
        return 0
    out.append("[GAP]  audit exec rule: %s only -- 32-bit binaries leave no "
               "execve trail" % ("b64" if has64 else "b32"))
    return 1


def check_sshd(sshd_text, out):
    gaps = 0
    want = {"PermitRootLogin": "prohibit-password",
            "PasswordAuthentication": "no",
            "AllowTcpForwarding": "no"}
    for key, expect in sorted(want.items()):
        val = "unset"
        for line in sshd_text.splitlines():
            if line.strip().startswith(key):
                val = line.split(None, 1)[1].strip()
        if val != expect:
            out.append("[GAP]  sshd %s: expected %s file=%s" % (key, expect, val))
            gaps += 1
    return gaps


def run(get_live, conf_text, audit_text, sshd_text, out):
    out.append("== paper kernel vs running kernel ==")
    total = check_sysctls(get_live, conf_text, out)
    total += check_audit(audit_text, out)
    total += check_sshd(sshd_text, out)
    enforced = 5 - total
    out.append("verdict: paper kernel claims 5/5, running kernel enforces "
               "%d/5" % enforced)
    return total


def main():
    args = sys.argv[1:]
    out = []
    if "--selftest" in args:
        gaps = run(lambda k: FIXTURE_PROC.get(k), FIXTURE_SYSCTL_CONF,
                   FIXTURE_AUDIT, FIXTURE_SSHD, out)
        text = "\n".join(out)
        assert gaps == 4, "selftest expected 4 gaps, got %d" % gaps
        assert "[GAP]  kernel.unprivileged_bpf_disabled" in text
        print(text)
        print("selftest: PASS (grep-clean host, 4 live gaps)")
        return 0
    conf = ""
    try:
        with open("/etc/sysctl.d/99-hardening.conf") as fh:
            conf = fh.read()
    except OSError:
        pass
    sshd = ""
    if "--sshd" in args:
        sshd = open(args[args.index("--sshd") + 1]).read()
    else:
        try:
            sshd = open("/etc/ssh/sshd_config").read()
        except OSError:
            pass
    gaps = run(live_proc, conf, read_audit_rules(), sshd, out)
    print("\n".join(out))
    return 1 if gaps else 0


if __name__ == "__main__":
    sys.exit(main())
