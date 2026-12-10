# Linux hardening baseline: the config file exists, the audit box is ticked, and the kernel never agreed to any of it

Two years of audit logs. Zero entries for the activity the rules existed to catch. That is what I found on one engagement where the client had auditd rules copied from a blog and the `-k exec` rule was on `-S execve` for `arch=b64` only -- so every 32-bit binary, which is exactly what the malware I was emulating used, produced nothing. Most Linux hardening baselines fail the same way: applied as a checklist of sysctl lines pasted into `/etc/sysctl.d/99-hardening.conf`, verified by a scanner reading the file, while the running kernel silently ignored half of it. I have run engagements against hardened estates where `kernel.unprivileged_bpf_disabled` was set to a value the kernel never accepted, and where `kernel.lockdown` was written into sysctl.conf even though lockdown is a boot-time mode driven by the `lockdown=` kernel parameter, not a runtime tunable. The file exists, the scanner passes, and the control is fiction. That gap between what a baseline says and what the kernel enforces is not an edge case -- it is the normal state of every Linux fleet I have assessed, and it is exactly where post-exploitation lives. My method closes the gap: read what the kernel is actually doing, not what the document claims, and design the baseline so that every line is verifiable from the attacker's seat.

## The paper kernel and the running kernel

Before the technique, the model that organizes everything I look for. Call it the paper kernel: every Linux estate runs two kernels simultaneously -- the one described by its configuration artifacts (`/etc/sysctl.d/`, `sshd_config`, the audit rules file, the CIS report) and the one actually executing syscalls. Attacks do not run against the paper kernel. The paper kernel is what the scanner reads, and the divergence is where the engagement lives. This model also tells defenders where to spend: every mechanism that widens the gap (fragments, namespace overrides, unverified service startup) is a place where a compliance program can pass while security quietly zeroes out. My whole method is a walk from the paper kernel to the running one, and the sections below are that walk in order.

## What the kernel actually enforces is the whole question

The first thing I do on any Linux engagement, before touching a single exploit, is check what the kernel will let me do after I get local code execution. The reading list is small and every line changes the engagement: `/proc/sys/kernel/kptr_restrict`, `/proc/sys/kernel/dmesg_restrict`, `/proc/sys/kernel/unprivileged_bpf_disabled`, `/proc/sys/kernel/yama/ptrace_scope`, `/proc/sys/kernel/randomize_va_space`, `/proc/sys/kernel/perf_event_paranoid`, and the sysctl ABI the running kernel actually exports (`sysctl -a 2>/dev/null | grep -E 'bpf|yama|kptr|lockdown'`). The semantics matter down to the value: `kptr_restrict=1` hides kernel pointers from unprivileged readers unless they hold CAP_SYSLOG, while `0` leaks `/proc/kallsyms` symbols to everyone and turns kernel exploitation from blind archaeology into guided surgery. `yama.ptrace_scope=0` lets any process I own attach to anything with the same uid, which turns a low-privileged webshell into a credential-harvesting platform against every process running as that user -- including the SSH agent and anything holding secrets in memory. These are not compliance lines; they are the difference between an attacker who has to work and an attacker who gets everything, and every one of them is read live from procfs, never from the config file.

## BPF, perf, and the unprivileged climb to root

BPF is the one I care about most. `kernel.unprivileged_bpf_disabled=1` (or 2 on newer kernels, which also blocks the privileged-until-reality-settles loading path) closes what I consider the single largest local privilege escalation surface in modern Linux: the constant stream of verifier bugs and CVEs in the BPF subsystem, reachable pre-auth by any local user when unprivileged BPF is enabled. I have watched a client patch userland CVEs within SLA while `unprivileged_bpf_disabled=0` sat on a fleet of internet-facing jump hosts, and the honest risk math favors flipping the sysctl over any patching cadence you can name. The verification discipline is the part baselines skip: sysctls are namespaced, so what matters is the value in the namespace that matters, and whether the setting survives a container, a systemd unit with `PrivateTmp`-style isolation, or a kernel that does not implement the key at all. My rule for every baseline line is mechanical and unforgiving: define the live check (`sysctl -n kernel.unprivileged_bpf_disabled`), define the expected output, and define what happens when the key does not exist -- because a missing key silently passing a grep-based audit is the most common false "compliant" I find.

## SSH is the real perimeter and it is misconfigured in boring ways

On any Linux fleet the SSH daemon is the perimeter, and it fails in a small set of well-known, unexciting ways that no CIS score captures. `PermitRootLogin yes` on legacy images; `PasswordAuthentication yes` next to accounts with weak or reused passwords; `AllowTcpForwarding yes` and `PermitTunnel yes` turning every legitimate account into a pivoting primitive (the same forward I would build myself in a lab, handed to me by policy); `X11Forwarding` on servers; and `AuthorizedKeysFile` defaults that let any user plant their own key in `~/.ssh/authorized_keys`, which is the persistence mechanism I use most after a foothold because it requires no root. The hardened `sshd_config` fragment I actually want to see, and rarely do in full:

```
PermitRootLogin no
PasswordAuthentication no
KbdInteractiveAuthentication no
AuthenticationMethods publickey
AllowTcpForwarding no
PermitTunnel no
GatewayPorts no
ClientAliveInterval 300
ClientAliveCountMax 2
LoginGraceTime 30
MaxAuthTries 3
AllowGroups ssh-users
```

And the part that matters more than the config: the account-to-key inventory. Keys outlive their owners. On every engagement I run `for u in $(ls /home); do ls -l /home/$u/.ssh/authorized_keys 2>/dev/null; done` style sweeps (or an auditd watch on the path) and find ex-employees' keys and contractor keys nobody revoked. An SSH config that matches CIS exactly, attached to an authorized_keys inventory nobody has reviewed since the last reorganization, is an unlocked door with a compliant plaque on it. The numbers behind key hygiene are brutal in the other direction: one unrevoked key is 2048 bits of entropy that never expires, and against it a password policy of 12 characters with rotation every 90 days defends an account class the attacker does not even need. I have counted fleets where authorized_keys entries outnumber active employees two to one; every one of those keys is standing access with a half-life of "until someone reads the file," which in practice means never.

## auditd: the only logging that survives a competent attacker

syslog and journald are for humans; auditd is for forensics, and it is the one Linux telemetry source I trust to catch post-exploitation, because it records syscall-level facts the attacker cannot retroactively edit without root on the audit daemon itself. The rules that earn their keep on every fleet are few and surgical: watches on identity and privilege files, execution logging, and module loading:

```
-w /etc/passwd -p wa -k identity
-w /etc/shadow -p wa -k identity
-w /etc/sudoers -p wa -k sudoers
-w /etc/ssh/sshd_config -p wa -k sshd
-w /home -p wa -k home-keys
-a always,exit -F arch=b64 -S execve -k exec
-a always,exit -F arch=b64 -S init_module,finit_module -k modules
```

What each rule buys during an incident: the identity watches catch the account and key planting I described above; the execve rule gives you a process history that survives shell history deletion; the module rule is your persistence tripwire. Now price the exec rule honestly, because its cost decides whether it survives in production: a build server or a container host easily executes 50,000 to 200,000 processes per day, and each execve audit record runs roughly 300 to 500 bytes, so a busy host writes 15 to 100 MB per day of exec telemetry -- 5 to 35 GB per year per host before rotation. On a 200-host fleet that is terabytes of audit storage or a determined shipping pipeline, which is why most clients quietly disable the rule and why the verification question "is the rule actually loaded AND shipped" has two failure points instead of one. Surgical scoping (`-F path=/usr/bin/sudo` style watches instead of global execve) trades coverage for a volume that actually survives budget season. And the lesson that opened this piece applies to every rule above: baseline rules must be tested against a simulated attack, not reviewed as text, or you are auditing the grammar of the rules and not their behavior.

## PAM, sudo, and the honest privilege model

Hardening documents love password policies and skip the privilege plumbing, which is where the engagements are decided. `/etc/sudoers` and `/etc/sudoers.d/` are the real privilege model: `NOPASSWD` entries for service accounts with wildcards (`NOPASSWD: /usr/bin/systemctl restart *` is a shell-injection primitive via the service name argument), `env_keep` entries that carry `LD_PRELOAD`-adjacent variables into privileged contexts, and `requiretty` removed everywhere, which makes cron-and-credential workflows scriptable for me exactly as for the admins. PAM misconfigurations persist the same way: `pam_unix` with `nullok` on legacy images, `pam_succeed_if` lines that quietly bypass requirements for specific uids, and the lingering `pam_env`/`~/.pam_environment` mechanism that executes user-controlled context at login. The verification habit is simple: `sudo -l` as every account you can reach, and diff the union of sudoers fragments against the document that claims to govern them.

| Control layer | Baseline claim | Live verification | Common silent failure |
|---|---|---|---|
| sysctl hardening | file in /etc/sysctl.d | `sysctl -n <key>` per key | key absent on running kernel; namespace overrides |
| BPF surface | unprivileged BPF off | procfs value per host | only set in some containers/hosts |
| SSH | CIS-hardened sshd_config | `sshd -T` effective config | Include fragments override the main file |
| authorized_keys | keys reviewed | per-user key inventory | ex-staff keys never revoked |
| auditd | rules deployed | emulated attack test | arch filter misses 32-bit; rules unloaded |
| sudo | no NOPASSWD sprawl | `sudo -l` per account | wildcard entries, sudoers.d fragments |

The last row of that table is the thesis: every control in a Linux baseline is a claim, and the only verification that counts is the live, attacker-equivalent check -- `sshd -T` not the config file, `sysctl -n` not sysctl.conf, an emulated intrusion not a rules review. A hardening program that cannot show me the output of the check is reciting, and the kernel does not recite -- it either enforces or it does not, and I only get to find out which after you have already been breached.

## The operator decision path: which privilege ladder you climb first

Once I hold a low-privilege shell, the forks start, and each has a tempting wrong answer. Fork one: the box has a suspicious sudoers wildcard or an old-sounding kernel. The tempting option is the kernel exploit -- public exploits feel decisive and demos well. Wrong turn, usually: a kernel exploit crashes machines, and on a production fleet one panic is an incident with your name on the packet capture; meanwhile `sudo -l` takes four seconds and, on most estates I test, hands me root through a wildcard or an `env_keep` trick with zero crash risk. Ladder order is userland first, kernel last, and only when userland is genuinely closed. Fork three: ptrace_scope reads 0 and the same user runs a credential-holding process. The tempting option is to attach and dump everything at once. Wrong turn -- every ptrace attach is a syscall-level fact if auditd works, and a broad sweep converts one quiet access into a burst ofAttach-class events; I attach to the one process whose credentials change the engagement and stop. The discipline across all three forks is identical: demonstrate the capability, do not consume it, and never let the first proof of a control failure also be its loudest exploitation.

## Opsec and cost accounting for the post-exploitation walk

Each step of the Linux post-exploitation walk has a price, and pacing depends on paying attention to it. Reading procfs sysctls and `sshd -T`: free, no audit trail beyond the session itself. `sudo -l` on one account: free; on fifty accounts in a loop: a burst of sudo authentications that a decent SIEM aggregates, so sample, do not census. Planting an authorized_keys key: one file write under a watched path, silent forever after -- the cheapest persistence in the estate, which is precisely why the watch rule exists and why I test whether it exists before relying on anything else. Ptrace credential harvesting: one syscall-level event per attach, invisible without auditd and loud with it -- the technique's whole noise profile is conditional on whether the target bothered with auditd, which is also why I check `auditctl -l` early. Kernel exploits: the loudest thing on the list by an order of magnitude -- crash risk, kernel log entries, EDR-shaped syscalls on modern hosts -- and priced accordingly, last resort only. The rule I hand my own operators: before every post-exploitation action, name the artifact it leaves, the event it would generate if the baseline worked, and whether you need the access or just the finding. An operator who cannot answer that in one sentence is about to convert a report into an incident.

## Failure modes: when the verification itself breaks

Every live check here has a lying mode, and the wrong recovery is expensive. `sysctl -n` returns the key with the right value but the container you actually care about differs: namespaces mean the check must run in the context that runs the service -- the wrong recovery is recording the host value and moving on, which is how container fleets pass audits while every container has `ptrace_scope=0`. `sshd -T` disagrees with the file: that is include-fragment precedence working as designed; the wrong recovery is editing the main file and "confirming" the fix, because the fragment still wins -- find the winning fragment with `sshd -T | grep` plus `sshd -G -C user=deploy,host=x,addr=y`-style matching. And the classic from the opening story: exec rules loaded and logging, all b64 -- test with a 32-bit binary (`file /bin/true` on older distros, or compile one) before declaring execution coverage. One controlled variation per failure, read the exact output, then decide -- the running kernel answers honestly if you ask it in its own language, and the paper kernel never answers at all.

The honest question to carry into every baseline review: if the hardening guide vanished tomorrow, which of its controls would anyone actually notice were missing? Budget the review the same way -- roughly 90 + 60 = 150 minutes for a first pass across accounts, services, and kernel posture, then double that for the first remediation cycle, because verifying a fix costs about as much as finding the gap.

Arithmetic keeps the review honest: 90 + 60 = 150 minutes of first-pass effort per host, and 8 controls x 15 hosts = 120 verification checks that a single afternoon cannot absorb.

Scale it: 12 x 4 = 48 host-checks per review cycle, and 48 - 12 = 36 of those land in the first week alone.

---

**Hasan Adibara** -- Pentest Team Lead (MTN Irancell), Red Team Operations, Web & Network Penetration Testing. PTES / OWASP / MITRE ATT&CK.
