# Lab 12 — VM-Backed Container Isolation with Kata

## Task 1
* **Kernel Versions (`Kata 4.1.0` runtime-rs / Dragonball VMM):**
  * **Host kernel (`uname -r`):** `6.8.0-1073-azure`
  * **`runc` container kernel:** `6.8.0-1073-azure` (identical to the host because `runc` shares the host kernel via namespaces/cgroups)
  * **Kata (`io.containerd.kata.v2`) container kernel:** `6.18.35` (a completely separate guest Linux kernel booted inside the micro-VM)
* **Device Counts & Effective Capability Masks (unprivileged `alpine:3.20`):**
  * **`runc`:** `/dev` entries = `15` | `CapEff: 00000000a80425fb`
  * **Kata (`io.containerd.kata.v2`):** `/dev` entries = `14` | `CapEff: 00000000a80425fb`
* **What an Attacker Learns from `uname -r`:** When a container on `runc` returns `6.8.0-1073-azure`, an attacker who gained code execution inside the container immediately learns the exact kernel build, patch level, and cloud platform (`azure`) of the underlying host node—allowing them to target a single local privilege escalation or container-escape kernel exploit against the shared host kernel. Under Kata, `uname -r` reveals `6.18.35` (the isolated guest micro-VM kernel), meaning any kernel exploit executed inside the container only compromises the disposable guest VM rather than the host OS or neighboring tenants.

## Task 2
* **Startup Times (5 timed runs after warm-up via `time sudo nerdctl run ... true`):**
  * **`runc`:** `0.296s`, `0.319s`, `0.300s`, `0.306s`, `0.374s` -> **Median = `0.306s`**
  * **Kata (`io.containerd.kata.v2`):** `1.576s`, `1.681s`, `1.684s`, `1.605s`, `1.570s` -> **Median = `1.605s`** (~5.2x overhead to boot the guest micro-VM and kernel)
* **I/O Throughput (`dd if=/dev/zero of=/tmp/bench bs=1M count=512 conv=fsync`):**
  * **`runc`:** `73.5 MB/s` (`6.968522s`)
  * **Kata (`io.containerd.kata.v2`):** `58.7 MB/s` (`8.723268s`, ~20% lower throughput)
  * Writing to a real file with `conv=fsync` rather than `/dev/null` forces data through the container's overlay/virtio-fs storage stack and hypervisor I/O boundary, whereas `/dev/null` only tests in-memory character device discard speed.
* **Memory Overhead per Container (`ps -eo rss,comm,args` on idle `sleep 30` containers):**
  * **`runc` (`containerd-shim-runc-v2`):** `15,764 KB` (~`15.4 MB` RSS)
  * **Kata (`containerd-shim-kata-v2` with embedded Dragonball VMM + guest kernel):** `174,724 KB` (~`170.6 MB` RSS), adding ~`155 MB` of memory overhead per sandboxed pod.
* **Workload Placement Table:**

  | Workload | Verdict | Justification |
  |---|---|---|
  | Multi-tenant CI/CD build runners executing untrusted user code | **Kata** | Untrusted builds often request Docker-in-Docker or elevated privileges, so a hardware VM boundary prevents tenant-to-host kernel escapes. |
  | Internal stateless REST API microservices in a single-tenant cluster | **`runc`** | Trusted internal code hardened with Pod Security Standards (`restricted`) avoids paying ~155 MB RAM and 20% I/O overhead per replica. |
  | High-throughput OLTP database or storage-heavy analytics worker | **`runc`** (or **needs more information** on tenant trust) | Direct host-kernel page cache and block I/O avoid the ~20% virtio-fs filesystem penalty, unless untrusted multi-tenancy requires VM isolation. |
* **When Startup Latency Does Not Matter:** The jump from `0.306s` to `1.605s` is irrelevant for **long-lived services, web backends (such as OWASP Juice Shop), and multi-minute batch/CI jobs**, because a 1.3-second one-time boot cost is amortized over hours or days of uptime and dwarfed by application initialization or image pulls.

## Bonus
* **Privileged Container Escape Comparison (`--privileged -v /tmp:/host_tmp`):**
  * **`runc`:** Succeeded completely — the container saw `194` host devices in `/dev` (up from `15`) with full capability mask `CapEff: 000001ffffffffff`, and overwrote `/tmp/lab12-target` on the host (`Host file after runc: OVERWRITTEN_BY_RUNC`).
  * **Kata (`io.containerd.kata.v2`):** Stopped at container creation (`failed to handle message create container: get host path failed: No such file or directory`) because Kata's Dragonball hypervisor refused to pass raw host `/dev` block/character device nodes into the guest VM; the host file remained untouched (`Host file after Kata: original`).
* **Why `--privileged` Differs Under Kata:** On `runc`, `--privileged` disables Seccomp/AppArmor, grants all Linux capabilities (`000001ffffffffff`) against the **host kernel**, and exposes all host `/dev` devices (`194` entries), turning a bind mount or device node into immediate host root access. Under Kata, `--privileged` (when allowed without raw host device passthrough) only grants privileges over the **disposable guest VM kernel (`6.18.35`)** and virtualized guest `/dev` (`14` entries), while any explicitly mounted host path (`-v /tmp:/host_tmp`) still traverses `virtio-fs` with host filesystem permissions enforced by the hypervisor.
* **Honest Limitation of Kata:** Kata does **not** protect against application-layer vulnerabilities (such as SQL injection or stolen API tokens inside Juice Shop) or compromise of data explicitly mounted into the sandbox via host volumes (`-v`).
