# Lab 9 — Runtime Detection & Policy-as-Code

## Task 1
* **Built-in Rules Triggered (9.2):**
  1. `Terminal shell in container` (`Notice`): Triggered by `docker exec -t lab9-target sh -lc 'echo hello-from-shell'`. Alert line: `Notice A shell was spawned in a container with an attached terminal | evt_type=execve user=root ... command=sh -lc echo hello-from-shell terminal=34816 ... container_name=lab9-target`.
  2. `Read sensitive file untrusted` (`Warning`): Triggered by `docker exec lab9-target sh -c 'cat /etc/shadow'`. Alert line: `Warning Sensitive file opened for reading by non-trusted program | file=/etc/shadow ... process=cat ... command=cat /etc/shadow ... container_name=lab9-target`.
* **Custom Rule (`labs/lab9/falco/rules/custom-rules.yaml`):**
```yaml
- rule: Write to /tmp in Container
  desc: Detect any file write under /tmp inside a running container
  condition: open_write and container and fd.name startswith /tmp/
  output: >
    File written under /tmp inside container
    (container=%container.name user=%user.name file=%fd.name cmdline=%proc.cmdline)
  priority: WARNING
  tags: [container, drift]
```
* **Alert JSON from 9.3:**
```json
{"hostname":"c8a4a955af75","output":"2026-12-28T22:23:46.182001350+0000: Warning File written under /tmp inside container (container=lab9-target user=root file=/tmp/my-write.txt cmdline=sh -lc echo test > /tmp/my-write.txt) container_id=5c7eb4d5b458 container_name=lab9-target container_image_repository=alpine container_image_tag=3.20 k8s_pod_name=<NA> k8s_ns_name=<NA>","output_fields":{"container.id":"5c7eb4d5b458","container.image.repository":"alpine","container.image.tag":"3.20","container.name":"lab9-target","evt.time.iso8601":1798496626182001350,"fd.name":"/tmp/my-write.txt","k8s.ns.name":null,"k8s.pod.name":null,"proc.cmdline":"sh -lc echo test > /tmp/my-write.txt","user.name":"root"},"priority":"Warning","rule":"Write to /tmp in Container","source":"syscall","tags":["container","drift"],"time":"2026-12-28T22:23:46.182001350Z"}
```
* **Incident-Relevant JSON Field:** `output_fields["container.id"]` (`5c7eb4d5b458`) and `output_fields["container.image.repository"]` / `tag` (`alpine:3.20`) are present in the structured JSON payload (`output_fields`) even though our custom human-readable `output` string only formatted `%container.name`, `%user.name`, `%fd.name`, and `%proc.cmdline`—crucial for isolating the exact container instance and image during incident response.
* **False Positives & Tuning Plan:** A legitimate workload like NGINX, PHP-FPM, or a JVM application routinely writes temporary cache files, session data, or heap/JIT artifacts under `/tmp/`. To eliminate noise while preserving detection, I would scope the rule to exclude known-good container images or trusted binary paths (e.g., `and not (container.image.repository = "nginx" and proc.name = "nginx")`) and alert specifically on unexpected shells or downloaders (`sh`, `bash`, `curl`, `wget`) writing executable or script files into `/tmp/`.

## Task 2
* **Conftest Results (9.4):**
  * `juice-hardened.yaml`: `30 tests, 30 passed, 0 warnings, 0 failures, 0 exceptions`
  * `juice-unhardened.yaml`: `30 tests, 20 passed, 2 warnings, 8 failures, 0 exceptions`
  * `juice-compose.yml`: `15 tests, 15 passed, 0 warnings, 0 failures, 0 exceptions`
  * Two mapped failures in `juice-unhardened.yaml`:
    1. `FAIL - container "juice" uses disallowed :latest tag` -> `deny contains msg` checking `endswith(c.image, ":latest")` in `k8s-security.rego`.
    2. `FAIL - container "juice" must set runAsNonRoot: true` -> `deny contains msg` checking `not c.securityContext.runAsNonRoot` in `k8s-security.rego`.
* **Compose vs. Kubernetes:** Docker Compose and Kubernetes use completely different YAML schemas (`services.<name>.user` / `read_only` in Compose vs. `spec.template.spec.containers[_].securityContext` in a Kubernetes Deployment), so each requires its own Rego path traversal. Passing all 15 checks on `juice-compose.yml` proves the policy suite accurately distinguishes compliant configurations from non-compliant ones rather than blindly failing every input.
* **Custom Policy (`labs/lab9/policies/extra/hardening.rego`):**
```rego
package k8s.extra_hardening

deny contains msg if {
  input.kind == "Deployment"
  c := input.spec.template.spec.containers[_]
  not contains(c.image, "@sha256:")
  msg := sprintf("container %q image must be pinned by @sha256 digest", [c.name])
}

warn contains msg if {
  input.kind == "Deployment"
  c := input.spec.template.spec.containers[_]
  not drops_all(c)
  msg := sprintf("container %q should drop ALL Linux capabilities", [c.name])
}

drops_all(c) if {
  some cap in c.securityContext.capabilities.drop
  cap == "ALL"
}
```
* **Violating Manifest (`/tmp/violates-my-policy.yaml`) & Runs:**
```yaml
apiVersion: apps/v1
kind: Deployment
metadata:
  name: unpinned-app
spec:
  selector:
    matchLabels: { app: bad }
  template:
    metadata:
      labels: { app: bad }
    spec:
      containers:
        - name: web
          image: nginx:1.27
```
  * `juice-hardened.yaml` run: `34 tests, 34 passed, 0 warnings, 0 failures, 0 exceptions`
  * `/tmp/violates-my-policy.yaml` run: `17 tests, 6 passed, 3 warnings, 8 failures, 0 exceptions` (including `FAIL - container "web" image must be pinned by @sha256 digest` and `WARN - container "web" should drop ALL Linux capabilities`).
* **CI Gate vs. Runtime Detection:** If I could only keep one, I would keep the **Conftest CI policy gate**, because blocking unpinned images and excessive Linux capabilities before deployment prevents vulnerable or over-privileged workloads from ever reaching production. However, **Falco at runtime** still buys visibility into zero-day exploits, compromised dependencies, or live container drift (such as an attacker spawning a shell or dropping payloads in `/tmp/`) inside a workload whose static manifest passed every CI check.
