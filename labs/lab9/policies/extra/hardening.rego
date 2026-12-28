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
