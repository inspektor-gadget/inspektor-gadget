# Agent guidance

Inspektor Gadget is a toolkit for data collection and system inspection on Kubernetes clusters and Linux hosts using eBPF.

## Start here

- [Architecture](docs/reference/architecture.md) explains the deployment modes and main components.
- [Contributing](docs/devel/contributing.md) covers development setup, builds, tests, CI, and contribution requirements.
- [Gadget development](docs/gadget-devel/index.mdx) covers building and testing gadgets.
- [Security policy](docs/SECURITY.md) explains how to report security issues privately.

## Build and test

- Use the Go version specified in `go.mod` for all builds and tests.
- `make` builds the client and container image and requires Docker Buildx. In restricted environments, use writable directories for `GOCACHE`, `GOMODCACHE`, and `GOPATH`. If overriding `DOCKER_CONFIG`, keep Buildx discoverable.
- `make test` generates eBPF and WASM gadget archives with `ig` on `PATH`. Its recipes invoke `sudo` for image build and export, and it runs Go test binaries through `sudo`; some tests require root.
- If `make test` cannot run, run relevant portable Go package tests and report exactly what ran and that the full target was not run.

## Security Analysis

Security vulnerabilities must be reported privately through the channels in [security reporting guidance](docs/SECURITY.md).

### Triage

1. Record the affected version, the actor's starting permissions, the controlled input, the claimed consequence, and the security boundary.
2. Search open and closed issues, open and merged pull requests, public advisories, local known-findings files, and relevant branch history. If the same vulnerability is already tracked or fixed, reject it as a new finding; record whether the fix reaches the reported version.
3. Assess the submitted reproducer/proof of concept against the [reproducer standards](#reproducer-standards). Reject a missing or plainly inadequate reproducer before deeper review.
4. Use a security-triage skill if one fits. Otherwise, inspect the relevant code and documented security model directly. In either case, record a provisional verdict, evidence, counterevidence, and gaps.
5. Make the final decision using the [gates below](#out-of-scope) and the collected evidence, rather than treating a provisional verdict as final.

### Out of scope

Reject a submission as written if it fails any gate below. Name the failed gate and supporting evidence.

- The claimed path must exist in the stated version or revision. Evidence from a different version does not establish the claim.
- A submission that repeats a known vulnerability or asks to backport its existing fix is a duplicate for new vulnerability intake, even if the fix is unreleased or only on another branch.
- If a report claims to cross a security boundary, compare the actor's starting authority with the claimed new capability. Reject it if an intended control interface already grants that capability.
- The submitted reproducer must satisfy the [reproducer standards](#reproducer-standards).

### Reproducer Standards

Assess the submitted reproducer against the following checks. All must pass for the reproducer to be accepted:

- [ ] Is the affected version, environment, configuration, and attacker's starting permissions clear enough to evaluate the claim against the relevant code?
- [ ] Does the submitted evidence show the complete causal sequence: prepared input, required target state, trigger, and observed violation? Is it clear who performs each step and where? Require a comparison control only when needed to rule out another cause.
- [ ] Can the attacker perform the shown actions with only the stated permissions, using the product as shipped? Keep privileged environment setup distinct from attacker actions.
- [ ] Do the observations support the claimed security consequence and boundary crossing? A code-path hit, error, assertion, or placeholder alone does not establish impact.
