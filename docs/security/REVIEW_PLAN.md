# containerd Security Review Plan

> **Status: fork-local working document.** This plan and everything produced under it live on the
> `security/review-plan` branch of the fork (`randomizedcoder/containerd`) only. It is **not** intended
> for upstream contribution. This document is a **plan only** — no review has been performed yet.
> The companion **implementation document** (per-track review notes, evidence, and findings log) is the
> second step and will be created against this plan.

---

## 1. Purpose

Define a comprehensive, systematic security review of the containerd v2 codebase that:

1. Covers every in-scope subsystem of the threat model with explicit, repeatable review steps.
2. Prioritizes untrusted-input (Class 2) surfaces where past and recent vulnerabilities cluster.
3. Classifies all findings strictly against the containerd threat model and triage guide
   (vulnerability vs. hardening vs. non-vulnerability), avoiding false vulnerability claims.
4. Produces artifacts (implementation .md, findings log, PoC harnesses) that stay on the fork.

## 2. Objectives and success criteria

| # | Objective | Success criterion |
| :-- | :-- | :-- |
| O1 | Cover all threat-model subsystems (CORE, RUN, STORE, CRI, TCB) | Every threat ID in `THREAT_MODEL.md` §5 has an explicit reviewed/not-applicable disposition in the implementation doc |
| O2 | Deep-dive untrusted-input paths (image bytes, image config, checkpoint archives, registry responses) | Taint traces from each Class 2 entry point to every host-side sink are documented |
| O3 | Regression-class review of prior CVEs | Each known-vulnerability class (§7 regression tables) has a checked disposition on current code |
| O4 | Tool-assisted verification | Static analysis, dependency audit, fuzz targets, and race tests run to completion with results recorded |
| O5 | Correct handling of any discovered issues | Every finding is classified per `TRIAGE_GUIDE.md`; suspected non-public vulnerabilities are raised privately with the human contributor and never committed to a public branch |

## 3. Governing documents (required reading before starting each track)

| Document | Role in this review |
| :-- | :-- |
| `docs/security/THREAT_MODEL.md` | Authority for trust boundaries, in/out of scope, Class 1 vs. Class 2 inputs, severity/likelihood |
| `docs/security/TRIAGE_GUIDE.md` | PoC requirements, CVSS stance, non-vulnerability exclusions — findings are classified only against this |
| `docs/security/OPERATOR_GUIDELINES.md` | Deployment assumptions (baseline requirements) treated as axioms during triage |
| `docs/runtime-v2.md` | Track 5 (shims) context |
| `docs/sandbox-api.md` | Track 5 (sandbox controllers) context |
| `docs/cri/architecture.md` | Track 2/3 (CRI) context |
| `docs/content-flow.md` | Track 1/4 (pull, unpack, content) context |
| `docs/transfer.md`, `docs/destination-policy.md` | Track 4 (transfer/SSRF) context |
| `docs/garbage-collection.md` | Track 6 (resource retention) context |
| `docs/namespaces.md` | Namespace propagation (cross-cutting) context |
| `docs/PLUGINS.md` | Track 6/7 (plugin registration, TCB) context |
| `SCOPE.md`, `CONTRIBUTING.md`, `AGENTS.md` | Scope and handling rules for anything that might ever be contributed |

## 4. Review baseline and environment

- **Base branch:** fork `main`, freshly synced with upstream (branch `security/review-plan` created from it).
- **Module:** `github.com/containerd/containerd/v2`, Go 1.27 (see `go.mod`).
- **Primary target platform:** Linux (amd64). Windows-specific code paths are **de-scoped pending
  confirmation** (open question Q1, §14).
- **Test environment (per `BUILDING.md` / `docs/cri/testing.md`):**
  - Dedicated Linux VM or host with root for integration/CRI tests.
  - `runc`, `crun`, and CNI plugin availability as needed per track.
  - Cluster API / e2e tooling (`test/` scripts) for Kubernetes-facing tracks if pursued.
- **Out-of-scope components (TCB dependencies, referred upstream if found):** `runc`, the Linux
  kernel, third-party CNI/NRI/snapshotter plugins, `hcsshim` internals (unless exploitable through
  containerd's usage, per `TRIAGE_GUIDE.md` §5).

## 5. Methodology (applied per track)

1. **Read context:** the track's governing docs (§3) and its threat-model entries.
2. **Map the attack surface:** enumerate entry points (gRPC methods, config inputs, files, sockets),
   trust transitions (where Class 2 / attacker-influenced data crosses into host-side decisions),
   and sinks (privileged file ops, mounts, exec, OCI-spec fields, sockets, image-store writes).
3. **Taint tracing:** for each Class 2 source (image reference, layer bytes, image config values,
   checkpoint archive contents/metadata, registry HTTP responses, annotations/labels), trace to every
   sink and record where (if anywhere) validation occurs. This is the core technique: the recent
   CVE-2026 cluster (CRI-004/CRI-005) are all "unvalidated Class 2 value reaches a privileged sink."
4. **Regression-class review:** for each prior CVE in the track's regression table, verify the current
   fix is present and look for sibling code paths sharing the flawed pattern.
5. **Resource-lifetime review:** goroutine/channel lifecycle, unbounded buffers, missing limits —
   the DoS class (CORE-002, CRI-001) and prior goroutine-leak CVEs.
6. **Tool-assisted checks:** per §8 (lint, static analysis, fuzz targets, `-race`).
7. **Dynamic verification:** per `TRIAGE_GUIDE.md` §1, any candidate vulnerability must be demonstrated
   with an end-to-end PoC against a **running daemon** via standard client paths before it is treated
   as a vulnerability. Isolated unit/integration-only repros are recorded as hardening items at most.
8. **Record:** findings log entry (§10) with track, threat-model mapping, evidence, classification.

## 6. Prioritization

Tracks ordered by (threat-model severity × likelihood) and historical vulnerability density, with
Class 2 untrusted-input surfaces first:

1. **Track 1 — Image pull & unpack** (STORE-001/003/006: Critical/Medium-High)
2. **Track 2 — CRI plugin: Class 2 handling & spec translation** (CRI-002/003/004: High→Critical/Medium-High)
3. **Track 3 — Checkpoint/restore** (CRI-005: Critical/Medium — three recent CVEs; treat as its own track)
4. **Track 4 — Registry client, hosts config, destination policy & transfer** (STORE-004, SSRF class)
5. **Track 5 — Runtime v2, shims, sandbox controllers, NRI** (RUN-*, TCB-001)
6. **Track 6 — Core daemon, gRPC services, events, metadata/content store** (CORE-*, STORE-002/005)
7. **Track 7 — Resource-exhaustion sweep across gRPC/CRI handlers** (CORE-002, CRI-001, RUN-004)
8. **Track 8 — Dependencies, build & CI supply chain** (fork-local posture)
9. **Track 9 — Security docs consistency check** (threat model vs. code)

---

## 7. Review tracks

Each track below lists: **objective**, **code locations** (primary), **focus checklist** (what the
implementation .md must work through), **regression classes** (prior issues whose *pattern* must be
re-checked), and **estimated effort** for planning only.

### Track 1 — Image pull & unpack (untrusted image bytes)

**Threat model:** STORE-001, STORE-003, STORE-006 (partial: CRI-004 for image-config sinks).

**Code locations:**
- `core/unpack/unpacker.go` — layer unpack orchestration
- `pkg/archive/`, `pkg/archive/compression/` — tar extraction, decompression
- `core/remotes/docker/converter.go`, `handler.go` — manifest/index processing
- `plugins/diff/walking/`, `core/diff/` — apply layer → snapshotter
- `plugins/diff/erofs/`, `internal/erofsutils/` — EROFS differ path
- `plugins/snapshots/overlay/`, `plugins/snapshots/native/`, `plugins/snapshots/erofs/` — snapshotter implementations
- `core/content/`, `plugins/content/local/` — ingest/commit (digest verification points)

**Focus checklist:**
- [ ] Path traversal / symlink handling in tar extraction (`pkg/archive`), incl. TOCTOU windows between lstat and use (CVE-2025-47290 pattern); confirm the 2.1.x-era regression fix is present and has no siblings.
- [ ] Permission/attribute application (`chmod`, xattrs, ownership) can never escape the snapshot parent dir (CVE-2021-32760 pattern).
- [ ] Whiteout / opaque-dir handling across snapshotter backends; hardlinks; device nodes; fifos.
- [ ] Decompression bombs: memory/time limits on gzip/zstd; `io.Copy` on attacker-controlled sizes (CVE-2023-25153 pattern for the import path).
- [ ] Manifest/index ambiguity: digest-vs-Content-Type consistent interpretation (GHSA-5j5w-g665-5m35 pattern); malformed OCI documents at every parser.
- [ ] EROFS path: confirm native-EROFS layer bypasses userspace unpack and reaches kernel parser unvalidated; record as accepted-by-design or flag per STORE-006.
- [ ] Where unpack errors surface — do they leak host paths or content-store internals to tenants (info disclosure)?

**Regression classes:** CVE-2025-47290, CVE-2021-32760, CVE-2023-25153, GHSA-5j5w-g665-5m35.

**Methods:** manual taint trace; fuzz (`contrib/fuzz/archive_fuzz_test.go`, converter/fetcher fuzz tests); crafted-image pulls in VM. **Effort:** 3–5 days.

### Track 2 — CRI plugin: Class 2 inputs & Pod-spec translation

**Threat model:** CRI-001, CRI-002, CRI-003, CRI-004 (checkpoint handled in Track 3).

**Code locations:**
- `internal/cri/server/` — `container_create*.go`, `podsandbox*`, `container_exec*.go`, `container_attach*.go`, `container_image_mount*.go`, `container_events.go`, `images/`
- `internal/cri/opts/` — CRI request → OCI spec generation
- `internal/cri/labels/`, `internal/cri/annotations/` — reserved label/annotation namespaces
- `internal/cri/store/`, `internal/cri/sputil/`, `internal/cri/util/`, `internal/cri/sandboxfiles/`
- `pkg/oci/`, `pkg/cdi/` — OCI spec helpers, CDI device injection
- `plugins/restart/` — restart monitor (the CVE-2026-53488 sink)
- Volume handling: image-declared volumes & CRI volume mount translation in `internal/cri/server/`

**Focus checklist:**
- [ ] **Reserved-namespace labels:** image-config `LABEL` values must be stripped/rejected before copying to container labels (`containerd.io/*`, `io.cri-containerd*`) — CVE-2026-53488 pattern; enumerate every consumer of reserved labels and verify each would treat a smuggled value safely if stripping regressed.
- [ ] **Image-config derived values → host-side decisions:** env, entrypoint, workdir, USER, volumes, declared paths used in host file operations or mount sources without validation (CRI-004 sink enumeration).
- [ ] **Image-declared volumes:** arbitrary host-read via image volume paths (CVE-2022-23648 pattern); setuid/enosuid, SELinux label handling on mounts (CVE-2021-43816 pattern).
- [ ] **UID/GID parsing:** integer-overflow/wraparound in user field (CVE-2024-40635 pattern); `runAsNonRoot` enforcement points.
- [ ] **Spec translation fidelity:** capability, namespace, masked/readonly-path mapping grants no more than the CRI request (boundary 2 of threat model).
- [ ] **Exec/attach/resize/stream lifecycle:** goroutine and channel leaks (CVE-2022-23471, CVE-2022-31030, CVE-2025-64329 patterns); `container_execsync`, `container_attach`, resize path, `container_events` streaming.
- [ ] **CDI injection points:** which annotations/devices reach `pkg/cdi` and from whom (feeds Track 3 review).

**Regression classes:** CVE-2026-53488, CVE-2024-40635, CVE-2022-23648, CVE-2021-43816, CVE-2025-64329, CVE-2022-31030, CVE-2022-23471.

**Methods:** manual taint trace + spec-diff harness (create container with crafted image config, inspect generated OCI spec via integration tests); exec/attach soak tests with goroutine dumps. **Effort:** 4–6 days.

### Track 3 — Checkpoint/restore (CRIU)

**Threat model:** CRI-005 (Critical/Medium).

**Code locations:**
- `internal/cri/server/container_checkpoint.go`, `container_checkpoint_linux.go`
- restore path under `internal/cri/server/` (sandbox/container restore), `internal/cri/sandboxfiles/`
- image-store integration on import (feeds Track 6 content/metadata review)

**Focus checklist:**
- [ ] Enumerate every value read from the archive (config, annotations, image references, `container.log`, options) and classify: re-derived from live Pod request vs. trusted from archive.
- [ ] Annotation re-application to restored OCI spec — devices/mounts/hooks sinks (CVE-2026-53492 pattern).
- [ ] Node-local image tag creation from archive-supplied references (CVE-2026-50195 pattern) — image-store poisoning across Pods.
- [ ] File extraction from archive: symlink following, path traversal, absolute paths (CVE-2026-53489 pattern) — all archive file writes.
- [ ] Restore-time re-validation: does restore re-check what CRIU returns, or trust checkpoint metadata (re-trust pattern).
- [ ] DoS: archive size/count limits on import.

**Regression classes:** CVE-2026-53492, CVE-2026-50195, CVE-2026-53489 (all CRI-005).

**Methods:** manual taint trace; crafted-archive PoC against running daemon in VM (checkpoint/restore requires CRIU). **Effort:** 2–3 days.

### Track 4 — Registry client, hosts config, destination policy & transfer service

**Threat model:** STORE-004; SSRF/destination-policy boundary; CRI-004 adjacent (image-reference-derived host decisions).

**Code locations:**
- `core/remotes/docker/` — resolver, fetcher, pusher, authorizer, `config/hosts.go` (hosts.toml)
- `core/remotes/docker/auth/` — credential/token handling
- `internal/netpolicy/`, `internal/localaddr/` — destination policy enforcement
- `core/transfer/`, `plugins/transfer/` — transfer service (pull/push plumbing), `core/transfer/registry/`
- `pkg/dialer/`, `pkg/httpdbg/`
- `internal/cri/server/images/` local pull path (`use_local_image_pull`)

**Focus checklist:**
- [ ] TLS verification defaults per endpoint type; downgrade (https→http) possibilities from redirect/token flows; SSRF per the `TRIAGE_GUIDE.md` §2.3 scope note.
- [ ] Descriptor `urls` (foreign layers) handling — `ignore_descriptor_urls` default-off behavior; document reachability.
- [ ] Credential handling: token/authorization header lifecycle, error-string redaction coverage (hardening class per §2.4 exclusion 1).
- [ ] Redirect handling, token endpoint destinations, proxy interactions (per destination-policy doc).
- [ ] Transfer service gRPC surface reachable by socket clients: input validation on streaming requests.
- [ ] hosts.toml parsing: ambiguous/malformed config effects, mirror fallback ordering.

**Regression classes:** GHSA-5j5w-g665-5m35 (parser ambiguity, overlaps Track 1); historical TLS/redirect downgrades.

**Methods:** manual review; mock-registry harness (HTTP servers with crafted responses/redirects) exercising resolver and destination policy in VM. **Effort:** 2–3 days.

### Track 5 — Runtime v2, shims, sandbox controllers, NRI

**Threat model:** RUN-001 (TCB dep — boundary only), RUN-002/003, RUN-005, RUN-006, TCB-001.

**Code locations:**
- `core/runtime/v2/` — shim lifecycle, socket setup, task service
- `cmd/containerd-shim-runc-v2/`, `cmd/containerd-shim-sandboxed-runc-v2/`, `cmd/containerd-sandbox-init/`
- `core/sandbox/`, `plugins/sandbox/` — sandbox controllers (incl. controller-facing plugin API)
- `internal/nri/`, `plugins/nri/` — NRI integration
- `pkg/shim/`, `pkg/seccomp/`, `pkg/apparmor/` (contrib `contrib/apparmor`, `pkg/seccomp`)
- custom runtime/wrapper config handling in `cmd/containerd/config` / `core/runtime/`

**Focus checklist:**
- [ ] Shim socket creation: path-based, `0600`, namespace-reachable only by intended parties (CVE-2020-15257 pattern — verify no abstract sockets or permissive modes across all shims, incl. sandboxed shim and sandbox-init).
- [ ] Shim binary/args derivation from config and Pod runtimeClass — injection through runtime path/options parsing (RUN-003 wrapper-script pattern).
- [ ] OCI spec handoff integrity: what the daemon writes vs. what the shim consumes; bidirectional ttrpc surface validation.
- [ ] NRI socket + plugin invocation: what NRI plugins can inject into the OCI spec and with what validation (all in-TCB by design; confirm no *untrusted* party reaches the NRI socket).
- [ ] Sandbox controller API inputs (annotations → controller) — Class 2 reachability (Pod annotations are Class 2 via image config? verify — annotations come from the CRI request, which is Class 1; document the reasoning either way).
- [ ] Exit/cleanup paths: pid fd handling, orphaned shim processes, socket file permissions on crash.
- [ ] Supplied security-profile application (seccomp/apparmor/selinux) fidelity through the shim (RUN-003 "silently dropped enforcements" pattern).

**Regression classes:** CVE-2020-15257 (socket reachability), RUN-003 wrapper patterns.

**Methods:** manual review; socket-permission and namespace-reachability tests in VM (hostNetwork workload reachability); shim lifecycle soak (crash/cleanup). **Effort:** 3–4 days.

### Track 6 — Core daemon, gRPC services, events, metadata & content store

**Threat model:** CORE-001..006, STORE-002, STORE-005.

**Code locations:**
- `cmd/containerd/` — daemon bootstrap, socket/debug/metrics endpoints, config
- `plugins/services/` — all gRPC services (tasks, containers, images, content, snapshots, leases, …)
- `plugins/server/` — server wiring
- `core/events/`, `internal/eventq/` — events pub/sub (amplification surface)
- `core/metadata/` — BoltDB stores; `pkg/gc/` — GC policy
- `core/content/`, `plugins/content/local/`, `internal/fsverity/`, `internal/dmverity/`
- `core/leases/`, `core/images/`, `core/containers/`

**Focus checklist:**
- [ ] Directory/file permission creation on startup (daemon root `0700`, state `0711`, plugin dirs) — CVE-2024-25621 pattern; enumerate every `MkdirAll`/`OpenFile` creating state with modes.
- [ ] Socket/endpoint permission enforcement (gRPC socket `0660`; debug pprof socket; TCP metrics with no auth — confirm defaults off and document).
- [ ] Events: subscriber count/resource limits; serialization amplification (CORE-004 documented non-vuln — confirm controls and document residual).
- [ ] gRPC services reachable only via socket (Class 1): input validation is defense-in-depth, not vulnerability surface; record only unexpected EoP beyond authorized-client capability (per root-equivalence).
- [ ] BoltDB metadata: oversized label/extension fields → DoS (CORE-002/CRI metadata class); limit checks.
- [ ] Content store: write-time digest verification, fs-verity enabling conditions, read path non-verification (documented design — confirm), lease/GC interplay for disk-exhaustion residue (STORE-002).
- [ ] Namespace propagation through contexts (`docs/namespaces.md`) — cross-namespace data leakage in services that mix resource lookups.

**Regression classes:** CVE-2024-25621; CORE-002 DoS patterns.

**Methods:** manual review; permission audit script in VM; metadata-bomb PoCs (oversized labels) against running daemon. **Effort:** 3–4 days.

### Track 7 — Resource-exhaustion sweep (gRPC + CRI handlers)

**Threat model:** CORE-002, CRI-001, RUN-004 (daemon-side only).

**Code locations:** `plugins/services/` handlers, `internal/cri/server/` (exec, attach, logs, stats streaming), `core/streaming/`, `plugins/streaming/`, `pkg/timeout/`, `pkg/progress/`.

**Focus checklist:**
- [ ] Per-request goroutine/channel lifecycle: every streaming RPC (exec, attach, portforward, events, stats) audited for leak on client disconnect, resize, and error paths (CVE-2022-23471 / CVE-2025-64329 patterns).
- [ ] Unbounded buffers/slices grown from request fields or image content before validation.
- [ ] Timeouts on blocking shims/CRIU calls; backpressure in event streaming.
- [ ] Log retrieval (`container_logs.go`) bounds: request limits, file-based log rotation handling, path handling of log files.
- [ ] Metrics/debug endpoints resource consumption when enabled (operator-configured; document).

**Regression classes:** CVE-2022-23471, CVE-2022-31030, CVE-2025-64329.

**Methods:** `go test -race` suites; scripted concurrent-streaming soak with goroutine-dump diffing in VM. **Effort:** 2–3 days.

### Track 8 — Dependencies, build & CI supply chain (fork-local posture)

**Threat model:** TCB-001-adjacent; fork's own supply chain.

**Code locations:** `go.mod`/`go.sum`/`vendor/`, `Makefile`, `script/`, `.github/workflows/`, `Dockerfile*`, `contrib/`.

**Focus checklist:**
- [ ] `govulncheck` over module graph; reachable-dependency issues only (per `TRIAGE_GUIDE.md` §5).
- [ ] Pinned tool/binary versions pulled by Makefile/scripts (runc version, CNI plugins, pause image, buildx images in `test/`).
- [ ] GitHub Actions workflows used on the fork: third-party actions pins, `pull_request_target` usage, secrets exposure.
- [ ] Vendored-code drift vs. upstream modules; any patches applied to vendor (there must be none hand-edited).
- [ ] Dockerfiles: base image pinning, `USER` directives in test images.

**Methods:** tooling only. **Effort:** 1 day.

### Track 9 — Security docs consistency check

**Threat model:** documentation accuracy feeding triage quality.

**Focus checklist:**
- [ ] `THREAT_MODEL.md` code-path references vs. v2 tree reality (post-major-refactor moves: `core/`, `plugins/`, `internal/`).
- [ ] `OPERATOR_GUIDELINES.md` claims (permission modes, defaults) vs. actual code behavior — empirically verify each baseline claim in the VM (e.g., socket mode `0660`, debug socket `0660`, `enforce_destination_policy` default).
- [ ] CVE/GHSA references accuracy; severity tables consistent with referenced advisories.

**Methods:** diff docs against verified behavior; record discrepancies. **Effort:** 1–2 days.

---

## 8. Tooling plan

| Tool | Purpose | Notes |
| :-- | :-- | :-- |
| `make check` (golangci-lint et al.) | Lint baseline; per `AGENTS.md` prerequisites | Run on fork; report blockers, don't `nolint` anything |
| `govulncheck ./...` | Reachable dependency vulns | Track 8; `TRIAGE_GUIDE.md` §5 criteria |
| `gosec` (advisory only) | Static pointer for manual review | Never auto-report as findings; verify by hand |
| `go test -race` (unit + integration) | Concurrency/TOCTOU classes | Prioritize `core/unpack`, `pkg/archive`, `internal/cri/server` |
| `go test -fuzz` on `contrib/fuzz/` targets | Parser robustness (tar, converter, fetcher, metadata, images, CRI server fuzz tests) | Seed corpora; record crashes/reports |
| Integration suites (`integration/`, `TestNode` per `docs/cri/testing.md`) | Reachability confirmation of candidate findings | Dedicated root-capable host; **never** `make clean-test` on a shared host |
| Crafted-image / crafted-archive PoC harness | End-to-end PoCs per `TRIAGE_GUIDE.md` §1 | Fork-local; not committed upstream |
| Mock-registry HTTP harness | Track 4 redirect/token/policy behavior | Local only |

## 9. Findings classification and handling

1. **Classify only against `TRIAGE_GUIDE.md`** with `THREAT_MODEL.md` scope:
   - **Vulnerability candidate** — a documented boundary is crossed *and* an end-to-end PoC against a
     running daemon (standard client path) demonstrates impact. Anything less is not a vulnerability
     candidate.
   - **Hardening item** — real weakness, but within an operator-baseline assumption or covered by a
     security exclusion (`THREAT_MODEL.md` §2.4): socket/root-equivalence, authorized-privileges,
     secrets-in-external-errors, unreachable/test-only flaws.
   - **Non-vulnerability (documented)** — matches §2.4 exclusions.
   - **Uncertain** — needs contributor/maintainer judgment; record open questions.
2. **CVSS stance:** apply the guide's component-first rules (socket access → AV:L/PR:H; transitive
   tenant trigger → AV:N/PR:L; scope-change rules; UI:R for induced-pull scenarios).
3. **Disclosure handling (non-negotiable, per `AGENTS.md`):**
   - Suspected **non-public vulnerabilities** are raised **privately with the human contributor**
     first; the contributor decides whether to use the GitHub Security Advisories portal.
   - Findings are **never** placed in public issues, PRs, commits, review comments, or chat, and never
     on any branch pushed publicly — including this fork's public remotes if PoCs are weaponizable.
     PoC harnesses containing working exploits stay local (untracked) until the contributor decides.
   - No upstream PRs, issues, or comments from this effort without explicit contributor approval.
4. **Attribution rules** (if anything is ever contributed): DCO sign-off plus the org-wide AI-attribution
   requirements from `CONTRIBUTING.md`.

## 10. Findings log format (used in the implementation doc)

| Field | Content |
| :-- | :-- |
| ID | `SR-<track#>-<seq>` (e.g., `SR-1-003`) |
| Track / component | Track number + package/file paths |
| Threat model mapping | Threat ID(s) (e.g., CRI-004) |
| Class | Vulnerability candidate / Hardening / Non-vuln / Uncertain |
| Description | What was observed |
| Evidence | Code refs (file:line), tool output, or PoC result |
| PoC status | Not attempted / PoC-against-daemon done / unit-only (hardening max) |
| Disposition | Action, owner, and (if vuln candidate) private-handling status |
| Status | Open / Closed / Referred-upstream (TCB dep) |

## 11. Deliverables

| # | Deliverable | Where |
| :-- | :-- | :-- |
| D1 | This plan | `docs/security/REVIEW_PLAN.md` (fork branch `security/review-plan`) |
| D2 | **Implementation document** (step 2, created against this plan): per-track checklists filled with observations, taint traces, tool runs, findings log, PoC write-ups | `docs/security/REVIEW_FINDINGS.md` (fork only) |
| D3 | PoC harnesses (if any vuln candidates emerge) | Local, untracked; never committed to public remotes |
| D4 | Summary report for the contributor: coverage matrix (O1), regression-class dispositions (O3), tooling results (O4), findings table | Appendix of D2 |
| D5 | Private write-ups for any vuln candidates | Delivered to the human contributor directly, not in-repo |

## 12. Phasing

| Phase | Contents | Tracks | Rough effort |
| :-- | :-- | :-- | :-- |
| 0 | Setup: VM, toolchain, `make check` baseline, read governing docs | — | 0.5 day |
| 1 | Untrusted-input surfaces | 1, 2, 3, 4 | 11–17 days |
| 2 | Daemon, runtime, storage | 5, 6, 7 | 8–11 days |
| 3 | Cross-cutting + consistency + report | 8, 9; write-ups | 2–4 days |

Phases are sequential by priority, but Phase 2 tracks may interleave with Phase 1 if tooling blocks
(e.g., fuzz seed corpus build) stall. Checkpoint after each track: update D2, review with contributor.

## 13. Exit criteria

- Every track checklist item is marked reviewed, not-applicable (with reason), or deferred (with owner).
- Every threat-model §5 threat ID has a disposition row in D2.
- Every regression-class CVE pattern in §7 has a current-code disposition.
- All §8 tool runs recorded (or blocker reported).
- All findings classified per §9; all vuln candidates privately escalated per §9.3.
- Contributor accepts D2 as complete or records deferred items explicitly.

## 14. Assumptions, exclusions, and open questions

**Assumptions**
- All operator baseline requirements (`OPERATOR_GUIDELINES.md` §1) hold in review deployments.
- Class 1 (Kubelet-authored) request content is trusted per the CRI security expectations; review effort
  concentrates on Class 2 content and on grant-no-more-than-requested translation fidelity.
- Socket-authorized callers are root-equivalent; their actions are not vulnerability surface.

**Exclusions**
- Vulnerabilities *inside* `runc`, the kernel, CRIU internals, or third-party plugins (referred upstream).
- Anything already fixed in the synced `main`; historical CVEs are used only as pattern templates.
- Enforcement of registry allow-listing, tenant authorization, proxy egress policy (orchestrator/host
  layer per threat model).

**Open questions (to resolve with the contributor before/while running the plan)**
- **Q1:** Windows code paths (`*_windows.go`, `plugins/diff/windows`, `plugins/snapshots/windows`,
  `internal/cri/server/*_windows.go`, hcsshim usage) — de-scoped or included at reduced depth?
- **Q2:** Depth for non-default snapshotter backends (`devmapper`, `btrfs`, `blockfile`, `lcow`) —
  full checklist or overlay/native/erofs only?
- **Q3:** Should the fork's GitHub Actions (D2 Track 8) be audited for secrets that exist in this fork
  specifically (vs. mirroring upstream), and if so, are there fork-specific secrets to consider?
- **Q4:** Preferred format for PoC harness artifacts (D3) if a vulnerability candidate is confirmed —
  container-based reproducer scripts vs. Go test harness, given they must remain untracked.
- **Q5:** For D2 naming/placement — `docs/security/REVIEW_FINDINGS.md` as proposed, or a different
  location on the fork?

---

*End of plan. Implementation document (step 2) will be created in a follow-up change against this plan.*
