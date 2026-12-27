# containerd Security Review — Implementation Status Record

> **Fork-local working document** on branch `security/review-plan` of `randomizedcoder/containerd`.
> Companion to `docs/security/REVIEW_PLAN.md` (rev 1.1). This record tracks implementation status
> **against the plan** — a running account of what has and has not been done — plus the findings log
> and, at completion, the summary report (plan deliverable D3).
>
> **Handling rules apply (plan §9):** suspected non-public vulnerabilities are raised privately with
> the contributor; nothing here or in any public channel discloses weaponizable detail.

---

## 1. Legend

**Checklist status values**
| Value | Meaning |
| :-- | :-- |
| Not started | No work done yet |
| In progress | Partially reviewed |
| Done | Reviewed to the track's method; observations recorded in §3–§11 below |
| N/A | Not applicable, with reason (e.g., Windows scope per plan decision D1) |
| Deferred (V) | Moved to the Phase V verification queue (plan decision D4) |
| Blocked | Prerequisite unavailable; blocker recorded |

**Findings classes (plan §9):** Vulnerability candidate (unverified) / Vulnerability candidate
(verified) / Hardening / Non-vulnerability (documented) / Uncertain.

**Findings IDs:** `SR-<track#>-<seq>` per plan §10.

## 2. Phase overview

| Phase | Scope (plan §12) | Status | Notes |
| :-- | :--- | :--- | :--- |
| 0 | Setup: toolchain, `make check` baseline, governing docs read | **Done** (tooling baseline recorded; see §3) | `make check` clean (P0.5); gosec run + triaged (P0.7); govulncheck run for T8.1 |
| 1 | Tracks 1–4 (untrusted-input surfaces) | **Done** | Track 1 findings: SR-1-001 and SR-1-002 (hardening); Tracks 2–4: no vulnerability candidates — Track 2 all fixes verified present; Track 3 restore surface removed from tree (3 CVE-2026-* sinks gone); Track 4 SSRF screening default-enforced (callscreen/netpolicy). Fixes for SR-1-001/SR-1-002 upstreamed by the contributor as upstream PRs [#14898](https://github.com/containerd/containerd/pull/14898) and [#14888](https://github.com/containerd/containerd/pull/14888) (fork PRs #2/#3 were the staging copies) |
| 2 | Tracks 5–7 (daemon, runtime, storage) | **Done** | No vulnerability candidates across all three tracks: CVE-2020-15257 pattern absent daemon-side; RUN-003 operator-config-only; CVE-2024-25621 fix+migrations present; metadata-bomb bounded 4096 B/label at all four stores; content store digest-verified at commit with fs-verity at publish; streaming lifecycle audited with all three regression fixes verified and no new instances; ContainerLogs absent from this CRI API version. §8–§10. |
| 3 | Tracks 8–9 + summary report (D3) | **Done** | Track 8: zero module-dependency vulns; 6 reachable stdlib findings (go1.27.4 → fixed in 1.27.5) recorded as toolchain-upgrade items; vendor tree drift-free. Track 9: docs consistency clean — no stale paths, no baseline-claim mismatches, no advisory errors. Summary report written (§15). |
| V | Deferred verification of queued candidates | **Done** (2026-12-25) | All ten queue items executed to green (sections 14.2–14.11) in disposable NixOS microvms (fork-local flake on `security/phase-v-microvms`) running a daemon built from the review tree; both findings' PoCs confirmed and both fix branches verified; queue-complete note at 14.12 |

## 3. Phase 0 — setup & tooling runs (plan §8)

| # | Item | Command / check | Status | Result / notes |
| :-- | :--- | :--- | :--- | :--- |
| P0.1 | Review base commit recorded | `git rev-parse HEAD` | Done | `503480ad0` (branch `security/review-plan`, from synced fork `main` `f9bf1e34a`) |
| P0.2 | Go toolchain | `go version` | Done | go1.27.3 linux/amd64 (meets `go.mod` go 1.27) |
| P0.3 | `runc` present (Phase V / integration prerequisite) | `command -v runc` | Done | available (`/etc/profiles/per-user/das/bin/runc`) |
| P0.4 | golangci-lint present (`make check` prerequisite) | `command -v golangci-lint` | Done | available |
| P0.5 | `make check` full baseline run | `make check` | **Done** | Pass: `check-protos` no drift, `golangci-lint run` (GOGC=75) reports 0 issues (2026-12-24, review HEAD) |
| P0.6 | govulncheck (T8.1 prerequisite) | `command -v govulncheck` | **Done** | Installed user-level (`/tmp/bin/govulncheck`, v1.11.0, not on PATH) and run for T8.1: 6 reachable stdlib findings, zero module-dependency findings (section 11.1) |
| P0.7 | gosec (advisory) | `command -v gosec` | **Done** | v2.30.0 (via Nix). 697 raw findings; triaged to zero new findings: G402 x3 = documented localhost/hosts.toml carve-outs (T4.1); G305 x3 = checkpoint-export (trusted input, `..` guard), blob ingest (no fs extraction), CLI install (operator archive); G204 x23 = operator-config execs incl. `erofsutils` mkfs chain (SR-1-001 endpoint); G302/G306 = intentional 0660/0640 perms (T6.1/T9.2); G404/G122 = test rand + os.Root modernization advisory; G104/G115/G304/G301 = volume noise on covered surfaces. Full triage in section 14.2 |
| P0.8 | `go test -race` suites (T7 methods) | `go test -race ./internal/cri/server/... ./core/unpack/... ./pkg/archive/...` | **Done** | All pass. Run per track: T1 (`pkg/archive`, `core/unpack`, `core/diff`), T2/T7.1 (`internal/cri/server`, `internal/cri/io`, `internal/cri/opts`), T4 (`internal/netpolicy`, `core/remotes/docker`, `core/transfer`) |
| P0.9 | Fuzz targets smoke run (`contrib/fuzz`) | `go test -fuzz` per target | **Done** | T1: FuzzApply, FuzzImportIndex (20 s each, 0 crashes). T4: FuzzParseHostsFile (30 s), FuzzFetcher (15 s), FuzzConvertManifest (25 s), 0 crashes |
| P0.10 | Governing security docs read (plan §3) | THREAT_MODEL / TRIAGE_GUIDE / OPERATOR_GUIDELINES | Done | Read in full at plan-drafting time; re-read per track when work starts |

**Blocker log (per AGENTS.md: report blockers rather than weaken checks):**
- govulncheck blocker resolved (P0.6): installed user-level to `/tmp/bin` and run for T8.1. gosec (P0.7) remains not installed — advisory only; install when needed.
- Resolved: `make check` baseline passed clean (P0.5); gosec installed via Nix and triaged (P0.7). No tooling gaps remain.

## 4. Track 1 — Image pull & unpack (STORE-001/003/006)

### 4.1 Checklist status

| Item | Focus (plan §7 Track 1) | Status | Notes / observations |
| :--- | :--- | :--- | :--- |
| T1.1 | Tar path traversal / symlink TOCTOU (CVE-2025-47290 pattern) | **Done** | `pkg/archive/tar.go` `applyNaive` resolves parent paths through `fs.RootPath` (vendored `continuity/fs`), a userspace component walk (`walkLink`) that `Lstat`s each component, resolves links in-root only, and caps at 255 links. The 2.1.0 regression (perf change to `applyNaive`) was reverted in `ac00b8e61`; regression test `SymlinkOverridePath` (`pkg/archive/tar_test.go`, added in `dd2ce49d0`) present. Full `TestBreakouts` suite (38 cases) passes. Existing non-dir entries at the target path are `RemoveAll`'d before creation. Residual TOCTOU windows between `RootPath` resolution and the subsequent open require a concurrent attacker on the host filesystem = root-equivalent (§2.4 exclusion 3). No issue. |
| T1.2 | chmod/xattr/ownership escape (CVE-2021-32760 pattern) | **Done** | `lchmod` (`tar_mostunix.go`) Lstats and skips symlinks; ownership via `os.Lchown`; xattrs via `unix.Lsetxattr` (non-following). Overlay whiteout devices are `mknod(S_IFCHR, 0)` only (no perms). Bonus hardening: device major/minor range-validated before `mknod` (`tar_unix.go` `handleTarTypeBlockCharFifo`); `trusted.*` xattrs from archives rejected. No issue. |
| T1.3 | Whiteouts, hardlinks, device nodes, fifos across backends | **Done** | `validateWhiteout` (tar.go:809) rejects `..`-style whiteout names and runs **before** both converters (default `RemoveAll`-based and `OverlayConvertWhiteout`). Overlay fast path (`core/diff/apply/apply_linux.go`) converts `.wh.` to 0/0 char devices and opaque markers to `trusted.overlay.opaque` xattr on the in-root dir. Hardlinks resolved through `hardlinkRootPath` → `fs.RootPath` + in-root prefix check. Unpacker's parallel-mode `bindToOverlay` workaround annotated with issue ref. No issue. |
| T1.4 | Decompression bombs; unbounded `io.Copy` (CVE-2023-25153 pattern) | **Done** | Import path (`core/images/archive/importer.go`): all ingestion is streamed via `content.WriteBlob` (declared-size enforced, digest computed on write); JSON documents capped at 20 MiB (`jsonLimit`) — the CVE-2023-25153 fix posture is present. Import never writes to host paths (blobs only). Pull path: blobs verified against `desc.Size`/`desc.Digest` at content-store commit; decompression is streaming (32 KiB pooled buffer); manifest fetch capped at `MaxManifestSize` (4 MiB, resolver.go:66). Residual: decompression bombs → disk/CPU exhaustion = STORE-002 (documented, quota guidance). No new issue. |
| T1.5 | Manifest/index parser ambiguity (GHSA-5j5w-g665-5m35 pattern) | **Done** | `validateMediaType` present in `core/images/image.go:394` (rejects manifest-vs-index type confusion) and invoked at 4 sites (168, 206, 345, 363). Schema1 rejected outright in v2 resolver (`resolver.go`: "no longer supported since containerd 2.0"). Registry responses' `Content-Type` stripped of parameters before descriptor typing. No issue. |
| T1.6 | Native EROFS layer → kernel parser (STORE-006) | **Done** | Confirmed as documented: `plugins/diff/erofs/differ.go` `fastcopy` mode copies a native EROFS blob verbatim to `layer.erofs` with no userspace validation; the snapshotter mounts it via loop device (type `erofs`) and the kernel parses attacker-controlled bytes. Optional dm-verity (`applyDmverityPolicy`) adds at-rest verification where configured. Matches STORE-006: accepted-by-design residual, kernel EROFS driver is a TCB dependency. No action. |
| T1.7 | Unpack error surfacing → info disclosure | **Done** | Extraction errors embed host-internal paths (snapshot keys, snapshotter dir paths via `fs.RootPath` failures, apply error wrapping in `unpacker.go` `topHalf`). A live-daemon `ctr images import`, CRI `PullImage`, and a regular Kubernetes Pod reproduced the node-local path; a namespace-limited service account read it in the Pod Event. No credentials; layout-only disclosure. → **SR-1-002** (hardening). |
| T1.8 | Backend-specific input handling: devmapper/btrfs/blockfile (D2 full depth) | **Done** | All three are metadata-driven (keys/parent chains), no direct image-content dereference. **Label-inheritance pattern confirmed** (core finding for this track): image *layer descriptor annotations* with prefix `containerd.io/snapshot/` are inherited into snapshot labels (`FilterInheritedLabels`, applied in `unpacker.go` `layerSnapshotLabels`). Consumers enumerated: (a) devmapper fstype label — inheritable but always overwritten by the snapshotter's own `WithLabels` before use (`WithLabels` merges, later-wins; `mkfs` uses config only) — path closed; (b) `containerd.io/snapshot/max-size` — consumed by erofs block-mode `writableSize` → `X-containerd.mkfs.size` for the writable ext4 image; image annotation can set an arbitrary size (size control on local CRI pulls; a matched sustained-load VM run evicted ten unrelated Pods on the review tree while all ten succeeded with PR #2) → **SR-1-001** (availability hardening under non-default erofs-block-mode config; STORE-002 class); (c) uidmapping/gidmapping labels — explicitly deleted from image annotations by the unpacker (good defense, `unpacker.go:393`); (d) `overlay.upperdir` — write-only label (set at Stat/Update, never read back); (e) erofs deliberately uses `io.containerd.erofs.v1/` prefix for its own labels with an explicit comment about image-annotation spoofing (`blobsource.go:33`) — exemplary pattern. btrfs uses subvolume operations only; blockfile sizes derive from parent-chain metadata. |

### 4.2 Regression-class dispositions

| Pattern | Disposition | Evidence |
| :--- | :--- | :--- |
| CVE-2025-47290 (symlink TOCTOU, 2.1.0 regression) | **Fixed + regression-tested** | Fix revert `ac00b8e61`; test `SymlinkOverridePath` present; `TestBreakouts` (38 cases) passes; `fs.RootPath` walk verified in vendor |
| CVE-2021-32760 (chmod outside target) | **Fixed** | `lchmod` Lstat-guard; `Lsetxattr`/`Lchown`; verified in `tar_mostunix.go`/`tar_unix.go` |
| CVE-2023-25153 (import memory exhaustion) | **Fixed** | Streamed `WriteBlob` + 20 MiB JSON cap in `core/images/archive/importer.go` |
| GHSA-5j5w-g665-5m35 (ambiguous manifest parsing) | **Fixed** | `validateMediaType` + schema1 rejection + `MaxManifestSize` |

### 4.3 Track 1 tooling runs

| Command | Result |
| :--- | :--- |
| `go test -race -count=1 ./pkg/archive/` | ok (6.3s) |
| `go test -race -count=1 ./core/unpack/` | ok (3.2s) |
| `go test -race -count=1 ./core/diff/...` | ok |
| `go test -run TestBreakouts ./pkg/archive/ -v` | 38/38 PASS (incl. `SymlinkOverridePath`) |
| `go test -fuzz FuzzApply -fuzztime 20s ./contrib/fuzz/` | 41,813 execs, 0 crashes |
| `go test -fuzz FuzzImportIndex -fuzztime 20s ./contrib/fuzz/` | 116,224 execs, 0 crashes |

## 5. Track 2 — CRI plugin: Class 2 inputs & spec translation (CRI-001..004)

### 5.1 Checklist status

| Item | Focus (plan §7 Track 2) | Status | Notes / observations |
| :--- | :--- | :--- | :--- |
| T2.1 | Reserved-namespace labels stripped/rejected (CVE-2026-53488 pattern) | **Done** | `util.BuildLabels` (`internal/cri/util/util.go:89`) skips image-config labels in reserved namespaces — `containerd.io/` and `io.cri-containerd` (`clabels.IsReserved`, `pkg/labels/validate.go:48`) — with a warning; also size-validates each label (DoS bound). Applied on both paths: container create (`container_create.go:386`) and sandbox run (`sandbox_run.go:177`). The CVE-2026-53488 sink (restart monitor `containerd.io/restart.loguri` → `binary://` URI, `plugins/restart/change.go:52`) remains reachable only via container labels, which are stripped at source. **Defense-in-depth note:** the sink itself does not re-validate the URI scheme — if the strip ever regressed or another in-process path sets container labels, the exec sink remains (observation; no Phase V PoC warranted for hardening). |
| T2.2 | Image-config values → host-side decisions (CRI-004 sinks) | **Done** | Full sink enumeration: (a) `Labels` → `BuildLabels` (reserved stripped, T2.1); (b) `Volumes` → `volumeMounts` (T2.3); (c) `User` → `oci.WithUser` (T2.4); (d) `WorkingDir`/`Env`/`Entrypoint`/`Cmd` → OCI process fields only (workload config by design — no containerd-internal consumer found); (e) `StopSignal` → workload stop signal only; (f) layer-descriptor annotations → snapshot labels (covered by T1.8 / SR-1-001; containerd-injected `cri.image-ref`/`cri.layer-digest` labels use the inheritable prefix but are set by the daemon for remote snapshotters — consumer is a third-party TCB plugin). No image-config value reaches a host-side privileged decision without the reserved-prefix strip or `fs.RootPath` in place. |
| T2.3 | Image-declared volumes; `nosuid`/SELinux on mounts (CVE-2022-23648 / CVE-2021-43816) | **Done** | CVE-2022-23648 fix present: `WithVolumes` (`internal/cri/opts/container.go:113`) resolves the image-declared container path through `fs.RootPath` (symlink-safe walk) before `copyExistingContents`; destination host paths are containerd-owned (`<containerRootDir>/volumes/<random>`), never image-chosen; destination must be empty. Volume destination forced to an absolute Linux path (`volumeMounts`, container_create.go:498-507). `SelinuxRelabel: true` on image volumes (CVE-2021-43816 posture). No issue. |
| T2.4 | UID/GID parsing overflow / `runAsNonRoot` (CVE-2024-40635) | **Done** | Fix present: `oci.WithUser` (`pkg/oci/spec_opts.go:598`) bounds uid/gid to `[0, math.MaxInt32]` with `strconv.ErrRange`-aware errors — no wraparound to 0. Both container and sandbox user paths go through it (`container_create.go:581`, `sandbox_run_linux.go:260`). `runAsNonRoot` enforcement is Kubelet-side (orchestrator domain, per threat-model CRI-003); containerd's responsibility is identity fidelity — verified. No issue. |
| T2.5 | Spec translation fidelity (grant-no-more-than-requested) | **Done** | Bounded spot-check (Class 1 fields only; Class 2 → spec inputs enumerated in T2.2): privileged container requires privileged sandbox (fail-closed); cgroupns NODE + writable cgroups rejected for non-privileged; writable-cgroups + hostNetwork + userns rejected; masked/readonly paths applied only from CRI request (defaults cleared, container_create.go:845-860); capabilities bounded by host capability set; `WithPrivileged` clears masked paths consistently. All fail-closed combos verified in `container_create.go:780-880`. No image influence on this path. |
| T2.6 | Exec/attach/resize/stream goroutine lifecycle | **Done** (overlaps T7.1) | CVE-2022-23471 fix present: `handleResizing` (`streaming.go:113`) selects on `ctx.Done()` with cancellable contexts at both attach and execsync call sites. CVE-2022-31030 fix present: `cappedWriter` bounds ExecSync stdout/stderr at 16 MiB (`container_execsync.go:73-79`), plus exec timeout → SIGKILL → `drainExecSyncIO` (configurable drain timeout). CVE-2025-64329 fix present: `ContainerIO.Attach` (`internal/cri/io/container_io.go:163`) pairs every group `Add` with `Remove` on both the close-channel and `ctx.Done()` paths, closes the stdin wrapper, and `wg.Wait()`s. No issue. |
| T2.7 | CDI injection points → feeds Track 3 | **Done** | Live create path: `customopts.WithCDI(config.Annotations, config.CDIDevices)` (`container_create_linux.go:103`) — sources are CRI-request fields only (Class 1): the `CDIDevices` field and pod annotations via `cdi.ParseAnnotations` (deprecated path, logged as such). Device names resolve only against operator-managed CDI spec dirs (`cdi.Configure(WithSpecDirs)` from config, `service_linux.go:106`); unresolvable names error. No image-derived CDI path in the live flow — image-annotation smuggling was the checkpoint/restore CVE-2026-53492 (Track 3). No issue. |

### 5.2 Regression-class dispositions

| Pattern | Disposition | Evidence |
| :--- | :--- | :--- |
| CVE-2026-53488 (reserved label → `binary://` exec) | **Fixed** | `BuildLabels` reserved-prefix strip + warning, both container and sandbox paths |
| CVE-2024-40635 (UID wraparound) | **Fixed** | `WithUser` range checks, `ErrRange` handling (pkg/oci/spec_opts.go:598-690) |
| CVE-2022-23648 (image volume arbitrary read) | **Fixed** | `fs.RootPath` in `WithVolumes`/`copyExistingContents`; containerd-owned host paths |
| CVE-2021-43816 (hostPath SELinux bypass) | **Fixed posture** | image volumes use daemon-owned dirs with `SelinuxRelabel: true`; CRI-mount relabel handled at translation |
| CVE-2025-64329 (Attach goroutine leak) | **Fixed** | paired Add/Remove + close channels in `ContainerIO.Attach` |
| CVE-2022-31030 (ExecSync memory) | **Fixed** | `cappedWriter` 16 MiB + drain timeout |
| CVE-2022-23471 (terminal resize leak) | **Fixed** | `handleResizing` ctx.Done select |

### 5.3 Track 2 tooling runs

| Command | Result |
| :--- | :--- |
| `go test -race -count=1 ./internal/cri/server/` | ok (7.4s) |
| `go test -race -count=1 ./internal/cri/io/` | ok (1.1s) |
| `go test -race -count=1 ./internal/cri/opts/` | ok (1.1s) |

## 6. Track 3 — Checkpoint/restore (CRI-005)

### 6.1 Checklist status

| Item | Focus (plan §7 Track 3) | Status | Notes / observations |
| :--- | :--- | :--- | :--- |
| T3.1 | Enumerate archive-sourced values; classify trusted vs. re-derived | **Done** | **The CRI restore surface no longer exists in this tree**: restore-in-`CreateContainer` was deprecated in v2.3 and removed (`91be73ba6`, 2026-07-28); `CRImportCheckpoint` and its `/tmp/checkpoint*` mount/extract flow are gone. Remaining consumers: (a) checkpoint **creation** (`CheckpointContainer`) writes `config.dump` (`RootfsImageName`/`RootfsImageRef`, container_checkpoint_linux.go:182-183) — written for checkpointctl forensics, **no in-tree consumer**; (b) client-side restore opts (`client/container_restore_opts.go`, reachable only via `ctr` — root operator, TCB): reads index annotations (`RefName`, snapshotter label, runtime label), spec blob, rw layer; (c) sandbox-API `Restore` (`plugins/sandbox/controller.go:413`) — forwards to the shim (TCB) with no containerd-side archive parsing. |
| T3.2 | Annotation re-application to restored OCI spec (CVE-2026-53492) | **Done** — sink removed | The CRI path that re-applied archive annotations (CDI devices et al.) into the restored spec was the removed `CreateContainer` restore. `WithRestoreSpec` still restores the spec blob verbatim (`container_restore_opts.go:119-136`) but its only in-tree caller is `ctr` (root). `customopts.WithCDI` on the live path is CRI-request-bounded (T2.7). |
| T3.3 | Node-local image tag from archive reference (CVE-2026-50195) | **Done** — sink removed | `RootfsImageName` has **no consumer** in-tree (only written at creation). `WithRestoreImage` reads `AnnotationRefName` but only `client.GetImage`s an **existing** local image — never creates/updates tags from archive content; root-only caller. |
| T3.4 | Archive file extraction: symlinks/traversal/absolute paths (CVE-2026-53489) | **Done** | Creation side hardened: `copyNoFollow` (lstat regular-file check + `O_NOFOLLOW`, container_checkpoint_linux.go:68-91) reads state-dir files defensively; `os.RemoveAll(cpPath)` before `Mkdir` unlinks pre-existing symlinks; CRIU work dir isolated to fresh `cpPath` (`withCheckpointOpts`); `writeCriuCheckpointData` rejects any `header.Name` containing `..` and `filepath.Join` neutralizes absolute names; tar symlink entries materialize as regular files (`os.Create`). The restore-side extraction path (which unpacked into the container state dir) was removed with the CRI restore (T3.1). |
| T3.5 | Restore-time re-validation of CRIU output (re-trust) | **Done** | Where restore still exists, re-validation is present: `validateCheckpointRuntime` rejects `/`/`\` in runtime names (`client/container.go:51`), `validateCheckpointRuntimeOptions` whitelists `containerd.runc.v1.Options` and rejects `BinaryName` and any other type (`client/container.go:58-77`) — applied at `WithRestoreRuntime`. `resolveCriuPath` accepts only absolute dirs from operator-configured shim PATH (Class 0). CRIU data blob is shim-generated (TCB); no re-trust of untrusted checkpoint metadata remains in-tree. |
| T3.6 | Archive size/count limits on import (DoS) | **Done** | Import-side extraction removed with CRIU-restore. Remaining sizes: checkpoint content blobs come from `task.Checkpoint` (shim, TCB) through the content store (ingest limits apply); checkpoint images pulled from registries traverse the standard pull/unpack path with its caps (Track 1). `EnableCRIU` gates checkpoint creation (`config.go:452`, nil = enabled) — only creation, not restore. |

### 6.2 Regression-class dispositions

| Pattern | Disposition | Evidence |
| :--- | :--- | :--- |
| CVE-2026-53492 (CDI annotation smuggling) | **Removed** (sink deleted) | CRI restore-in-CreateContainer removed by `91be73ba6`; no archive-annotation → spec path remains |
| CVE-2026-50195 (image-tag poisoning) | **Removed** (sink deleted) | no `RootfsImageName` consumer in-tree; `WithRestoreImage` never creates tags; CRImportCheckpoint gone |
| CVE-2026-53489 (`container.log` symlink host read) | **Removed + hardened** | restore-side extraction removed; creation side reads state-dir files via `copyNoFollow` (`O_NOFOLLOW` + regular-file check) |

### 6.3 Track 3 tooling runs

| Command | Result |
| :--- | :--- |
| `go test -race -count=1 ./internal/cri/server/` | ok (7.4s) — includes checkpoint package tests (§5.3) |

## 7. Track 4 — Registry client, hosts config, destination policy & transfer (STORE-004/SSRF)

### 7.1 Checklist status

| Item | Focus (plan §7 Track 4) | Status | Notes / observations |
| :--- | :--- | :--- | :--- |
| T4.1 | TLS defaults; https→http downgrade paths; SSRF scope | **Done** | HTTPS is the default everywhere (docker.io → `registry-1.docker.io` https; non-localhost refs https; localhost refs get documented http-fallback + `skip_verify` only for localhost ports ≠ 80). `skip_verify` requires operator hosts.toml (Class 0). `NewHTTPFallback` (https→http on TLS error) applies only when the operator configured `http` scheme + explicit TLS + non-80 port. `TRIAGE_GUIDE.md` §2.3 SSRF scope: SSRF screening now exists tree-wide via `internal/netpolicy` + `github.com/containerd/callscreen` (see T4.2/T4.4). |
| T4.2 | Descriptor `urls` (foreign layers); `ignore_descriptor_urls` default | **Done** | `IgnoreDescriptorURLs` default **false** (CRI config, zero value) — foreign URLs are used, but non-same-origin URLs route through `netpolicy.DescriptorURLClient` (`fetcher.go:318-365`): a process-wide callscreen client permitting **only public IP addresses over HTTPS** (baseline, no target extension), enforcement default **ON** (`EnforceLocalPullDestinationPolicy *bool` nil → enforce). Same-origin matching excludes mirrors when the screened client is set; RegistryHost.Authorizer and host headers omitted for those requests; schemes restricted to http(s). Wired in CRI local pull (`image_pull.go:290`) and transfer (`core/transfer/registry/registry.go:222`). |
| T4.3 | Credential/token lifecycle; error redaction coverage | **Done** | `stripSensitiveHeadersForExternalURLs` removes Authorization/Proxy-Authorization/Cookie/Cookie2 on external descriptor URLs; `request.sanitizedURL()` (`resolver.go:958-963`) redacts query/auth/fragment via `callscreen.RedactURL` on every logged/errored URL; `netpolicy.SanitizeDeniedURLError` redacts denial errors; tokens cached per scope, basic-auth secrets never logged. Credentials come from kubelet (Class 1) and go only to the host being contacted. |
| T4.4 | Redirects, token endpoints, proxy interactions | **Done** | callscreen checks **every request through the wrapped transport, including each redirect**, and each dialed address immediately before connect (DNS-rebinding defense at dial time) — per vendored `callscreen/README.md`. Token-realm fetches use the same screened per-host client (`WithAuthClient` in `hosts.go`), so registry-advertised realms are screened under the host's policy. Descriptor-URL requests enforce a 10-redirect limit on a per-request copy. Target-class extension (private registry permits its address class) is documented operator-chosen trust. |
| T4.5 | Transfer service gRPC streaming input validation | **Done** | Streaming ingress is windowed (`maxRead` 32 KiB, `windowSize` 2×) with backpressure; `ReceiveStream` accepts only `transferapi.Data` (unknown types logged and ignored, `stream.go:143-205`); archive imports delegate to `pkg/archive` `ImportIndex` (Track 1-verified, fuzz-covered). Transfer service is a root-trust gRPC surface (threat-model boundary 1) with the netpolicy mode threaded via ctx (`plugins/services/transfer/service.go:140`). |
| T4.6 | hosts.toml parsing ambiguities; mirror fallback order | **Done** | hosts.toml is operator config (Class 0), fail-closed: parse errors and unknown capabilities rejected (`parseHostConfig`); non-http server strings default to https; capabilities ordered per file with explicit mirror semantics. Transports cached per (scheme, host, TLS, dial-timeout) key and wrapped with the screener; `ScreenedTransport.Attach` verifies client-update hooks cannot drop the screened transport (bypass defense). |

### 7.2 Regression-class dispositions

| Pattern | Disposition | Evidence |
| :--- | :--- | :--- |
| GHSA-5j5w-g665-5m35 (parser ambiguity; overlaps T1.5) | **Fixed** (T1.5) | `validateMediaType` at all schema translation boundaries (see §4.2) |
| Historical TLS/redirect downgrades | **Fixed + screened** | https-only defaults; operator-scoped fallbacks; callscreen re-checks every redirect and dial |
| SSRF via image-supplied URLs | **Fixed (default-enforced)** | `DescriptorURLClient` public-IP/https-only, enforcement on by default in CRI pull and transfer |

### 7.3 Track 4 tooling runs

| Command | Result |
| :--- | :--- |
| `go test -race -count=1 ./internal/netpolicy/... ./core/remotes/docker/... ./core/transfer/...` | ok (8 packages) |
| `go test -fuzz ^FuzzParseHostsFile$ -fuzztime=30s ./core/remotes/docker/config/` | PASS (30s, 0 crashes) |
| `go test -fuzz ^FuzzFetcher$ -fuzztime=15s ./core/remotes/docker/` | PASS (15s, 0 crashes) |
| `go test -fuzz ^FuzzConvertManifest$ -fuzztime=25s ./core/remotes/docker/` | PASS (25s, 0 crashes) |

## 8. Track 5 — Runtime v2, shims, sandbox controllers, NRI (RUN-*, TCB-001)

### 8.1 Checklist status

| Item | Focus (plan §7 Track 5) | Status | Notes / observations |
| :--- | :--- | :--- | :--- |
| T5.1 | Shim sockets: path-based, `0600`, no abstract sockets (CVE-2020-15257) | **Done** | `pkg/shim.NewSocket` (util_unix.go:140-171): path-based sockets only — `os.MkdirAll(dir, 0700)` + explicit `os.Chmod(path, 0600)` after bind. `CreateSocketAddress` always emits `unix://`-prefixed, SHA-256-hash-named addresses (no attacker-controlled path components; annotation-derived shim `grouping` values are hashed, not interpolated). Abstract support (`isAbstract`, `\x00` prefix) is reachable only via legacy dialers, never from daemon-side address generation. Shims inherit listeners via fd 3 (ttrpc) / fd 4 (pprof) from the daemon (`serveListener(path, fd)` shim.go:475,527). Both runc-v2 and sandboxed-runc-v2 managers create sockets via `NewSocket`; EADDRINUSE → `CanConnect` → `RemoveSocket` rebind (non-debug only). `containerd-sandbox-init` has no sockets. Bootstrap-reported addresses are shim-TCB (in-model). |
| T5.2 | Shim binary/args derivation from config/runtimeClass (RUN-003) | **Done** | `resolveRuntimePath` (shim_manager.go) rejects runtime names containing `/`; absolute paths are operator-config-only (os.Stat existence check). Load path reads bundle `shim-binary-path` file with metadata-store fallback (`resolveLoadRuntime`/`metadataRuntimeName`). `options.Options.BinaryName` reaches `runc.NewContainer` only via daemon-set task options (operator path); checkpoint/restore validation rejects it (Track 3, client restore opts). |
| T5.3 | OCI spec handoff; bidirectional ttrpc surface | **Done** | Daemon writes spec to bundle `config.json` via `NewBundle`: bundle dir `Mkdir 0700` (ns dir 0711); userns bundles widened only to 0710 + remapped-gid ownership (`prepareBundleDirectoryPermissions`, bundle_linux.go:30-42 — group r-x: traversal for the remapped gid, no write for anyone but root). Shim consumes spec via `runc create --bundle` (runc loads + validates); shim-side spec reads are read-only (`ShouldKillAllOnExit` PID-ns check, manager grouping annotations) — no re-serialization, no security-field rewriting. ttrpc surface: daemon-only on the 0600 socket; `CreateTaskRequest.Options` → typeurl-unmarshaled `options.Options`; sandbox API `CreateSandboxRequest` carries Class 1/operator-derived fields only. No untrusted party on any shim socket (root-only reachability). |
| T5.4 | NRI socket/injection surface; no untrusted party reaches it | **Done** | Vendored `adaptation.go:682-704`: `net.ListenUnix` path-based socket (default `/var/run/nri/nri.sock`, operator-configurable `socket_path`), parent dir `MkdirAll 0700`. Socket file itself not chmod'd (kernel default ~srwxr-xr-x; connect requires write → non-owner cannot connect; 0700 parent dir blocks traversal regardless). `getPeerPid` (SO_PEERCRED, plugin_linux.go) captures peer pid for logging only — not an authn boundary, and none needed: same-uid/root-only reachability. External plugins adjust OCI specs (CreateContainer/UpdateContainers) — in-TCB by design (operator plugin mechanism). `disable_connections` config → `WithDisabledExternalConnections` → no listener (inline/pre-launched plugins only). Workloads (non-root uids) cannot reach the socket. |
| T5.5 | Sandbox controller annotations: Class 1 vs. Class 2 provenance | **Done** | Controller-facing annotations are Class 1 only: `sandboxAnnotations` (internal/cri/server/sandbox_run.go:509-516) = pod annotations filtered by the operator `pod_annotations` allowlist (`util.GetPassthroughAnnotations`) + daemon-generated `DefaultCRIAnnotations`; passed via `sb.WithAnnotations` → sandbox record → controller `Create`. No image-config content reaches controller annotations — the pause image config only shapes the sandbox spec process fields (the sandbox's own image, by design). Shim controller (`plugins/sandbox/controller.go:163-172`): `info.Runtime.Name` (operator runtime class) or `coptions.RuntimePath` (operator config, T5.2 rules). `core/sandbox/proxy` is a pure ttrpc client to operator-deployed controllers (no in-tree listener). CRI owns the pod SELinux label; controller-returned labels are ignored with a warning (sandbox_run.go:402-408). |
| T5.6 | Exit/cleanup: pid fds, orphaned shims, socket perms on crash | **Done** | No pidfd in the v2 runtime — shim liveness = exec.Wait + ttrpc connection-close detection. On shim death: `cleanupAfterDeadShim` (core/runtime/v2/shim.go:146) re-execs the shim binary `delete` subcommand (root, bundle-based), collects exit status, publishes events, removes the task record; `cleanupShim` on error paths. Shim-side `cleanupSockets` runs on graceful exit (address file, socket-dir link, debug socket); on SIGKILL/OOM sockets leak (acknowledged in code comments) — leaked sockets are 0600 files in the 0700 root-owned state dir: hygiene, not exposure. Daemon restart re-attaches via `shim_load.go` (T5.2 path). Bundle `Delete()` removes bundle + work dirs. |
| T5.7 | Security-profile application fidelity through the shim | **Done** | No silent drops in-tree. Seccomp (`internal/cri/sputil/seccomp_linux.go:40-79`): privileged → none (kubelet contract); seccomp-unsupported + requested (≠ Unconfined) → hard error `"seccomp is not supported"`; RuntimeDefault → `WithDefaultProfile`; Localhost → node-path profile (kubelet-trusted). Apparmor (`apparmor_linux.go:41-90`): unsupported + requested → hard error; nil → default profile (k8s#51746); Localhost → existence-checked in `/sys/kernel/security/apparmor/profiles`; privileged + RuntimeDefault → none (contract). Spec → bundle config.json → `runc create --bundle` enforces seccomp/apparmor/selinux via libcontainer; the shim never rewrites the spec. Sandbox shim reuses the identical runc-v2 task service (task.go: "nothing about how containers are created, started, exec'd or deleted changes"). Residual RUN-003: wrapper runtime (`BinaryName`) remains operator-config-only (TCB, documented). |

### 8.2 Regression-class dispositions

| Pattern | Disposition | Evidence |
| :--- | :--- | :--- |
| CVE-2020-15257 (abstract socket reachability) | **Not present** (daemon-side paths) | `NewSocket` explicit chmod 0600 + MkdirAll 0700 (`pkg/shim/util_unix.go`); `CreateSocketAddress`/`SocketAddress` always `unix://`-prefixed hash names; abstract prefix reachable only via legacy `AnonDialer` paths (dialing, not listening); `containerd-sandbox-init` socket-free; sandboxed-shim sockets hash-named (no path interpolation from annotation-derived grouping). |
| RUN-003 wrapper injection patterns | **Confined to operator config** (documented residual, TCB) | `resolveRuntimePath` rejects `/` in runtime names; absolute paths operator-config-only; `BinaryName` flows only from daemon-set task options (operator) and is rejected by checkpoint/restore validation (Track 3); seccomp/apparmor application fails loudly when unsupported (T5.7) — no silent-drop pattern found. |

### 8.3 Observations (no findings)

- `NewBundle` writes `config.json` with mode `0666` (umask-trimmed) — mitigated by the 0700 root-owned bundle dir; no exposure, cosmetic only.
- Userns bundles (0710 + remapped-gid) allow the remapped gid to read its own `config.json` (0644, root-owned) through traversal — the spec is not sensitive (it is the container's own spec, mirrored in kubelet/CRI introspection) and write access remains root-only (integrity preserved).
- NRI socket file keeps kernel-default mode (not explicitly chmod'd 0600 like shim sockets) — adequate because the 0700 parent dir is the operative control; hardening to 0600 would be cosmetic.
- Shim socket leak on SIGKILL/OOM (acknowledged in code comments) is a tmpfs hygiene issue, not an exposure (0600 files, 0700 dir).
- No vulnerability candidates from Track 5; Phase V items (socket-permission/reachability tests in VM, lifecycle soak) remain deferred per plan decision D4.

## 9. Track 6 — Core daemon, gRPC services, events, metadata & content store (CORE-*, STORE-002/005)

### 9.1 Checklist status

| Item | Focus (plan §7 Track 6) | Status | Notes / observations |
| :--- | :--- | :--- | :--- |
| T6.1 | State dir/file permission creation (CVE-2024-25621) | **Done** | Daemon: root `MkdirAllWithACL 0700` + **migration `Chmod 0700`** for pre-existing dirs, state `0711`, temp dir `0700` + migration chmod (`cmd/containerd/server/server.go:71-94`). CRI state dir `<state>/io.containerd.grpc.v1.cri` `0700` + migration chmod with explicit comment (plugins/cri/runtime/plugin.go:82-88 — the CVE-2024-25621 fix). Snapshotter roots: overlay/native/erofs/blockfile/btrfs `0700`, devmapper `0750`; per-snapshot `fs 0755`/`work 0711` inside 0700 roots (rootfs mount points). Bolt: metadata db `0644`, devmapper/mount dbs `0600`. CRI: container/sandbox dirs `0755` under 0700 ancestors, checkpoint dirs `0700`, container logs `0640` with `O_NOFOLLOW` (helpers_linux.go:63). Inner-dir permissive modes (content `0755`, ingest `0777`, bolt `0644`) are gated by the 0700 data root — see 9.3 observations. |
| T6.2 | Socket/endpoint permission enforcement; metrics/debug defaults off | **Done** | gRPC + ttrpc + debug (unix) endpoints all via `sys.GetLocalListener`: socket `Chmod 0660` + `Chown(uid,gid)` (configurable, default root), parent `MkdirAll 0770` (`pkg/sys/socket_unix.go:46-77`). Debug server: off by default (`ErrSkipPlugin` when address empty; plugins/server/debug/plugin.go:51-53); unix path → 0660 listener, TCP address → plaintext HTTP (operator opt-in). Metrics: off by default (same pattern, metrics/plugin.go:44-46); TCP plaintext when enabled. TCP gRPC endpoint: config opt-in; TLS when certs configured (plaintext possible if operator omits); only services implementing `RegisterTCP` are exposed (not the full API). |
| T6.3 | Events: subscriber limits; serialization amplification | **Done** | CORE-004 is Non-Vuln per threat model §188-193 (socket access = authorized client, §2.4 exclusion). Controls confirmed: publishers never block (per-subscriber go-events Queue buffers, exchange.go:131-160); CRI container-events queue is time-bounded with discard (`eventq.New(5*time.Minute, …)`, service.go:244). Residual (documented): general events subscriber queues are unbounded per slow subscriber and filter count is unlimted — authorized-client capability only (root-equivalent client can equally pull images to exhaust disk). |
| T6.4 | gRPC services (Class 1): unexpected-EoP-only review per root-equivalence | **Done** | Stance applied: all services reachable only via the 0660 socket / opt-in TCP; ttrpc endpoint serves **only** the events ttrpc service (sole `RegisterTTRPC` implementor). Requests bounded by `DefaultMaxRecvMsgSize` 16 MiB (defaults.go:22). No unexpected EoP found beyond authorized-client capability; container extensions are size-unbounded at the metadata layer but bounded by the 16 MiB request cap (Class 1 — same capability as disk exhaustion via pull). |
| T6.5 | BoltDB oversized label/extension DoS; limit checks | **Done** | `labels.Validate` (4096 B key+value, pkg/labels/validate.go:33-42) enforced at **all four** metadata stores: containers (core/metadata/containers.go:336), content (content.go:811), images (images.go:353), snapshots (`validateSnapshot` on Prepare/Commit/Update, snapshot.go:207,314,537,854). IDs capped at 76 chars (`identifiers`). The Class 2 image path (manifest annotations → snapshot labels via `layerSnapshotLabels`) hits `validateSnapshot` — metadata-bomb bounded at 4096 B/label; label count bounded by manifest size (fetcher limits, Tracks 1/4). |
| T6.6 | Content store: write-time digest verify; fs-verity; read path; lease/GC residue | **Done** | Commit-time verification: incremental digester on write + re-hash fallback when opened without a digest; mismatch → `ErrFailedPrecondition` (writer.go:117-135). fs-verity: `IsSupported(root)` at store init, `Enable` at publish (`finalize`, store.go:668-690); failure is warn-only but blob is still chmod'd read-only (`mode&^0333`). Read path serves CAS blobs without re-verification (documented design). Lease/GC: unreferenced blobs GC'd, expired leases skipped (gc.go:577-578), orphaned ingest dirs aborted+removed by the GC sweep (content.go:895-991) — no residue path beyond leases' intentional lifetimes. |
| T6.7 | Namespace propagation; cross-namespace leakage | **Done** | Namespaces are administrative, not a security boundary — documented (docs/namespaces.md:9-10; trivial for clients to switch). Events subscribers are not namespace-pinned — consistent with that model (any authorized client can also switch namespaces freely). CAS content is shared cross-namespace by design; only names/metadata are namespaced. No cross-namespace authorization exists to violate; per-namespace bolt buckets verified in metadata stores. |

### 9.2 Regression-class dispositions

| Pattern | Disposition | Evidence |
| :--- | :--- | :--- |
| CVE-2024-25621 (world-traversable dirs) | **Fixed in-tree** (fix + migration present) | Daemon root 0700 + `Chmod` migration (server.go:71-77); CRI state dir 0700 + migration chmod (plugins/cri/runtime/plugin.go:82-88); state dir 0711 with per-plugin state under 0700 dirs; shim socket dir 0700 (T5.1 `NewSocket`); snapshotter roots 0700. All inner permissive modes gated by 0700 ancestors. |
| CORE-002 DoS patterns (request handling) | **Bounded** (metadata-bomb class closed) | 4096 B label cap enforced at all four metadata stores incl. the Class 2 image-annotation → snapshot-label path (T6.5); request bodies bounded 16 MiB (`DefaultMaxRecvMsgSize`); IDs ≤76 chars; events queues are the documented CORE-004 residual (T6.3). |

### 9.3 Observations (no findings)

- Content ingest dir is `0777` (store.go:724) and the metadata bolt db is `0644` (plugins/metadata/plugin.go:184) — both gated by the 0700 data root and unreachable by non-root users; cosmetic-only divergence from the 0600/0700 ideal. (Upstream lineage: the ingest dir mode predates the v2 tree.)
- Debug (TCP mode) and metrics endpoints serve plaintext HTTP when configured on non-local addresses — operator opt-in; document in operator guidelines if pursued upstream (Track 9 candidate note, not a finding).
- The events exchange lacks a per-subscriber queue bound and a filter-count cap; aligned with the CORE-004 non-vuln classification, noted as residual for the summary report.
- No vulnerability candidates from Track 6; Phase V items (permission audit script in VM, metadata-bomb PoC) remain deferred per plan decision D4.

## 10. Track 7 — Resource-exhaustion sweep (CORE-002, CRI-001)

### 10.1 Checklist status

| Item | Focus (plan §7 Track 7) | Status | Notes / observations |
| :--- | :--- | :--- | :--- |
| T7.1 | Streaming RPC goroutine/channel lifecycle on disconnect/resize/error | **Done** | **Exec** (`execInternal`, container_execsync.go:112-269): deferred ctx cancel (Start-error Wait hang guard), deferred `process.Delete(WithProcessKill)` via DeferContext, `handleResizing` (CVE-2022-23471 fix, T2), `execIO.Attach` (CVE-2025-64329 paired fix, T2), request-timeout SIGKILL + exitCh wait, `drainExecSyncIO` with configurable drain timeout. **Attach** (`attachContainer`, container_attach.go:48-84): handleResizing + `IO.Attach` (same verified fixes); blocks on IO. **PortForward** (sandbox_portforward_linux.go:32-130): two copy goroutines with buffered `errCh` (cap 2), deferred `stream.Close()`/`conn.Close()` unblock copies, first-error return + 1 s grace drain, ctx-aware; port validated (0 < p ≤ MaxUint16). **Events/stats**: no raw goroutines in stats streaming — `SendInBatches` on the request ctx (client disconnect cancels). **Streaming stack**: vendored `k8s.io/cri-streaming` `ServeExec/Attach/PortForward` use `createStreams` with idle + stream-creation timeouts, `defer ctx.conn.Close()`, `req.Context()` propagation. **In-tree stream manager** (`plugins/streaming/manager.go`): lease-scoped, registered as GC-collectible resource — abandoned streams closed by GC when leases expire; unique names per ns. `go test -race` clean on `internal/cri/server` (6.8 s) and `internal/cri/io` (1.0 s). |
| T7.2 | Unbounded buffers/slices from request fields or image content | **Done** | Bounds enumerated: gRPC request bodies 16 MiB (`DefaultMaxRecvMsgSize`); ExecSync output via `cappedWriter` 16 MiB (T2); registry manifests capped at `MaxManifestSize` ~4 MiB (resolver.go:55-66, enforced in referrers/fetcher, Track 4); labels 4096 B (T6.5) incl. CRI `BuildLabels` size validation (T2.1); snapshot labels hit `validateSnapshot` on the image-annotation path (T6.5); stats streamed in bounded batches (`DefaultStreamBatchSize`); fetcher/transfer IO windowed 32 KiB (Track 4). No unbounded request-field or image-content allocation found. |
| T7.3 | Timeouts on blocking shim/CRIU calls; event backpressure | **Done** | Timeout inventory: shim `loadTimeout` 5 s / `cleanupTimeout` 5 s / `shutdownTimeout` 3 s (core/runtime/v2/shim.go:75-77, applied via `timeout.WithContext`); task state 2 s (plugins/services/tasks/local.go:99); dead-shim cleanup re-exec bounded by `cleanupTimeout`; exec bounded by the CRI request timeout (`opts.timeout` → SIGKILL path) + `drain_exec_sync_io_timeout` (operator config); streaming idle/stream-creation timeouts (cri-streaming `createStreams`). Events: publishers never block on slow subscribers (T6.3) — backpressure deferred to subscriber queues (documented CORE-004). |
| T7.4 | Log retrieval bounds; log file path handling | **Done** (N/A — API absent) | `ContainerLogs` does not exist in this CRI API version (`k8s.io/cri-api/v1` — zero occurrences): kubelet reads container log files directly from the node. Daemon-side surface is log-file *creation* only, verified in T6.1: `0640` mode, `O_NOFOLLOW` on open, parent dirs under the 0700 CRI data root (helpers_linux.go:60-63). Log-reopen API (`container_log_reopen.go`) goes through the shim. |
| T7.5 | Metrics/debug endpoint resource consumption (document) | **Done** | Both off by default (T6.2): debug `ErrSkipPlugin` when address unset (plugins/server/debug/plugin.go:51-53); metrics same (metrics/plugin.go:44-46). When enabled: pprof/heap profiles consume daemon CPU/memory and expose goroutine dumps; unix-socket mode is 0660 (root-only), TCP mode is plaintext HTTP on the operator-chosen address — operator opt-in, documented for the summary report (Track 9 candidate note in 9.3). |

### 10.2 Regression-class dispositions

| Pattern | Disposition | Evidence |
| :--- | :--- | :--- |
| CVE-2022-23471 (resize leak) | **Fixed in-tree** (verified T2; no other instances) | `handleResizing` selects on `ctx.Done()` (container_attach.go:71, container_execsync.go:202); T7.1 sweep found no other resize loops without ctx-awareness. |
| CVE-2022-31030 (ExecSync memory) | **Fixed in-tree** (verified T2; bounds confirmed) | `cappedWriter` 16 MiB + `drainExecSyncIO` with timeout; T7.2 re-confirmed the bound chain (msg-size 16 MiB, manifest ~4 MiB, windows 32 KiB). |
| CVE-2025-64329 (Attach leak) | **Fixed in-tree** (verified T2; no other instances) | Paired `Add`/`Remove` in `ContainerIO.Attach`; T7.1 sweep of exec/attach/portforward/stats/streaming found no unpaired resource acquisition on error or disconnect paths. |

### 10.3 Observations (no findings)

- `drain_exec_sync_io_timeout` defaults to unset (no timer): `drainExecSyncIO` then waits on ctx/attachDone only — bounded by the request timeout for ExecSync, but the streaming-Exec path has no request-level timeout; the drain only triggers after process exit, so no leak results (goroutine lifetime equals the exec process lifetime by design, documented in code comments).
- No vulnerability candidates from Track 7; Phase V items (concurrent-streaming soak with goroutine-dump diffing in VM) remain deferred per plan decision D4.

## 11. Track 8 — Dependencies & build pins (reduced scope per D3)

### 11.1 Checklist status

| Item | Focus (plan §7 Track 8) | Status | Notes / observations |
| :--- | :--- | :--- | :--- |
| T8.1 | `govulncheck` over module graph (reachable only) | **Done** | govulncheck v1.11.0, DB 2026-12 (latest), Go 1.27.4: **6 reachable symbol-level findings, all from the Go standard library; zero module-dependency findings**. IDs: GO-2026-7052 (http2/ReverseProxy trailer CPU), GO-2026-7051, GO-2026-7049, GO-2026-7039 (multipart), GO-2026-7038 (json decode errors), GO-2026-7037 (media-type parsing allocations) — all `go1.27.4` → fixed `go1.27.5` (mirrored in golang.org/x/net v0.63.0 → v0.64.0, not reachable through vendored x/net itself). Reachable traces are registry-facing daemon surfaces: pull client (core/remotes/docker/resolver.go http2), registry auth JSON (auth/fetch.go:219), image converter, debug server, shim runc update. Disposition per TRIAGE_GUIDE §5: toolchain-upgrade item, not a containerd code defect — go.mod requires only `go 1.27.0`, so rebuilding with go ≥ 1.27.5 needs no code change; a malicious-registry-triggered CPU/memory-exhaustion angle exists but is excluded from this pass (network-peer, toolchain-owned; see 11.3). |
| T8.2 | Pinned tool/binary versions in Makefile/scripts | **Done** | Inventory (all `script/setup/`, test-host provisioning only, not shipped): runc v1.6.1 (runc-version), critools v1.38.0, crun 1.29.1, imgcrypt v2.0.0-rc.1, runhcs v0.15.0 + WINCNI commit aa10a0b3 (Windows — OOS per D1), CRIU from openSUSE repo channel (test-only, unpinned — noted), CNI plugins built from the **module-pinned version** (`install-cni` defaults to `go list -m containernetworking/plugins`). Runtime default: pause image `registry.k8s.io/pause:3.10.2` (config.go:75, operator-overridable `sandbox_image`), pulled over HTTPS through the same resolver/netpolicy stack audited in Track 4. No findings. |
| T8.3 | `vendor/` drift; no hand-edits | **Done** | Three-way verified clean: `git status vendor/` empty; `git diff origin/main -- vendor/` empty; `go mod vendor` regeneration produces a **zero-byte diff** (no drift). `go mod verify`: all modules verified against go.sum. No hand-edited vendored files. |

### 11.2 Observations (no findings)

- The 6 stdlib findings are the only reachable results; all fixable by a Go toolchain rebuild (go >= 1.27.5). The x/net mirror exists (v0.63.0 -> v0.64.0) but no vulnerable symbol is reachable through the vendored module itself; bumping it is optional defense-in-depth for the fork.
- The registry-facing reachable traces (pull client http2, auth JSON, media-type parsing) mean a malicious/compromised registry could induce excess CPU/memory allocation during pulls against a daemon built with go1.27.4. Threat-model-wise this sits with the network-peer registry trust boundary; mitigation is the toolchain rebuild, so it is recorded here rather than as a vulnerability candidate. No containerd code change warranted.
- `install-criu` pulls from an openSUSE repo channel without a version pin (test-host-only provisioning); hygiene note for fork test hosts, no production impact.

## 12. Track 9 — Security docs consistency

### 12.1 Checklist status

| Item | Focus (plan §7 Track 9) | Status | Notes / observations |
| :--- | :--- | :--- | :--- |
| T9.1 | Threat-model code references vs. v2 tree reality | **Done** (nothing to reconcile) | THREAT_MODEL.md and OPERATOR_GUIDELINES.md contain **zero code-path references**: no `.go` paths, no `core/`/`plugins/`/`internal/` directory references, no stale v1 tree paths. Both docs are component-structural (shim, snapshotter, CRI plugin, NRI, endpoints), and every component named maps to the v2 tree layout. No post-refactor path drift exists to reconcile. |
| T9.2 | Operator-guidelines baseline claims vs. code (empirical check deferred to Phase V) | **Done** | Every baseline claim verified against code (cross-referencing Tracks 4-8): socket `0660` + UID/GID chown (T6.2, pkg/sys/socket_unix.go:46-77); daemon root `0700` (T6.1 server.go:71-94); state root `0711` with userns traversal dependency (T6.1; userns bundles 0710 + remapped gid per T5.3); CRI plugin dir `0700` (T6.1 plugins/cri/runtime/plugin.go:82-88); debug endpoint off by default, `0660` for unix socket, no permissions for TCP (T6.2 plugins/server/debug/plugin.go:51-53); metrics off by default, **TCP-only listener** (`net.Listen("tcp", ...)`, plugins/server/metrics/plugin.go:67) matching the doc's warning; destination policy default-enforce with log-only mode when disabled (T4: `enforce_local_pull_destination_policy` nil -> enforce); `ignore_descriptor_urls` defaults `false` in both `[plugins.'io.containerd.transfer.v1.local']` (plugins/transfer/plugin.go:272) and the CRI images plugin with `use_local_image_pull` (internal/cri/config/config.go:328,352); the `containerd_transfer_descriptor_url_requests_total` counter and the `following url in descriptor` log line (core/remotes/docker/fetcher.go:363) exist as documented; `sandbox_image` default `registry.k8s.io/pause:3.10.2` (T8.2); linked docs destination-policy.md and image-verification.md exist. **No discrepancies found.** |
| T9.3 | CVE/GHSA reference accuracy; severity table consistency | **Done** | Full inventory: 19 CVE + 14 GHSA references in THREAT_MODEL.md, all format-valid CVE<->GHSA pairs. Descriptions match public advisory summaries, and the containerd-owned classes were independently re-verified as fixed/absent in code during this review: CVE-2020-15257 (T5.1), CVE-2021-43816 (T2.4), CVE-2022-23471 (T7.1), CVE-2022-23648 (T2.3), CVE-2022-31030 (T7.1), CVE-2024-25621 (T6.1), CVE-2024-40635 (T2.2), CVE-2025-64329 (T7.1), CVE-2026-53488 (T2.1), CVE-2026-50195/53489/53492 (T3). Remaining references are runc/ecosystem advisories (CVE-2024-21626, CVE-2025-31133/52565/52881) or description-only (CVE-2021-32760, CVE-2023-25153, CVE-2025-47290) — descriptions consistent with the advisories. Severity attributions spot-checked (CVE-2020-15257 "Rated Moderate by containerd" matches the advisory); no inconsistencies found. |

### 12.2 Observations (no findings)

- Docs consistency pass is clean: no stale code paths, no baseline-claim mismatches, no advisory-reference errors. The only empirical gap is runtime behavior, deferred to Phase V per plan decision D4.
- SR-1-001 shows earlier cross-Pod disk pressure under sustained load, but both trees exhaust storage under continued authorized Pod creation. It is recorded as availability hardening, alongside SR-1-002. Neither has a published advisory.

## 13. Findings log (plan §10 format)

Two hardening items (SR-1-001 and SR-1-002) are recorded below.

| ID | Track / component | Threat model | Class | Description | Evidence | PoC status | Disposition | Status |
| :-- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| SR-1-001 | T1.8 / `plugins/snapshots/erofs/erofs.go:277`, `core/unpack/unpacker.go:388` | STORE-002 | Hardening (availability) | Image layer-descriptor annotations under `containerd.io/snapshot/*` become snapshot labels. In optional EROFS block mode with local CRI pulls, `max-size` selects the unpack-time writable-image size. In a 2 GiB Kubernetes VM, 350 paced crafted-Pod requests drove storage near exhaustion at the request-250 control window: all ten unrelated Pods were evicted with `DiskPressure` on the review tree, while all ten succeeded with PR #2. Both trees later exhausted storage under continued Pod creation. | `erofs.go:277-288,660-682`; `FilterInheritedLabels`; VM evidence in 14.5 | Live daemon and Pod-API load test; matched review/fix window confirms earlier disk pressure, not a distinct exploit beyond authorized resource exhaustion | Strip image-derived `max-size` in `layerSnapshotLabels`; retain sanctioned explicit-label path | Fork PR #2; upstreamed by the contributor as upstream [PR #14898](https://github.com/containerd/containerd/pull/14898) (2026-12-27) — branch rebased onto current upstream `main` at 68fb60964, patch-identical to the Phase V-verified e5cdba4b2 |
| SR-1-002 | T1.7 / `core/unpack/unpacker.go` `topHalf` apply-error wrap; `pkg/archive/tar.go` error strings | — | Hardening | Extraction/unpack errors embed host-internal paths (snapshotter directory layout, snapshot keys); a namespace-limited Kubernetes service account can read the path in its Pod's failure Event. No credentials; layout-only disclosure. | `"failed to extract layer (%s %s) to %s as %q"`; `fs.RootPath`/`os.*` errors carry host paths | PoC against live daemon through `ctr`, CRI, and a regular tenant Pod (V-3, 14.4); fix branch verified on the same paths | Consider path redaction in errors returned to clients; note §2.4 best-effort stance. Chosen: best-effort regex redaction at the five error-creation sites in `core/unpack` (`redactError`, preserves `Unwrap` for errdefs; full error logged server-side); verification improved it to keep the offending entry name (final path segment) | Fix proposed: [PR #3](https://github.com/randomizedcoder/containerd/pull/3) — branch `security/fix/sr-1-002-unpack-error-redaction` (fork `main` only); verified: host layout redacted, entry name kept (`[redacted]/SR_1_002_POC`). Upstreamed by the contributor as upstream [PR #14888](https://github.com/containerd/containerd/pull/14888) (2026-12-26) — branch rebased onto current upstream `main`; upstream bot review (Copilot PR reviewer) addressed in follow-up commits 7ccd477ae (colon-separated mount-option lists redacted, regression tests) and 8ac616afd (gRPC round-trip regression test; the claimed transfer-proxy detail re-join was verified empirically and refuted for these error shapes — details serialize only leaf messages, where the paths do not live). Replies to review comments are the contributor's |

**Remediation workflow (started 2026-12-24):** each finding gets its own fix branch
(`security/fix/<id>-<slug>`) cut from `origin/main`, with a PR targeting the fork's `main`
only (never upstream). The fix branches carry code + tests only; this status document is
updated on `security/review-plan` with the PR reference. SR-1-001 remains an availability hardening
proposal after sustained-load testing; SR-1-002 remains a hardening proposal. Phase V verification
of both fixes is recorded in 14.4 and 14.5.

**Upstreaming (2026-12-26/27, contributor decision):** both fix branches were rebased onto
current upstream `main` (patch-identical to the Phase V-verified commits — verified via
patch-id and tree comparison; SR-1-001 at 68fb60964, SR-1-002 at d932879f0) and opened
upstream by the human contributor per CONTRIBUTING (PRs opened by a human):

- [containerd/containerd#14888](https://github.com/containerd/containerd/pull/14888) — SR-1-002 redaction (opened 2026-12-26). Upstream bot review (Copilot) raised three comments: colon-separated mount-option lists leaked paths after the first (fixed in 7ccd477ae with regression tests using the real `mountAt` error format); daemon roots containing spaces (documented best-effort limitation — widening the match would redact media types/digests/URLs the tests deliberately protect); a claimed gRPC status-details round-trip re-joining unredacted paths (verified empirically and refuted — the transfer service never attaches details server-side, and `errorDetails` serializes only leaf messages; behavior pinned by the round-trip regression test in 8ac616afd). CI re-ran green on both follow-ups locally (build, vet, gofmt, tests, race, golangci-lint).
- [containerd/containerd#14898](https://github.com/containerd/containerd/pull/14898) — SR-1-001 max-size label strip (opened 2026-12-27).

Fork PRs #2/#3 remain as staging copies (same branch heads). Replies to upstream review
comments are written by the contributor.

## 14. Phase V — deferred verification queue (plan decision D4)

Populated 2026-12-24 (contributor elected to proceed with Phase V). Environment: disposable
NixOS microvms (microvm.nix via the fork-local flake on branch `security/phase-v-microvms`;
see nix/README.md) running a daemon built from the tree under test (buildGoModule, in-tree
vendor/, CGO off, go 1.27.4). The host is not modified (no root on host; `make clean-test`
never run). PoC harnesses with weaponizable payloads stay local/untracked per plan section
9.3 and decision D4; the committed fixtures are deterministic disclosure-of-behavior markers.

### 14.1 Queue

| ID | Item | Source | Why queued | Priority | Status |
| :-- | :-- | :-- | :-- | :-- | :-- |
| V-1 | gosec advisory run + triage | P0.7 / T8.1 | Tooling gap; advisory depth | — | **Done** (14.2) |
| V-2 | SR-1-001 deep-dive: false-positive analysis + daemon PoC (erofs block-mode `max-size` annotation) | SR-1-001 | Image-controlled size finding; confirm reachability and impact end-to-end | High | **Done** (14.5) — ten delayed unrelated Pods evicted with `DiskPressure` on the review tree; ten succeeded with PR #2 in the matched window |
| V-3 | SR-1-002 deep-dive: unpack error propagation through `ctr`, CRI, and Pod Events | SR-1-002 | Open hardening finding; confirm host-path disclosure to a tenant | High | **Done** (14.4) — live-daemon PoC confirmed through a regular Pod and namespace-limited service account; fix redaction verified |
| V-4 | T9.2 empirical baseline: socket/state-dir/debug/metrics perms on a running daemon | T9.2 | Code-verified only; confirm runtime behavior | Medium | **Done** (14.3) — all checks pass |
| V-5 | T7 streaming soak: concurrent exec/attach with goroutine dumps, diff for leaks | T7.1 | Static lifecycle audit only | Medium | **Done** (14.10) — 215 execs, delta-0 goroutines, no lingering frames |
| V-6 | T5 socket reachability: hostNetwork pod reaching daemon socket / shim sockets | T5.1 | Code-verified only | Medium | **Done** (14.6) — all checks pass on a live daemon |
| V-7 | T6 metadata-bomb PoC: oversized labels rejected end-to-end | T6.5 | Code-verified only | Low | **Done** (14.7) — cap enforced end-to-end (import + daemon API) |
| V-8 | T1 crafted-image pull suite: symlink/parent-dir/deep-path cases end-to-end | T1 | Static audit only | Medium | **Done** (14.8) — all patterns sanitized in-root, host sentinels clean |
| V-9 | T4 mock-registry harness: redirects, foreign URLs, netpolicy enforcement at runtime | T4 | Static audit only | Low | **Done** (14.11) — foreign urls denied pre-dial, metadata redirect blocked, clean pull unaffected |
| V-10 | T2 spec-diff harness: crafted image config to generated OCI spec | T2 | Static audit only | Low | **Done** (14.9) — every image-config process field lands in the generated spec, reserved label stripped, overflow User rejected |

### 14.2 V-1: gosec triage (advisory)

gosec v2.30.0 (Nix), 697 raw findings. Triage by rule against track coverage:

| Rule (count) | Triage |
| :-- | :-- |
| G104 (357) unhandled errors | Volume noise; errcheck-class. Reviewed tracks cover the error paths that matter; no boundary-relevant gaps |
| G115 (109) int conversion | Volume noise; security-relevant conversions audited in T2 (UID bounds, CVE-2024-40635) |
| G304 (94) file inclusion via variable | 25 in untrusted-input packages, all mapped: content store reads are digest-keyed (T6.6); pkg/archive wrappers are the T1-verified openat2/O_NOFOLLOW path; CRI paths are daemon-internal or kubelet-provided (T2); hosts.toml is operator config (Class 0); checkpoint-export below |
| G301 (50) dir perms > 0750 | Intentional modes (T6.1 audit) |
| G204 (23) subprocess with variable | Operator-config execs (T5.2 runtime paths); `internal/erofsutils` mkfs chain is the SR-1-001 endpoint (confirms the chain); integration/failpoint are test code |
| G302 (20) file perms > 0600 | Intentional 0660/0755/0711 modes verified in T6.1/T9.2 (the CVE-2020-15257 mitigation itself is a G302) |
| G306 (13) WriteFile perms > 0600 | 0644 files inside 0700 roots (T6.1/T9.2 stance); tests/tools |
| G703/G702 (14) defer err | Noise |
| G404 (5) weak rand | All in test/integration content generators |
| G103 (4) unsafe | fsverity/reaper syscall wrappers; known |
| G402 (3) InsecureSkipVerify | CRI: `IsLocalhost(host) && u.Scheme == "http"` only (documented carve-out, screener-wrapped, T4.1); hosts.toml `skip_verify` (operator, Class 0); ctr CLI |
| G305 (3) traversal on extract | checkpoint-export `writeCriuCheckpointData`: trusted shim input, `..` reject + `filepath.Join` sandbox + regular-files-only `os.Create`; `ImportIndex` ingests blobs into the content store (no fs extraction); `client.Install` (operator archive, T1-verified apply) |
| G122 (2) filepath.Walk race | Advisory: os.Root modernization direction; daemon-internal dirs |

**Result: zero new findings.** One observation: the G122 os.Root advisory aligns with the
industry move to root-scoped filesystem APIs; a candidate future hardening epic (not this pass).

### 14.3 V-4: empirical permission baseline — PASS

`nix run .#test-baseline-vm` (branch `security/phase-v-microvms`). Boots the review-tree
daemon in a microvm with the default config and asserts the T9.2 baseline claims on the
live filesystem. All 12 checks pass:

| Check | Expected | Result |
| :-- | :-- | :-- |
| daemon root `/var/lib/containerd` | 0700 | PASS |
| state dir `/run/containerd` | 0711 | PASS |
| grpc socket | 0660, root:root | PASS |
| debug socket | absent | PASS |
| metrics listener | absent | PASS |
| ctr roundtrip over the socket | ok | PASS |
| content store dir | 0755 | PASS |
| metadata bolt dir | 0711 | PASS |
| `meta.db` | 0644 (documented observation, 9.3) | PASS |

Every code-verified T9.2 claim holds empirically on a running daemon (go1.27.4 build of the
review HEAD). Serial-log evidence in the disposable VM; not retained.

### 14.4 V-3: SR-1-002 unpack-error propagation to `ctr` — CONFIRMED (PoC against a running daemon)

`nix run .#test-unpack-error-vm`. Fixture (deterministic, no network): a docker-archive
image whose single layer contains a name-collision pair — regular file `SR_1_002_POC`
followed by regular file `SR_1_002_POC/child` — so `mkparent` (pkg/archive/tar.go) fails
with ENOTDIR carrying the full host path. `ctr images import` (unpacks by default) fails
with this client-visible error on the review HEAD:

```
ctr: failed to extract layer (application/vnd.docker.image.rootfs.diff.tar
sha256:6cc1acc...) to overlayfs as "extract-... sha256:...": mount callback failed on
/var/lib/containerd/tmpmounts/containerd-mount2149231010: mkparent
/var/lib/containerd/tmpmounts/containerd-mount2149231010/SR_1_002_POC: not a directory
```

The host-internal layout (`/var/lib/containerd/tmpmounts/...`) is disclosed to the
`ctr images import` client. SR-1-002's PoC status moves from "Unverified candidate" to
"PoC-against-daemon done" for this client path (class unchanged: Hardening). Direct
socket access is root-equivalent under TRIAGE_GUIDE section 2.1. The fix branch ran the
same flavor with `expectRedaction = true`. Kubernetes tenant exposure was tested in the
follow-up below.

Observation from fixture construction (new, empirical): an entry named `../../../../X` is
NOT rejected by the unpacker — `fs.RootPath` (vendored continuity) lexically collapses
dot-dot components against `/`, placing the entry inside the extraction root. Confirms
Track 1's sanitization-not-rejection stance; no traversal escape exists. No finding.

**Fix-branch verification (PR #3, branch `security/fix/sr-1-002-unpack-error-redaction`).**
Same flavor, `expectRedaction = true` (app `test-unpack-error-vm-fixed`), daemon built
from the fix branch (nix tree overlaid; worktree). First run PASSED the redaction check
but FAILED the entry-naming check — the placeholder-only redaction also removed the name
of the layer entry the unpacker choked on:

```
ctr: ... mount callback failed on [redacted]: mkparent [redacted]: not a directory
```

That is a diagnosability regression, so the fix branch was improved (commit 209ae1aeb,
pushed; PR #3 updated): the redactor now keeps the final path segment — for extraction
failures it is the tar entry name (image content the client already knows), otherwise a
daemon-internal file name; neither discloses the node's directory layout. Unit tests
extended (`layer entry name kept`); `go test ./core/unpack/` and `golangci-lint run
core/unpack/...` clean. Re-run: ALL PASS —

```
ctr: ... mount callback failed on [redacted]/containerd-mount2609689435: mkparent
[redacted]/SR_1_002_POC: not a directory
```

Host layout redacted, offending entry named. The full unredacted error is still logged
server-side. PR #3 head is now 209ae1aeb; contributor review still pending.

**Kubernetes follow-up.** The single-node VM runs the daemon from the review tree,
Kubernetes API server and kubelet, and a local CNI bridge. A service account limited to
the `sr-review` namespace creates a regular Pod (no `hostNetwork`) from the crafted
image and lists its Events. The review-tree Event includes
`/var/lib/containerd/tmpmounts/containerd-mount.../SR_1_002_POC`; the PR #3 fix
branch emits `[redacted]/SR_1_002_POC` instead. Both guests passed all VM sentinels:
`/tmp/containerd-k8s-unpack-error-review-cni/serial.log` and
`/tmp/containerd-k8s-unpack-error-fixed-cni/serial.log`. This confirms tenant-visible
host layout disclosure and effective redaction. The Event contains no credentials or
host file contents; the finding remains hardening under TRIAGE_GUIDE section 2.3.

### 14.5 V-2: SR-1-001 EROFS block-mode max-size annotation — cross-Pod startup impact under sustained load

The revised fixture carries a bounded `containerd.io/snapshot/max-size=67108864`
layer-descriptor annotation. Each VM runs a daemon built from the selected source
tree, with erofs block mode and a configured `16MiB` writable-image default.

| Path | Review-tree result | Fix-branch result |
| :-- | :-- | :-- |
| `ctr images import --snapshotter erofs` | Label retained on the committed snapshot; convert-mode unpack left no `rwlayer.img` | Label stripped; no `rwlayer.img` |
| CRI `PullImage`, default transfer selection | Label retained; `diff applied mode=convert`; no `rwlayer.img` | Label stripped; no `rwlayer.img` |
| CRI `PullImage`, `use_local_image_pull = true` | Label retained; one `rwlayer.img` of 67,108,864 logical bytes and 372,736 allocated bytes | Label stripped; one `rwlayer.img` of 16,777,216 logical bytes and 221,184 allocated bytes |
| Regular Kubernetes Pod, `use_local_image_pull = true` | Four writable images appeared after the Pod: one 67,108,864 logical bytes (372,736 allocated), three at the 16 MiB default | All four new writable images were 16,777,216 logical bytes |
| Explicit label on a separately prepared active snapshot | 80 MiB `rwlayer.img` materialized | Same; sanctioned label path preserved |

The earlier V-2 record incorrectly treated the separately labeled active snapshot
as proof that image import alone allocated that size. The two convert-mode paths
show it did not. The local CRI pull does allow image-authored metadata to choose
the unpack-time writable-image size, but the measured image was sparse and did
not exhaust the guest filesystem. At that stage the test showed size control but no disk-exhaustion impact;
the later sustained-load follow-up below changed the assessment. Child snapshots do not inherit the committed layer's
labels (`core/snapshots/storage/bolt.go`), so the record does not claim a larger
container writable layer.

Evidence: `/tmp/containerd-sr1001-no-mkfs/serial.log` (ctr import),
`/tmp/containerd-sr1001-cri-default-asserted/serial.log` (default CRI),
`/tmp/containerd-sr1001-cri-local-asserted/serial.log` (local CRI),
`/tmp/containerd-sr1001-cri-default-fixed/serial.log` (fix branch, default CRI),
`/tmp/containerd-sr1001-cri-local-fixed-asserted/serial.log` (fix branch, local CRI),
`/tmp/containerd-k8s-erofs-review-cni/serial.log` (regular Pod), and
`/tmp/containerd-k8s-erofs-fixed-cni-v2/serial.log` (regular Pod, fix branch).
The Kubernetes guest uses a namespace-limited service account and local CNI bridge.
The Pod-triggered size difference is confirmed; the sparse allocation still does not
demonstrate disk exhaustion or daemon denial of service.

**Bounded-storage follow-up (2026-12-25).** A disposable Kubernetes VM mounted
a 48 MiB volume at `/var/lib/containerd` and pulled a tiny crafted image whose
layer-descriptor annotation requested a 1 GiB writable image. An unrelated Pod
succeeded before the pull. On the review tree, the crafted pull created a
1,073,741,824-byte logical `rwlayer.img` with 988,160 allocated bytes; the
containerd filesystem used 12,256,256 of 41,921,536 bytes after the pull.
The unrelated Pod still succeeded afterward. On the PR #2 fix branch, the
image was 16 MiB logical, the filesystem used 12,574,720 bytes after the
pull, and the unrelated Pod also succeeded. These runs did **not** demonstrate
disk exhaustion or denial of service, and the fixed run used slightly more
physical space in this setup. Evidence:
`/tmp/containerd-k8s-erofs-bounded-review-final/serial.log` and
`/tmp/containerd-k8s-erofs-bounded-fixed-final/serial.log`.

**Dense-layer follow-up (2026-12-25).** A fixed-seed Python PRNG generated a
deterministic 100 MiB non-sparse file inside the crafted OCI layer; the
descriptor requested a 1 GiB EROFS writable image. With `/var/lib/containerd`
on a 256 MiB guest volume, a regular Pod on the review tree triggered kernel
`critical space allocation error` messages for the loop device while unpacking.
The pull failed during EROFS conversion (`readdirent .: bad message`) after
those block I/O errors. On the PR #2 fix branch, the same layer failed earlier
with `no space left on device` while writing into the configured 16 MiB
writable image; no outer-filesystem allocation error was observed. The
unrelated Pod succeeded before and after the crafted pull on both branches.
This is evidence of transient outer-disk pressure from image-controlled sizing,
but not sustained daemon or node denial of service. Evidence:
`/tmp/containerd-k8s-erofs-dense-review-final/serial.log` and
`/tmp/containerd-k8s-erofs-dense-fixed-final/serial.log`.

**Concurrent Pod follow-up (2026-12-25).** A Kubernetes VM submitted six
additional Pods that repeatedly pulled the same crafted 100 MiB layer while
three unrelated Pods pulled a separate image from another loopback registry.
Kubelet parallel image pulls were enabled, and the VM sampled free space on
the 256 MiB `/var/lib/containerd` volume during the test. On the review tree,
the minimum observed available space was zero bytes and the kernel repeatedly
reported loop-device allocation errors. All three unrelated Pods nevertheless
started successfully. On the PR #2 fix tree, the minimum available space was
76,877,824 bytes and all three unrelated Pods also started. A later unrelated
Pod succeeded in both final runs. The proposed cross-Pod startup denial of
service was **not demonstrated** by this workload. The free-space sample is a
minimum over the run, so it does not establish that a victim pull was active
at the exact instant space reached zero. Evidence:
`/tmp/containerd-erofs-concurrent-review-v1/serial.log` and
`/tmp/containerd-erofs-concurrent-fixed-v2/serial.log`.

**Sustained-load follow-up (2026-12-25).** The Kubernetes VM served ten distinct
100 MiB dense-layer digests on an isolated 2 GiB containerd filesystem. A
namespace-limited service account created Pods through the Kubernetes API;
it had no containerd socket access. Kubelet parallel image pulls were enabled.
A burst-only test submitted ten crafted-image Pods alongside ten unrelated
Pods. All ten unrelated Pods succeeded on both trees. The review tree briefly
had zero free bytes, compared with a 784,986,112-byte minimum on PR #2.

The 1,000-request test then submitted ten crafted-image Pods and ten unrelated
Pods together, followed by one crafted-Pod request every 100 ms for 1,000
requests. All 1,020 requests were accepted on both trees. Five of the initial
ten unrelated Pods failed on the review tree with containerd-root `ENOSPC`
errors in their Events; all ten succeeded on PR #2. Both trees later reached
zero free bytes and a separate post-load control failed. This larger run also
exhausted the original `/24` CNI address pool, so its later failures do not
isolate the annotation effect.

A corrected `/16` CNI test delayed ten unrelated Pods until request 250 of a
350-request stream. At that point the review tree had 32,059,392 bytes free;
all ten delayed Pods were evicted with `DiskPressure`. At the same point PR #2
had 735,735,808 bytes free, and all ten delayed Pods completed successfully.
All 370 requests were accepted on each tree. The fixed tree later also sampled
zero free bytes and its separate post-load control failed. These results show
that image-controlled sizing advances the point at which unrelated Pods
encounter disk pressure in this opt-in configuration, and that PR #2 delays
that pressure window. Both trees exhaust storage under continued Pod creation,
so the load test does not establish a distinct denial-of-service exploit or a
general disk-quota defense. The fixed comparison included console logging for the
initrd activation unit after two earlier fixed-VM boots failed before
containerd started; that logging change does not alter the containerd fix or
the test workload.

Evidence: `/tmp/containerd-erofs-burst-review-v1/serial.log`,
`/tmp/containerd-erofs-burst-fixed-v1/serial.log`,
`/tmp/containerd-erofs-flood-review-v1/serial.log`,
`/tmp/containerd-erofs-flood-fixed-v1/serial.log`,
`/tmp/containerd-erofs-window-review-v2/serial.log`, and
`/tmp/containerd-erofs-window-fixed-debug/serial.log`. The corrected `/16`
window test stayed below its address capacity; the original `/24` 1,000-request
run also exhausted Pod IP addresses and cannot establish a sustained
annotation-specific effect.

### 14.6 V-6: T5 socket reachability — PASS (CVE-2020-15257 posture on a live daemon)

`nix run .#test-cri-socket-reachability-vm`. First CRI flavor. The guest runs the CRI
plugin with documented defaults; a crafted OCI pause image named `registry.k8s.io/pause:3.10.2`
(static busybox + the pause loop — the podsandbox controller builds the sandbox process from
the image entrypoint) is imported into the `k8s.io` namespace, so `ensurePauseImageExists`
LocalResolve hits and nothing is ever pulled (the guest has no network; the CRI event
monitor picks the imported image up into its store). CRI is driven with grpcurl + the
vendored `k8s.io/cri-api` `api.proto` (self-contained, no server reflection; the flake's
nixpkgs pin no longer ships crictl). The sandbox runs with host network
(`linux.securityContext.namespaceOptions.network = NODE` in this cri-api version), the
exact CVE-2020-15257 attack precondition. All 18 checks pass:

| Vantage point | Check | Result |
| :-- | :-- | :-- |
| CRI plumbing | plugin up by default (Version over the daemon socket), pause LocalResolve, runp, SANDBOX_READY, container create/start/RUNNING, ExecSync roundtrip | PASS |
| pod (root, hostNetwork) | `/run/containerd` absent in the pod mount namespace | PASS |
| pod (root, hostNetwork) | `/proc/net/unix` LISTS the daemon socket — the netns really is shared (positive control) | PASS |
| pod (root, hostNetwork) | no abstract socket owned by containerd or a shim (`ss -x -a -p` owners; the guest's own systemd varlink/dbus sockets are abstract but unrelated) | PASS |
| guest root | connect to the daemon socket works (control for the tooling) | PASS |
| guest nobody | daemon socket (0660 root:root) connect refused | PASS |
| guest | shim sockets `/run/containerd/s/<sha256-hex>`: dir 0700, each 0600 root:root | PASS |
| guest nobody | shim socket connect refused | PASS |
| guest | OCI bundle dirs (the `config.json` dirs under `…runtime.v2.task/k8s.io/<id>`) 0700 | PASS |

**Confirmed empirically (was code-verified only):** with the network namespace shared — the
CVE-2020-15257 attack precondition — the daemon's and shims' sockets are still unreachable
from the pod. Every containerd socket is path-based and the paths do not exist in the pod's
mount namespace; additionally the modes (0660 daemon, 0600 shims, 0700 dirs) block non-root
connects even if a path were reachable via hostPath. No T5 record changes. Two nuances
recorded:

- `/run/containerd/s` (the shim socket dir) is 0700 — that is what T5.1's `NewSocket`
  `MkdirAll(…, 0700)` produces; `/run/containerd` itself is 0711 (V-4).
- `/run/containerd/runc/<ns>/<id>` (runc's own per-container state, NOT a containerd
  bundle) is 0711 — runc-internal. The containerd bundle dirs next to it (the ones holding
  `config.json`) are 0700 per T5.3; the flavor distinguishes them by that marker.

Operational notes: protojson omits zero values (SANDBOX_READY, CONTAINER_RUNNING, exitCode 0)
— the grpcurl driver passes `-emit-defaults`; `hostNetwork` is expressed as
`namespaceOptions.network = NODE` in this cri-api; the sandbox hostname must be empty for
NODE network (runc refuses to set a hostname without a private UTS namespace). Serial-log
evidence in the disposable VM; not retained.

### 14.7 V-7: T6.5 metadata bomb — PASS (label cap enforced end-to-end)

`nix run .#test-metadata-bomb-vm`. The same OCI fixture (nix/crafted/metadata-bomb-image.nix)
built twice — a `containerd.io/snapshot/max-size` layer-descriptor annotation of 4100 chars
(key 29 B + value 4100 B = 4129 B > the 4096 B cap: the vector) and of 4000 chars
(4029 B ≤ cap: the control). The images store is exercised directly over the daemon API with
grpcurl + the vendored `images.proto` (`-H "containerd-namespace: default"`). All checks pass:

| Store | Path | Result |
| :-- | :-- | :-- |
| snapshots | oversized annotation via `ctr images import` (the same inheritance vector as V-2, on the default snapshotter) | REJECTED at import: `failed to prepare extraction snapshot … info.Labels` citing `greater than maximum size` — the bomb never reaches bolt (not stored, not truncated) |
| snapshots | under-cap control import | PASS: imported + unpacked; the annotation lands intact on the committed layer snapshot (4000-byte value read back via `ctr snapshot label`) |
| images | `Images/Create` with a 4200-char label over the daemon API | REJECTED: `image.Labels: label key and value length (4204 bytes) greater than maximum size (4096 bytes), key: bomb: invalid argument` |
| images | `Images/Create` with an under-cap label | PASS: stored, `Images/Get` reads it back (the store path is live, not merely erroring) |

**Confirmed empirically (was code-verified only):** the 4096 B label cap holds end-to-end on
the image-reachable path (untrusted image → snapshot labels) and over the daemon API
(images store) — the metadata-bomb DoS T6.5 recorded is bounded at the store boundary. No
T6 record changes. Note: `validateTarget` accepts format-only descriptors (no blob-existence
check), so the API probe needed no real content — Create is metadata-only by design.

### 14.8 V-8: T1.1 crafted-layer extraction suite — PASS (all patterns sanitized in-root)

`nix run .#test-pull-escape-vm`. One crafted OCI image whose layer carries the TestBreakouts
patterns (nix/crafted/pull-escape-image.nix): a write through a symlink whose target is the
absolute `/escape-target` (CVE-2025-47290 pattern), a write through a symlink whose target
NAMES the daemon state dir (`/var/lib/containerd`), a 6-level dot-dot entry name
(`../../../../../../marker-v8-parentdir` — six up from the extraction root = guest `/`), an
absolute entry name, deep-but-legal nesting, and a normal-extraction control. All checks pass:

| Check | Result |
| :-- | :-- |
| IMPORT_COMPLETES | PASS — the hostile layer imports cleanly: the patterns are neutralized by sanitization (in-root resolution), matching T1's recorded dot-dot-collapse observation, not by rejection |
| HOST_SENTINELS | PASS — no marker at any host destination the entries name: guest `/` (`marker-v8-parentdir`, `marker-v8-abs`), `/var/`, the daemon state dir (`/var/lib/containerd/marker-v8-state`), `/escape-target/`; the tmpmounts dir is clean after import |
| IN_ROOT (via an active snapshot's lowerdir) | PASS — every marker present inside the committed layer snapshot: `escape-target/marker-v8-symlink` (the absolute target resolved against the root), `var/lib/containerd/marker-v8-state` (the state-dir-named target resolved in-root, under the rootfs), `marker-v8-parentdir` (dot-dot collapsed to the rootfs root), `marker-v8-abs`, `deep/a/…/f/marker-v8-deep`, plus the control |

**Confirmed empirically (was code-verified only):** on a live daemon, `fs.RootPath` in-root
resolution contains every pattern T1.1 recorded — writes through absolute-target symlinks
land inside the rootfs (including a target naming the daemon state dir), dot-dot and absolute
entry names collapse into the rootfs, and deep nesting materializes cleanly. The 2.1.0-style
regression (write-through-symlink landing outside the root) would fail HOST_SENTINELS. No
T1 record changes; this closes the queue item that the in-tree `TestBreakouts` suite (38
cases, including `SymlinkOverridePath`) already covers — the flavor is its end-to-end
daemon-side complement.

### 14.9 V-10: T2.1/T2.2/T2.4 spec-diff — PASS (image config faithfully translated, overflow rejected)

`nix run .#test-cri-spec-diff-vm`. A spec-probe image (nix/crafted/spec-probe-image.nix:
busybox-static rootfs + `/work`) whose image config carries User `1000:1000`, an env marker, a
working dir, an Entrypoint the container runs, and two labels — one inside the `containerd.io/`
reserved namespace, one regular. CRI `CreateContainer` sends **no** command/env/cwd/user
overrides, so every process field in the generated OCI spec (bundle `config.json`) must come
from the image config and nothing else. All 12 checks pass:

| Check | Result |
| :-- | :-- |
| DAEMON_UP / CRI_UP / FIXTURES_IMPORTED / CRI_SEES_PROBE | PASS — daemon up, CRI answered, pause + spec-probe + user-overflow fixtures imported into `k8s.io`, the CRI store lists the probe image |
| RUNP / SANDBOX_READY | PASS — hostNetwork sandbox (NODE netns, like V-6) reaches SANDBOX_READY |
| SPEC_CREATED / SPEC_RUNNING | PASS — the probe container creates and runs from the image config alone |
| SPEC_MATCHES | PASS — bundle `config.json`: `process.user.{uid,gid}=1000`, `process.cwd="/work"`, the env marker `SR_V10_ENV=from-image`, `process.args` exactly the image Entrypoint+Cmd (the pause loop); the reserved-namespace label is absent from the spec |
| LABELS_STRIPPED | PASS — container record (`ctr -n k8s.io containers info`): `containerd.io/sr-v10-reserved` absent (the daemon logs it as a skipped reserved-namespace label with a "possible malicious image" warning), `sr.v10/label=ok` merged in (T2.1 BuildLabels) |
| EXEC_FIDELITY | PASS — runtime matches the spec: ExecSync `id -u`→1000, `pwd`→/work, `printenv SR_V10_ENV`→from-image |
| OVERFLOW_REJECTED | PASS — the CVE-2024-40635 pattern: a second image with User `2147483648` (MaxInt32+1) is rejected at CreateContainer with `invalid USER value "2147483648": uid out of range`; never wrapped to 0 |

**Confirmed empirically (was code-verified only):** the CRI spec translation is a faithful
one-way mapping of image-config values into the bundle spec (User→`process.user`,
Env→`process.env`, WorkingDir→`process.cwd`, Entrypoint/Cmd→`process.args`), `BuildLabels`
strips the `containerd.io/` reserved namespace from image labels while merging regular ones,
and the `oci.WithUser` int32 range check rejects an overflowing uid at create instead of
wrapping. This closes the T2 record's queue item; no finding changes — T2.1/T2.2/T2.4 stand
as recorded.

### 14.10 V-5: T7.1 streaming soak — PASS (delta-0 goroutines, no lingering frames)

`nix run .#test-cri-stream-soak-vm`. A long-running busybox container (the V-10 spec-probe
fixture's loop) absorbs 25 rounds of 6 concurrent ExecSyncs — quick `/bin/true`, a 1 s slow
exec, a marker-echo, and a `exit 7` exec (concurrent results must never be scrambled) — plus
the request-timeout SIGKILL path (5 × `sleep 30` with `timeout: 2`) and a 60-token
Exec/Attach/PortForward storm against the cri-streaming request cache. Pre/post goroutine
dumps come from the debug socket, which this flavor's config enables as the observation
instrument (every other flavor keeps it off; the V-4 baseline asserts its absence). All 12
checks pass:

| Check | Result |
| :-- | :-- |
| DEBUG_UP / BASELINE_DUMP | PASS — debug socket serving goroutine dumps; baseline taken after an 8 s settle: 40 goroutines |
| SOAK_EXEC | PASS — 150 concurrent ExecSyncs, every slot returning the right exit code (0×5, 7 for the exit-7 slot), the marker stdout intact through the base64 roundtrip |
| SOAK_TIMEOUT | PASS — 5 timeout execs SIGKILLed + rejected with `timeout 2s exceeded` (the drainExecSyncIO path), never left running |
| SOAK_STREAMS | PASS — 20 × Exec/Attach/PortForward RPCs each return a valid streaming URL (request-cache tokens, 1 min TTL; abandoned by design) |
| NO_LINGERING | PASS — post-soak dump has zero `execInternal`/`execInContainer`/`attachContainer`/`handleResizing`/`drainExecSyncIO`/`serve*`/`portForward` frames; the cri-streaming HTTP *listener* goroutine (steady-state) present in BOTH dumps, so the diff compares like for like |
| GOROUTINE_DELTA | PASS — post-soak 40 = baseline 40 (delta 0) after 150 execs + 5 timeout kills + 60 tokens |

**Confirmed empirically (was code-verified only):** the T7.1 lifecycle audit holds under
concurrency — the shared `execInternal` path (the same one the websocket Exec transport
drives via `execInContainer`) leaves nothing behind: deferred context cancel + `process.Delete`,
`handleResizing` on a nil resize channel (ctx-terminated), paired `ContainerIO.Attach`
Add/Remove, `cappedWriter`, and the timeout `drainExecSyncIO` path all clean up after
themselves. Scope note: the cri-streaming websocket *transport* (ServeExec/Attach/
PortForward HTTP handlers) was not driven — no websocket client in the harness — but its
request-serving goroutines are in the forbidden-frame set above, and the transport's
copy loops are the T7.1 static-audit surface; the daemon-side lifecycle under load is the
empirically soaked part. No finding changes; T7.1 stands as recorded. The T6.2 debug-socket
posture note is unaffected: the socket is opt-in config, root-only (0660), and enabled here
solely as the dump source.

### 14.11 V-9: T4.2/T4.4 mock-registry harness — PASS (netpolicy enforced at runtime, default config)

`nix run .#test-mock-registry-vm`. A loopback mock registry (python stdlib, started by the
self-test) serves three images, pulled through CRI `ImageService/PullImage` with the DEFAULT
daemon config — the point being that the whole screening chain is the default posture (the
local transfer plugin exports `enforce`; nil `enforce_destination_policy` → true):

| Check | Result |
| :-- | :-- |
| MOCK_UP | PASS — registry listener (127.0.0.1:5000) + honey-token listener (127.0.0.1:5001) up; every request logged |
| CLEAN_PULL / CLEAN_LISTED | PASS — the control image pulls and unpacks over loopback http (the documented T4.1 localhost carve-out); listed in the CRI store — screening does not break legitimate pulls |
| FOREIGN_DENIED | PASS — a layer descriptor with off-origin urls (`http://127.0.0.1:5001/…`, `https://127.0.0.2:5001/…`) is denied before dial: 2 `destination policy denied descriptor URL` daemon log lines (both urls consulted → also empirically confirming `ignore_descriptor_urls` defaults false), then the registry-blob fallback fails the pull (extraction error — the fallback blob is not a layer) |
| FOREIGN_NO_CALLBACK | PASS — the honey-token listener the urls name is never contacted: zero hits, proving the denial happens pre-dial (callscreen screens the request and each dialed address before connecting) |
| REDIRECT_DENIED | PASS — a blob GET 302 to the cloud metadata address is denied by the screened registry transport (`WithTarget`-extended policy: loopback+http; 169.254.169.254 is the metadata class) with the sanitized, client-visible error: `failed to pull and unpack image …: failed to do request: destination policy: Get "http://169.254.169.254/latest/meta-data/": dial tcp 169.254.169.254:80: callscreen: blocked 169.254.169.254 port 80 (metadata): class not permitted` |

**Confirmed empirically (was code-verified only):** the T4.2/T4.4 runtime posture —
descriptor-URL requests route through the process-wide public+https client and are denied
pre-dial for loopback targets; registry redirects are screened per request by the
WithTarget-extended transport; denials reach the CRI client sanitized; and the default
config enforces all of it. The SSRF screening claimed in the triage guide's scope update is
now demonstrated end-to-end. No finding changes; T4 stands as recorded.

### 14.12 Queue complete

All ten Phase V items (V-1 through V-10) are **Done** (14.2–14.11): every queue item has run
to green against a daemon built from the review tree, with evidence directories and the
flavor commands recorded above. SR-1-001 and SR-1-002 remain hardening findings
after the sustained-load follow-up. Both fix branches have behavioral verification.
No other finding changed classification as a result of Phase V.

## 15. Summary report (plan deliverable D3)

**Scope completed:** Phases 1-3 (code review tracks 1-9) against `origin/main` @ `d85114547`,
with fix branches cut from `origin/main` and fork PRs opened for both findings.
Phase V VM verification is recorded in section 14. Windows was out of
scope (D1).

**Current assessment:** SR-1-001 and SR-1-002 are hardening findings. The
sustained-load test showed that PR #2 delays disk pressure, while both trees
still exhausted storage. All 52 checklist items across the 9 tracks are Done.
Eleven regression classes (10 in-tree fixes plus one class removed by deletion) were
verified present and effective. Fixes are on fork PRs #2 and #3. One toolchain
upgrade recommendation (Go 1.27.5) came from govulncheck.

### 15.1 Threat-model coverage matrix (all 25 threat IDs)

| Threat ID | Verdict from review | Coverage (status doc) |
| :--- | :--- | :--- |
| CORE-001 (socket access, Non-Vuln) | Confirmed Non-Vuln; 0660/chown endpoints verified | T6.2, T6.4 |
| CORE-002 (request DoS, High) | No new vectors: bounds enumerated (16 MiB msgs, 4096 B labels, ~4 MiB manifests), streaming lifecycles audited, all 3 regression fixes present | T6.4, T6.5, T7 |
| CORE-003 (BoltDB tampering, Non-Vuln) | Confirmed Non-Vuln; db 0644 inside 0700 root, label validation | T6.1, T6.5 |
| CORE-004 (events DoS, Non-Vuln) | Confirmed Non-Vuln; CRI container events time-bounded, publishers never block | T6.3 |
| CORE-005 (config tampering, Non-Vuln) | Confirmed Non-Vuln; operator file-ownership baseline documented | T9.2 |
| CORE-006 (world-traversable dirs, High) | CVE-2024-25621 fix + migration chmods verified at all roots | T6.1 |
| RUN-001 (runc escape, Critical, TCB) | External dependency; pins current (runc 1.6.1 test-host), advisory refs accurate | T8.2, T9.3 |
| RUN-002 (runc replacement, Non-Vuln) | Confirmed Non-Vuln; operator-owned dirs baseline | T5.2, T9.2 |
| RUN-003 (custom runtime wrapper, Critical) | Runtime names reject `/`; absolute paths operator-config-only (TCB) | T5.2 |
| RUN-004 (host resource exhaustion, High) | Daemon-side sweep clean: streaming/exec/attach bounded, shim lifecycle timeouts | T7.1-T7.3 |
| RUN-005 (shim socket cross-ns, Moderate) | Path-based 0600 sockets, hashed addresses; CVE-2020-15257 pattern absent | T5.1 |
| RUN-006 (unaudited execs, Repudiation) | Shim events + NRI SO_PEERCRED logging verified | T5.4, T5.6 |
| RUN-007 (env secrets leak, High) | By-design image config; spec handoff never rewrites security fields | T5.3 |
| STORE-001 (unpack path traversal, Critical) | Unpack pipeline hardening verified; CVE-2025-47290 regression class absent | T1, T9.3 |
| STORE-002 (disk exhaustion, Moderate) | SR-1-001: PR #2 delayed disk pressure in a matched VM run, but continued Pod creation exhausted storage on both trees; availability hardening | T1, T6.5 |
| STORE-003 (image parser exploit, High) | Manifest/descriptor paths bounded; fuzz smokes pass | T1, T4 |
| STORE-004 (registry MITM, High) | HTTPS-only screening (netpolicy/Callscreen), TLS verify, credential redaction | T4 |
| STORE-005 (at-rest blob tampering, Non-Vuln) | Confirmed Non-Vuln; commit-time digest verification + fs-verity at publish | T6.6 |
| STORE-006 (native EROFS kernel, High) | EROFS surfaces audited full-depth (D2); exposure operator-scope | T1 |
| CRI-001 (CRI request DoS, High) | 7 regression classes verified fixed; streaming bounded | T2, T7 |
| CRI-002 (volume/setuid bypass, High) | CVE-2022-23648 and CVE-2021-43816 fixes verified | T2.3, T2.4 |
| CRI-003 (UID bypass, Moderate) | CVE-2024-40635 fix verified ([0, MaxInt32]) | T2.2 |
| CRI-004 (image config as control input, Critical) | CVE-2026-53488 fix verified; SR-1-001 is an image-descriptor-annotation hardening item | T2.1, T1 |
| CRI-005 (checkpoint re-trust, Critical) | CRI restore surface removed from tree; all three CVE-2026-* sinks deleted | T3 |
| TCB-001 (external plugins, Critical) | NRI socket root-only; vendor tree drift-free; govulncheck module graph clean | T5.4, T8 |

### 15.2 Regression-class disposition rollup

| Regression class | Disposition | Where |
| :--- | :--- | :--- |
| CVE-2020-15257 (abstract shim socket) | Fixed in-tree (path-based sockets) | T5.1 |
| CVE-2021-43816 (SELinux relabel bypass) | Fixed in-tree (SelinuxRelabel: true on image volumes) | T2.4 |
| CVE-2022-23471 (resize goroutine leak) | Fixed in-tree (ctx-aware handleResizing) | T2.6, T7.1 |
| CVE-2022-23648 (volume path traversal) | Fixed in-tree (fs.RootPath) | T2.3 |
| CVE-2022-31030 (ExecSync memory) | Fixed in-tree (cappedWriter 16 MiB) | T2.5, T7.1 |
| CVE-2024-25621 (world-traversable dirs) | Fixed in-tree + migration chmods | T6.1 |
| CVE-2024-40635 (UID overflow) | Fixed in-tree ([0, MaxInt32]) | T2.2 |
| CVE-2025-64329 (Attach leak) | Fixed in-tree (paired Add/Remove) | T2.5, T7.1 |
| CVE-2026-53488 (LABEL to reserved label) | Fixed in-tree (BuildLabels reserved-prefix strip); loguri sink residual noted | T2.1, T2.7 |
| CVE-2026-50195 / 53489 / 53492 (checkpoint re-trust) | Removed (CRI restore surface + sinks deleted) | T3 |

### 15.3 Tooling results rollup

| Tool | Result | Where |
| :--- | :--- | :--- |
| govulncheck v1.11.0 (reachable, symbol-level) | 0 module-dependency findings; 6 stdlib findings (go1.27.4, all fixed in go1.27.5) — toolchain-upgrade item | T8.1 |
| make check (check-protos + golangci-lint, GOGC=75) | Pass — 0 issues | P0.5 |
| gosec v2.30.0 (advisory, Nix) | 697 raw findings; triaged to 0 new findings (all mapped to covered surfaces or documented carve-outs) | P0.7, section 14.2 |
| go mod verify | All modules verified | T8.3 |
| go mod vendor (regeneration) | Zero diff — no drift, no hand-edits | T8.3 |
| go test -race (pkg/archive, core/unpack, core/diff, internal/cri server+io+opts, internal/netpolicy, core/remotes/docker, core/transfer) | All pass | T1, T2, T4, T7.1 |
| go vet (touched packages) | Clean | fix branches |
| Fuzz smokes (FuzzApply, FuzzImportIndex, FuzzParseHostsFile, FuzzFetcher, FuzzConvertManifest) | Pass | T1, T4 |
| NixOS microvm harness (the original ten Phase V flavors plus Kubernetes Pod/Event variants for SR-1-001 and SR-1-002) | Original sentinel sets green; both Kubernetes variants and their fix-branch comparisons passed with a regular Pod and namespace-limited service account; daemon built from each source tree (go 1.27.4, CGO off, in-tree vendor/) | sections 14.2–14.11; Kubernetes follow-ups in 14.4–14.5 |

### 15.4 Findings table (provisional classification per TRIAGE_GUIDE.md)

| ID | Title | Class | Status | Remediation |
| :--- | :--- | :--- | :--- | :--- |
| SR-1-001 | Image layer `max-size` annotation controls EROFS unpack-time image size on optional local CRI pulls | Hardening (availability) | Ten delayed unrelated Pods evicted with `DiskPressure` on review tree, ten succeeded with PR #2 in matched `/16` CNI test; later saturation occurred even with fix (V-2, 14.5) | Upstream [PR #14898](https://github.com/containerd/containerd/pull/14898) (strip label in `layerSnapshotLabels`; fork PR #2 was the staging copy) |
| SR-1-002 | Unpack error strings embed host-internal paths (snapshotter dirs) and reach a tenant-readable Pod Event | Hardening (info disclosure, layout-only) | Regular-Pod tenant disclosure confirmed (V-3, 14.4); fix redaction verified | Upstream [PR #14888](https://github.com/containerd/containerd/pull/14888) (redaction in `core/unpack`; fork PR #3 was the staging copy) |

### 15.5 Recommendations

1. Rebuild/release from a Go toolchain >= 1.27.5 (all 6 reachable govulncheck findings close with it);
   optionally bump `golang.org/x/net` to v0.64.0 as defense-in-depth.
2. Review SR-1-001 as availability hardening. The matched VM run showed ten
   unrelated Pod evictions with `DiskPressure` on the review tree and ten
   successes with fork PR #2, but both trees later exhausted storage (14.5).
   Upstreamed by the contributor as upstream PR #14898 (2026-12-27); now
   pending upstream maintainer review.
3. Review SR-1-002 as a hardening proposal after human review. Its tenant-visible
   path disclosure and redaction comparison remain as recorded in 14.4.
   Upstreamed by the contributor as upstream PR #14888 (2026-12-26); upstream bot
   review addressed in follow-up commits (see section 13 upstreaming note);
   now pending upstream maintainer review — replies to review comments are
   the contributor's.
4. The original Phase V queue is complete (14.12). Continue treating the fixed-branch
   zero-free-space sample and post-load failure as limits on PR #2, not proof of a
   general disk-exhaustion defense.

---

*Record created against plan rev 1.1. Update this file as work proceeds; keep statuses current so the
record always shows what has and has not been done.*
