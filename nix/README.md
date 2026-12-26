# nix/ — containerd security review Phase V framework (fork-local)

Disposable NixOS microvms (via [microvm.nix](https://github.com/astro/microvm.nix))
that boot a containerd daemon **built from this tree** and run assertions
against it. Fork-only tooling for the security review branches
(`docs/security/REVIEW_PLAN.md` decision D4); **not intended for upstream as-is**.

Pattern follows `~/Downloads/xtcp2`: thin `flake.nix`, all logic under `nix/`.

## Layout

| Path | Role |
| --- | --- |
| `flake.nix` | Thin orchestrator; inputs: nixpkgs, flake-utils, microvm.nix |
| `nix/default.nix` | Per-system aggregator (packages, apps, devShells) |
| `nix/binaries.nix` | `buildGoModule` of `cmd/containerd`, `cmd/ctr`, `cmd/containerd-shim-runc-v2` from this tree (in-tree `vendor/`, CGO off) |
| `nix/modules/containerd-service.nix` | NixOS module running the review daemon (upstream unit posture: `Type=notify`, `Delegate=yes`, no pre-created dirs so the daemon's own modes are asserted) |
| `nix/microvms/mkVm.nix` | Parameterized guest per flavor; self-test oneshot prints `CONTAINERD_VM_*` sentinels to the console |
| `nix/microvms/mkVmCheck.nix` | Host runner: boot, capture serial.log, scrape sentinels, exit 0/1 |
| `nix/microvms/default.nix` | Flavor exposure |
| `nix/k8s/` | Single-node Kubernetes guests with a local CNI bridge, tenant service account, Pod pulls, and Event checks |
| `nix/crafted/` | Deterministic crafted-image fixtures built with nixpkgs python (no network) |

## Flavors (Phase V queue, `docs/security/REVIEW_STATUS.md` section 14)

| Flavor | Queue item | What it proves |
| --- | --- | --- |
| `baseline` | V-4 | T9.2 permission baseline empirically: root dir `0700`, state dir `0711`, socket `0660` `root:root`, content `0755`, bolt dir `0711`, `meta.db` `0644`, no debug socket, no metrics listener |
| `unpack-error` | V-3 | SR-1-002: importing a crafted name-collision image discloses the host-internal snapshot path in the client-visible error (`expectRedaction = false` on the review HEAD; flip to `true` to verify the fix branch) |
| `unpack-error-cri` | V-3 follow-up | Runs the same bounded error fixture through CRI `PullImage` against a loopback registry and compares the returned error on the review and fix branches; Kubernetes Pod events are outside this test |
| `k8s-unpack-error` | V-3 follow-up | A namespace-limited service account creates a regular Pod and reads its image-pull failure Event; the review tree exposes `/var/lib/containerd/tmpmounts/...`, while the PR #3 fix redacts the host path |
| `erofs-max-size` | V-2 | `ctr import` retains the image annotation as a committed-snapshot label but creates no writable image; an explicit-label control verifies the mkfs size consumer |
| `erofs-cri-max-size` | V-2 | Default CRI transfer pull retains the image label but unpacks in convert mode without a writable image |
| `erofs-cri-local-max-size` | V-2 | With `use_local_image_pull = true`, CRI pull creates a sparse writable image at the image-authored size; the fix branch strips the label and uses the configured default size |
| `k8s-erofs-size` | V-2 follow-up | The same tenant Pod path with erofs block mode and opt-in local CRI pull creates a 64 MiB logical writable image on the review tree; PR #2 uses the 16 MiB default. No disk exhaustion is asserted |
| `k8s-erofs-bounded` | V-2 bounded-storage follow-up | Mounts a disposable 48 MiB volume at `/var/lib/containerd`, pulls a tiny image whose descriptor requests a 1 GiB writable image, and checks an unrelated Pod before and after. Records actual allocated bytes and free space; the observed 1 GiB logical image did not deny the second Pod |
| `k8s-erofs-dense` | V-2 dense-layer follow-up | Uses a cached, deterministic 100 MiB non-sparse layer and a 256 MiB containerd volume. The review tree reaches outer-filesystem allocation errors; PR #2 stops extraction inside the configured 16 MiB writable image. The later unrelated Pod succeeds on both branches |
| `k8s-erofs-concurrent` | V-2 availability follow-up | Repeats the dense crafted pull through six Pod submissions while three unrelated Pods pull a separate image. Samples free space on the 256 MiB containerd volume. The review tree briefly sampled zero available bytes, but all three unrelated Pods started in both branch tests |
| `k8s-erofs-burst` | V-2 isolated load follow-up | Submits ten distinct 100 MiB crafted images and ten unrelated Pods together, without a later request stream, on a separate 2 GiB containerd volume |
| `k8s-erofs-window` | V-2 pressure-window follow-up | Starts ten distinct crafted-image Pods, paces 350 more requests, and launches ten unrelated Pods after request 250; records available bytes at that moment and the later Pod outcomes |
| `k8s-erofs-flood` | V-2 load follow-up | Serves ten distinct 100 MiB layer digests, submits ten crafted and ten unrelated Pods together, then creates 1,000 further crafted-image Pods at 100 ms intervals. Samples a separate 2 GiB containerd volume and records victim outcomes on both branches |
| `cri-socket-reachability` | V-6 | T5.1 / CVE-2020-15257 posture on a live daemon: guest root (control), guest nobody (0660/0600 perms), and a hostNetwork pod (path-based sockets invisible in the pod mount ns, no abstract socket owned by containerd, bundle dirs 0700) |
| `metadata-bomb` | V-7 | T6.5 untrusted labels capped at 4096 B end-to-end: the V-2 snapshot-label vector (oversized `containerd.io/snapshot/*` annotation) rejected at import with the cap message, the under-cap control stored intact on the committed snapshot, and the images store rejecting oversized labels over the daemon API (grpcurl + the vendored `images.proto`) |
| `pull-escape` | V-8 | T1.1 crafted-layer extraction suite: through-symlink writes with absolute targets (CVE-2025-47290 pattern, one naming the daemon state dir), a 6-level dot-dot entry name, an absolute entry name, deep nesting — sanitized in-root (import completes, every marker inside the snapshot), host sentinels clean |
| `cri-spec-diff` | V-10 | T2.1/T2.2/T2.4 spec translation: a probe image config (User `1000:1000`, env marker, WorkingDir, Entrypoint, a reserved + a regular label) with no CRI overrides — every process field in the bundle `config.json` comes from the image, the reserved `containerd.io/` label stripped (daemon warning), regular label merged, ExecSync runtime fidelity, and a User `2147483648` (MaxInt32+1) image rejected at create (`uid out of range`, the CVE-2024-40635 pattern) |
| `cri-stream-soak` | V-5 | T7.1 streaming lifecycle soak: 25 rounds × 6 concurrent ExecSyncs (quick/slow/marker/non-zero-exit — exit codes never scrambled) + the request-timeout SIGKILL path + an Exec/Attach/PortForward token storm, with pre/post goroutine dumps from the debug socket (this flavor's observation instrument): post-soak count 40 = baseline 40, no lingering exec/attach/resize/drain/request frames, the streaming listener steady-state in both dumps |
| `mock-registry` | V-9 | T4.2/T4.4 runtime netpolicy against a loopback mock registry (python stdlib): a clean control pulls over the documented localhost http carve-out; foreign layer-descriptor urls (off-origin loopback, http+https) are denied before dial (daemon log line, zero hits on the honey-token listener they name); a blob 302 to the cloud metadata address (169.254.169.254) is denied by the screened registry transport with the sanitized `destination policy:` error client-visible — all with the DEFAULT config (enforce on) |

## Usage

Each test app takes an evidence directory after `--`. Use `path:.` to test
working-tree edits or `.#` to test the committed branch. For example:

```console
$ nix run path:.#test-k8s-unpack-error-vm -- /tmp/k8s-unpack-error
$ nix run path:.#test-k8s-erofs-size-vm -- /tmp/k8s-erofs-size
$ nix run path:.#test-k8s-erofs-bounded-vm -- /tmp/k8s-erofs-bounded
$ nix run path:.#test-k8s-erofs-dense-vm -- /tmp/k8s-erofs-dense
$ nix run path:.#test-k8s-erofs-concurrent-vm -- /tmp/k8s-erofs-concurrent
$ nix run path:.#test-k8s-erofs-burst-vm -- /tmp/k8s-erofs-burst
$ nix run path:.#test-k8s-erofs-window-vm -- /tmp/k8s-erofs-window
$ nix run path:.#test-k8s-erofs-flood-vm -- /tmp/k8s-erofs-flood
```

The Kubernetes guests run one API server, kubelet, and the daemon built from
the current tree. A namespace-limited service account submits a Pod without
`hostNetwork` and reads its Events. The probe image is served from a loopback
HTTP registry inside the guest; the test does not contact an external registry.
The EROFS check records both logical bytes and allocated bytes for writable
images created after the probe Pod. A larger sparse image alone does not prove
storage exhaustion or daemon denial of service.
The bounded-storage flavor isolates containerd's data on a small guest volume;
its layer payload stays small so the 1 GiB annotation is the variable under
test. It reports whether the second unrelated Pod succeeds or encounters
`ENOSPC`. In the measured 48 MiB-volume runs, both branches completed that
Pod, so this configuration did not demonstrate denial of service.
The dense-layer flavor uses a fixed Python PRNG seed and nonce; Nix caches the
resulting OCI tarball. It keeps the layer contents identical across the review
and fix branches. The bounded 256 MiB volume is large enough for the layer
download but reported outer-filesystem allocation errors during unpack on the review tree. A
successful later unrelated Pod means this test did not show sustained node
denial of service.
The concurrent flavor tests the proposed cross-Pod availability impact with
parallel kubelet pulls. It submits six crafted Pods and three unrelated Pods
using a separate loopback registry, then records their Events and the minimum
free space measured during the pulls. In the measured review run, free space
briefly reached zero and all three unrelated Pods started. The fix run kept at
least 76,877,824 bytes available and all three unrelated Pods started. These
results do not show a complete startup denial of service under this load.
The flood flavor uses ten genuinely different layer digests for the first ten
attack Pods. The subsequent 1,000 Pod requests rotate those ten images; a new
Pod or tag alone does not imply a new layer unpack because containerd can reuse
content and snapshots. The test reports API submissions, unrelated Pod phases
and Events, the minimum free space, and content/snapshot usage. Its 2 GiB
containerd volume keeps ten 100 MiB content blobs from exhausting storage by
themselves; compare the review and fix runs before attributing any availability
effect to the image label.
The burst flavor uses the same initial twenty Pods and stops before the
1,000-request stream, isolating the first overlap between distinct image
unpacks and unrelated starts.
The window flavor delays the unrelated Pods until 250 paced attack requests
have been submitted, to test starts during sustained pressure. The flood flavor
creates all 1,020 Pods; it is a stress test, and later exhaustion can come from
ordinary Pod and image storage even after the label is stripped.

Measured on 2026-12-25: the burst test started all ten unrelated Pods on both
trees, but the review tree briefly reached zero free bytes while PR #2 stayed
above 784,986,112 bytes. In the 1,000-request run, five initial unrelated Pods
failed on the review tree with containerd-root `ENOSPC` Events, while all ten
succeeded with PR #2. Its original `/24` CNI pool exhausted later in the run;
those later outcomes are not a clean label comparison. The corrected `/16` window
test accepted all 370 requests on each tree. At request 250 the review tree had
32,059,392 bytes free and all ten delayed unrelated Pods were evicted with
`DiskPressure`; PR #2 had 735,735,808 bytes free and all ten completed. The
fixed tree still briefly reached zero free bytes later, and a separate post-load
control failed. The comparison shows that PR #2 delays disk pressure under this
load; it does not establish a distinct exploit or a general disk-quota guarantee.

Evidence directories: `/tmp/containerd-erofs-burst-{review,fixed}-v1`,
`/tmp/containerd-erofs-flood-{review,fixed}-v1`,
`/tmp/containerd-erofs-window-review-v2`, and
`/tmp/containerd-erofs-window-fixed-debug`. The last run included initrd unit
console logging to diagnose two fixed-VM boot failures before containerd started;
the containerd source and Pod workload were unchanged.

```console
$ nix build .#containerd                        # daemon from this tree
$ nix run path:.#test-baseline-vm -- <evidence-dir>                 # permission baseline
$ nix run path:.#test-unpack-error-vm -- <evidence-dir>             # ctr import error
$ nix run path:.#test-unpack-error-cri-vm -- <evidence-dir>         # CRI PullImage error
$ nix run path:.#test-erofs-max-size-vm -- <evidence-dir>           # ctr import and label control
$ nix run path:.#test-erofs-cri-max-size-vm -- <evidence-dir>       # default CRI transfer
$ nix run path:.#test-erofs-cri-local-max-size-vm -- <evidence-dir> # opt-in local CRI pull
$ nix run path:.#test-cri-socket-reachability-vm -- <evidence-dir>  # V-6 socket reachability
$ nix run path:.#test-metadata-bomb-vm -- <evidence-dir>            # V-7 label cap
$ nix run path:.#test-pull-escape-vm -- <evidence-dir>              # V-8 extraction escape
$ nix run path:.#test-cri-spec-diff-vm -- <evidence-dir>            # V-10 OCI spec
$ nix run path:.#test-cri-stream-soak-vm -- <evidence-dir>          # V-5 streaming soak
$ nix run path:.#test-mock-registry-vm -- <evidence-dir>            # V-9 destination policy
```

The `cri-socket-reachability` flavor needs no external network or crictl: the pause fixture is imported under the
pinned sandbox-image name (`registry.k8s.io/pause:3.10.2`) into `k8s.io`, so
`ensurePauseImageExists` resolves it locally; CRI is driven with grpcurl + the vendored
`k8s.io/cri-api` `api.proto`. protojson omits zero values — the driver passes
`-emit-defaults` so SANDBOX_READY / CONTAINER_RUNNING / exitCode 0 assertions read correctly.

Runners print a summary and save the full `serial.log` in the evidence
directory you pass after `--`.

## Fix-branch verification

The `-fixed` app variants run the same flavors with the inverted assertion
(`expectRedaction` / `expectStripped`), building the daemon from whatever
tree the flake lives in. To verify a fix branch (the branch has no `nix/`
tree of its own — overlay it from this branch):

```console
$ git worktree add /tmp/fix-sr1001 security/fix/sr-1-001-unpack-max-size-label
$ cd /tmp/fix-sr1001
$ cp -r <this-checkout>/nix <this-checkout>/flake.nix <this-checkout>/flake.lock .
$ nix run path:/tmp/fix-sr1001#test-erofs-max-size-vm-fixed -- <evidence-dir>
$ nix run path:/tmp/fix-sr1001#test-erofs-cri-max-size-vm-fixed -- <evidence-dir>
$ nix run path:/tmp/fix-sr1001#test-erofs-cri-local-max-size-vm-fixed -- <evidence-dir>
$ nix run path:/tmp/fix-sr1001#test-k8s-erofs-size-vm-fixed -- <evidence-dir>
$ nix run path:/tmp/fix-sr1001#test-k8s-erofs-bounded-vm-fixed -- <evidence-dir>
$ nix run path:/tmp/fix-sr1001#test-k8s-erofs-dense-vm-fixed -- <evidence-dir>
$ nix run path:/tmp/fix-sr1001#test-k8s-erofs-concurrent-vm-fixed -- <evidence-dir>
$ nix run path:/tmp/fix-sr1001#test-k8s-erofs-burst-vm-fixed -- <evidence-dir>
$ nix run path:/tmp/fix-sr1001#test-k8s-erofs-window-vm-fixed -- <evidence-dir>
$ nix run path:/tmp/fix-sr1001#test-k8s-erofs-flood-vm-fixed -- <evidence-dir>
```

Both fix branches are verified this way: the SR-1-001 branch strips the
image-derived label while keeping explicit labels working, and the SR-1-002 branch
redacts host layout while keeping the offending entry name
(`[redacted]/SR_1_002_POC`).
For the CRI error follow-up, run `test-unpack-error-cri-vm-fixed` from the
SR-1-002 fix worktree with the same Nix overlay. Run
`test-k8s-unpack-error-vm-fixed` there for the tenant Event comparison.

Requirements: `/dev/kvm` (or override `accel` to `tcg` in `mkVmCheck.nix`),
about 8 GiB RAM for a Kubernetes guest (smaller guests vary). The tests leave
host daemon state alone; guests power themselves off after their self-test.

## Conventions

- Self-test checks print `CONTAINERD_VM_<CHECK>_<PASS|FAIL>` lines and end
  with `OVERALL: PASS|FAIL`, then power off.
- Assertions encode the *code-verified* expectations from the review record;
  a flavor failing on the review HEAD is a real regression signal, not a flake.
- Crafted fixtures are deterministic (fixed mtimes, no network, no
  compression) and stay minimal — disclosure-of-behavior markers, not
  weaponizable payloads (plan section 9.3, decision D4).
