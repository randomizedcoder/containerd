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
| `nix/crafted/` | Deterministic crafted-image fixtures built with nixpkgs python (no network) |

## Flavors (Phase V queue, `docs/security/REVIEW_STATUS.md` section 14)

| Flavor | Queue item | What it proves |
| --- | --- | --- |
| `baseline` | V-4 | T9.2 permission baseline empirically: root dir `0700`, state dir `0711`, socket `0660` `root:root`, content `0755`, bolt dir `0711`, `meta.db` `0644`, no debug socket, no metrics listener |
| `unpack-error` | V-3 | SR-1-002: importing a crafted name-collision image discloses the host-internal snapshot path in the client-visible error (`expectRedaction = false` on the review HEAD; flip to `true` to verify the fix branch) |
| `erofs-max-size` | V-2 | SR-1-001: an image layer annotation `containerd.io/snapshot/max-size` becomes a committed-snapshot label, and any label-bearing active snapshot forwards it as `X-containerd.mkfs.size`, which the daemon-side mkfs transform materializes as `rwlayer.img` of that size (`expectStripped = false` on the review HEAD; flip to `true` to verify the fix branch) |
| `cri-socket-reachability` | V-6 | T5.1 / CVE-2020-15257 posture on a live daemon: guest root (control), guest nobody (0660/0600 perms), and a hostNetwork pod (path-based sockets invisible in the pod mount ns, no abstract socket owned by containerd, bundle dirs 0700) |
| `metadata-bomb` | V-7 | T6.5 untrusted labels capped at 4096 B end-to-end: the V-2 snapshot-label vector (oversized `containerd.io/snapshot/*` annotation) rejected at import with the cap message, the under-cap control stored intact on the committed snapshot, and the images store rejecting oversized labels over the daemon API (grpcurl + the vendored `images.proto`) |
| `pull-escape` | V-8 | T1.1 crafted-layer extraction suite: through-symlink writes with absolute targets (CVE-2025-47290 pattern, one naming the daemon state dir), a 6-level dot-dot entry name, an absolute entry name, deep nesting — sanitized in-root (import completes, every marker inside the snapshot), host sentinels clean |
| `cri-spec-diff` | V-10 | T2.1/T2.2/T2.4 spec translation: a probe image config (User `1000:1000`, env marker, WorkingDir, Entrypoint, a reserved + a regular label) with no CRI overrides — every process field in the bundle `config.json` comes from the image, the reserved `containerd.io/` label stripped (daemon warning), regular label merged, ExecSync runtime fidelity, and a User `2147483648` (MaxInt32+1) image rejected at create (`uid out of range`, the CVE-2024-40635 pattern) |
| `cri-stream-soak` | V-5 | T7.1 streaming lifecycle soak: 25 rounds × 6 concurrent ExecSyncs (quick/slow/marker/non-zero-exit — exit codes never scrambled) + the request-timeout SIGKILL path + an Exec/Attach/PortForward token storm, with pre/post goroutine dumps from the debug socket (this flavor's observation instrument): post-soak count 40 = baseline 40, no lingering exec/attach/resize/drain/request frames, the streaming listener steady-state in both dumps |
| `mock-registry` | V-9 | T4.2/T4.4 runtime netpolicy against a loopback mock registry (python stdlib): a clean control pulls over the documented localhost http carve-out; foreign layer-descriptor urls (off-origin loopback, http+https) are denied before dial (daemon log line, zero hits on the honey-token listener they name); a blob 302 to the cloud metadata address (169.254.169.254) is denied by the screened registry transport with the sanitized `destination policy:` error client-visible — all with the DEFAULT config (enforce on) |

## Usage

```console
$ nix build .#containerd                        # daemon from this tree
$ nix run  .#test-baseline-vm                   # boots, asserts, powers off
$ nix run  .#test-unpack-error-vm               # SR-1-002 PoC (confirm mode)
$ nix run  .#test-erofs-max-size-vm             # SR-1-001 PoC (confirm mode)
$ nix run  .#test-cri-socket-reachability-vm    # V-6 socket reachability battery
$ nix run  .#test-metadata-bomb-vm              # V-7 label-cap battery
$ nix run  .#test-pull-escape-vm                # V-8 extraction-escape suite
$ nix run  .#test-cri-spec-diff-vm              # V-10 image-config → OCI spec battery
$ nix run  .#test-cri-stream-soak-vm           # V-5 streaming soak + goroutine diff
$ nix run  .#test-mock-registry-vm             # V-9 netpolicy: foreign urls + redirect screening
```

The CRI flavor needs no network and no crictl: the pause fixture is imported under the
pinned sandbox-image name (`registry.k8s.io/pause:3.10.2`) into `k8s.io`, so
`ensurePauseImageExists` resolves it locally; CRI is driven with grpcurl + the vendored
`k8s.io/cri-api` `api.proto`. protojson omits zero values — the driver passes
`-emit-defaults` so SANDBOX_READY / CONTAINER_RUNNING / exitCode 0 assertions read correctly.

Runners print a summary; the full serial log lands in the evidence
directory under `~/.cache/containerd-review/<flavor>/<timestamp>/serial.log`.

## Fix-branch verification

The `-fixed` app variants run the same flavors with the inverted assertion
(`expectRedaction` / `expectStripped`), building the daemon from whatever
tree the flake lives in. To verify a fix branch (the branch has no `nix/`
tree of its own — overlay it from this branch):

```console
$ git worktree add /tmp/fix-sr1001 security/fix/sr-1-001-unpack-max-size-label
$ cd /tmp/fix-sr1001
$ cp -r <this-checkout>/nix <this-checkout>/flake.nix <this-checkout>/flake.lock .
$ git add -N nix flake.nix flake.lock   # flakes only see tracked files
$ nix run .#test-erofs-max-size-vm-fixed -- <evidence-dir>
```

Both fix branches are verified this way: the SR-1-001 branch strips the
label while keeping the sanctioned path working, and the SR-1-002 branch
redacts host layout while keeping the offending entry name
(`[redacted]/SR_1_002_POC`).

Requirements: `/dev/kvm` (or override `accel` to `tcg` in `mkVmCheck.nix`),
~2 GB RAM per guest. Nothing on the host is modified; guests power themselves
off after their self-test.

## Conventions

- Self-test checks print `CONTAINERD_VM_<CHECK>_<PASS|FAIL>` lines and end
  with `OVERALL: PASS|FAIL`, then power off.
- Assertions encode the *code-verified* expectations from the review record;
  a flavor failing on the review HEAD is a real regression signal, not a flake.
- Crafted fixtures are deterministic (fixed mtimes, no network, no
  compression) and stay minimal — disclosure-of-behavior markers, not
  weaponizable payloads (plan section 9.3, decision D4).
