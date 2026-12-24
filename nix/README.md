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
| `unpack-error` | V-3 | SR-1-002: importing a crafted path-escape image discloses the host-internal snapshot path in the client-visible error (`expectRedaction = false` on the review HEAD; flip to `true` to verify the fix branch) |

## Usage

```console
$ nix build .#containerd                        # daemon from this tree
$ nix run  .#test-baseline-vm                   # boots, asserts, powers off
$ nix run  .#test-unpack-error-vm               # SR-1-002 PoC (confirm mode)
```

Runners print a summary; the full serial log lands in the evidence
directory under `~/.cache/containerd-review/<flavor>/<timestamp>/serial.log`.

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
