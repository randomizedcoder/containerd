#
# flake.nix — containerd security review (fork-local)
#
# Phase V deferred-verification framework (plan decision D4): disposable
# NixOS microvms that boot a daemon built from THIS tree and run assertions
# against it. Fork-only tooling on the security review branches; not intended
# for upstream as-is.
#
# Pattern follows ~/Downloads/xtcp2: a thin orchestrator over ./nix/, where
# every concern lives in its own module.
#
# Quick reference:
#   nix build .#containerd            # daemon + ctr + runc-v2 shim from this tree
#   nix run  .#test-baseline-vm        # V-4: permission baseline on a live daemon
#   nix run  .#test-unpack-error-vm    # V-3: SR-1-002 unpack-error propagation PoC
#
# Runners print a summary; full serial logs and per-check sentinels land in
# the evidence directory the runner prints. Exit 0 pass, 1 fail.
#
# Environment for all flavors (see nix/microvms/mkVm.nix):
#   - daemon from the current working tree (buildGoModule, in-tree vendor/)
#   - runc from nixpkgs (test-host pin posture per T8.2, not the daemon's code)
#   - the config default snapshotter (overlayfs) unless a flavor says otherwise
#   - debug endpoint and metrics listener OFF (defaults under test)
#
# Not in scope (D1): Windows. Nothing here pushes to or runs on upstream.
#
{
  description = "containerd security review — Phase V microvm verification (fork-local)";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    flake-utils.url = "github:numtide/flake-utils";

    microvm = {
      url = "github:astro/microvm.nix";
      inputs.nixpkgs.follows = "nixpkgs";
    };
  };

  nixConfig = {
    extra-substituters = [ "https://microvm.cachix.org" ];
    extra-trusted-public-keys = [
      "microvm.cachix.org-1:oXnBc6hRE3eX5rSYdRyMYXnfzcCxC7yKPTbZXALsqys="
    ];
  };

  outputs =
    {
      self,
      nixpkgs,
      flake-utils,
      microvm,
    }:
    flake-utils.lib.eachSystem [ "x86_64-linux" ] (
      system:
      let
        pkgs = import nixpkgs {
          inherit system;
        };
        lib = nixpkgs.lib;

        aggregator = import ./nix {
          inherit
            pkgs
            lib
            microvm
            nixpkgs
            ;
          src = ./.;
          rev = self.shortRev or "dirty";
        };

        # Fix-branch verification variants: same flavors, inverted
        # assertions (expectRedaction / expectStripped). Run these from a
        # checkout of the corresponding fix branch:
        #   git worktree add <dir> security/fix/sr-1-001-unpack-max-size-label
        #   git -C <dir> checkout security/phase-v-microvms -- flake.nix nix flake.lock
        #   nix run <dir>#test-erofs-max-size-vm-fixed -- <evidence-dir>
        aggregatorFixed = import ./nix {
          inherit
            pkgs
            lib
            microvm
            nixpkgs
            ;
          src = ./.;
          rev = self.shortRev or "dirty";
          expectRedaction = true;
          expectStripped = true;
        };
      in
      {
        inherit (aggregator)
          packages
          devShells
          ;

        apps = aggregator.apps // {
          test-unpack-error-vm-fixed = aggregatorFixed.apps.test-unpack-error-vm;
          test-unpack-error-cri-vm-fixed = aggregatorFixed.apps.test-unpack-error-cri-vm;
          test-k8s-unpack-error-vm-fixed = aggregatorFixed.apps.test-k8s-unpack-error-vm;
          test-k8s-erofs-size-vm-fixed = aggregatorFixed.apps.test-k8s-erofs-size-vm;
          test-k8s-erofs-bounded-vm-fixed = aggregatorFixed.apps.test-k8s-erofs-bounded-vm;
          test-k8s-erofs-dense-vm-fixed = aggregatorFixed.apps.test-k8s-erofs-dense-vm;
          test-k8s-erofs-concurrent-vm-fixed = aggregatorFixed.apps.test-k8s-erofs-concurrent-vm;
          test-k8s-erofs-burst-vm-fixed = aggregatorFixed.apps.test-k8s-erofs-burst-vm;
          test-k8s-erofs-window-vm-fixed = aggregatorFixed.apps.test-k8s-erofs-window-vm;
          test-k8s-erofs-flood-vm-fixed = aggregatorFixed.apps.test-k8s-erofs-flood-vm;
          test-erofs-max-size-vm-fixed = aggregatorFixed.apps.test-erofs-max-size-vm;
          test-erofs-cri-max-size-vm-fixed = aggregatorFixed.apps.test-erofs-cri-max-size-vm;
          test-erofs-cri-local-max-size-vm-fixed = aggregatorFixed.apps.test-erofs-cri-local-max-size-vm;
        };
      }
    );
}
