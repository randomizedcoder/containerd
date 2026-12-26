#
# nix/default.nix — containerd security review (fork-local)
#
# Per-system aggregator, wired by flake.nix. Exposes:
#   packages.containerd         daemon + ctr + shim from this tree
#   packages.<vm-name>          microvm declaredRunner scripts (not usually needed directly)
#   apps.test-<flavor>-vm       host-side runners: boot, assert, poweroff, exit 0/1
#   devShells.review            tooling for iterating on the framework
#
# Flavor set (Phase V queue, REVIEW_STATUS.md section 14):
#   baseline      V-4  T9.2 empirical permission baseline
#   unpack-error  V-3  SR-1-002 unpack error propagation (host-path disclosure)
#   unpack-error-cri  V-3 follow-up: same fixture through CRI PullImage
#
{
  pkgs,
  lib,
  microvm,
  nixpkgs,
  src,
  rev,
  # Fix-branch verification flips (threaded to the microvm flavors).
  expectRedaction ? false,
  expectStripped ? false,
}:
let
  binaries = import ./binaries.nix {
    inherit
      pkgs
      lib
      src
      rev
      ;
  };

  microvms = import ./microvms {
    inherit
      pkgs
      lib
      microvm
      nixpkgs
      ;
    containerdPackage = binaries.containerd;
    runcPackage = pkgs.runc;
    # Fix-branch verification flips (see nix/microvms/default.nix):
    # expectRedaction  = SR-1-002 fix branch
    # expectStripped   = SR-1-001 fix branch
    inherit expectRedaction expectStripped;
  };
  k8s = import ./k8s {
    inherit pkgs lib microvm nixpkgs expectRedaction expectStripped;
    containerdPackage = binaries.containerd;
    runcPackage = pkgs.runc;
  };
in
{
  packages = binaries // k8s.packages // {
    # The per-flavor microvm runner scripts, for direct inspection:
    #   nix build .#vm-baseline && ./result/bin/microvm-run
    vm-baseline = microvms.vms.baseline;
    vm-unpack-error = microvms.vms.unpack-error;
    vm-unpack-error-cri = microvms.vms.unpack-error-cri;
    vm-erofs-max-size = microvms.vms.erofs-max-size;
    vm-erofs-cri-max-size = microvms.vms.erofs-cri-max-size;
    vm-erofs-cri-local-max-size = microvms.vms.erofs-cri-local-max-size;
    vm-cri-socket-reachability = microvms.vms.cri-socket-reachability;
    vm-metadata-bomb = microvms.vms.metadata-bomb;
    vm-pull-escape = microvms.vms.pull-escape;
    vm-cri-spec-diff = microvms.vms.cri-spec-diff;
    vm-cri-stream-soak = microvms.vms.cri-stream-soak;
    vm-mock-registry = microvms.vms.mock-registry;
  };

  apps = k8s.apps // {
    test-baseline-vm = microvms.apps.test-baseline-vm;
    test-unpack-error-vm = microvms.apps.test-unpack-error-vm;
    test-unpack-error-cri-vm = microvms.apps.test-unpack-error-cri-vm;
    test-erofs-max-size-vm = microvms.apps.test-erofs-max-size-vm;
    test-erofs-cri-max-size-vm = microvms.apps.test-erofs-cri-max-size-vm;
    test-erofs-cri-local-max-size-vm = microvms.apps.test-erofs-cri-local-max-size-vm;
    test-cri-socket-reachability-vm = microvms.apps.test-cri-socket-reachability-vm;
    test-metadata-bomb-vm = microvms.apps.test-metadata-bomb-vm;
    test-pull-escape-vm = microvms.apps.test-pull-escape-vm;
    test-cri-spec-diff-vm = microvms.apps.test-cri-spec-diff-vm;
    test-cri-stream-soak-vm = microvms.apps.test-cri-stream-soak-vm;
    test-mock-registry-vm = microvms.apps.test-mock-registry-vm;
  };

  devShells.review = pkgs.mkShell {
    packages = with pkgs; [
      nixfmt-rfc-style
      nixd
    ];
    shellHook = ''
      echo "containerd security review — Phase V framework"
      echo "  nix build .#containerd                    build daemon from this tree"
      echo "  nix run  .#test-baseline-vm               V-4 permission baseline"
      echo "  nix run  .#test-unpack-error-vm           V-3 SR-1-002 PoC"
    '';
  };
}
