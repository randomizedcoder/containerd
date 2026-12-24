#
# nix/binaries.nix — build the daemon under review from this tree.
#
# One buildGoModule with three subPackages, mirroring the upstream Makefile
# targets (bin/containerd, bin/ctr, bin/containerd-shim-runc-v2). CGO is off,
# matching the upstream static-release posture; the vendored dependency set
# in ./vendor/ is used as-is (vendorHash = null), so the microvm exercises
# exactly the code reviewed in Tracks 1-7 — including the vendor-tree drift
# posture verified in T8.3.
#
# NOTE: the runc that the daemon spawns comes from nixpkgs (the guest's
# system package), not from this build. That mirrors the review's T8.2
# finding: runc is an external pin on the test host, outside the daemon's
# code, so its version posture is host policy.
#
{
  pkgs,
  lib,
  src,
  rev,
}:
let
  # Embed the reviewed revision into `containerd --version` / `ctr version`
  # so serial-log evidence names the exact source it came from.
  versionPkg = "github.com/containerd/containerd/v2/version";
in
rec {
  containerd = pkgs.buildGoModule (finalAttrs: {
    pname = "containerd";
    version = "2.0-review-${rev}";
    inherit src;

    # The tree vendors its dependencies (T8.3 verified: no drift); use them.
    vendorHash = null;

    subPackages = [
      "cmd/containerd"
      "cmd/ctr"
      "cmd/containerd-shim-runc-v2"
    ];

    env.CGO_ENABLED = 0;

    ldflags = [
      "-s"
      "-w"
      "-X ${versionPkg}.Version=2.0.0-review"
      "-X ${versionPkg}.Revision=${rev}"
    ];

    # The unit/race suites run on the host per track; do not re-run them here.
    doCheck = false;

    meta = {
      description = "containerd built from the security-review tree (fork-local)";
      mainProgram = "containerd";
      platforms = [ "x86_64-linux" ];
    };
  });
}
