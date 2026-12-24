#
# nix/microvms/default.nix — flavor exposure for the Phase V queue.
#
# Exposes per flavor:
#   vms.<name>              the microvm declaredRunner (rarely used directly)
#   apps.test-<name>-vm     host-side runners (the primary interface)
#   checks.vm-<name>        derivation form, for explicit gating
#
# Current flavors (REVIEW_STATUS.md section 14):
#   baseline      V-4  T9.2 empirical permission baseline
#   unpack-error  V-3  SR-1-002 unpack error propagation (expectRedaction
#                     = false on the review HEAD; flip to true on the fix
#                     branch)
#   erofs-max-size V-2 SR-1-001 erofs block-mode max-size label
#                     (expectStripped = false on the review HEAD; flip to
#                     true on the fix branch)
#
{
  pkgs,
  lib,
  microvm,
  nixpkgs,
  containerdPackage,
  runcPackage,
  # Fix-branch verification flags: flip BOTH the VM assertion and the expected
  # sentinel for the corresponding flavor. Defaults target the review HEAD.
  expectRedaction ? false,
  expectStripped ? false,
}:
let
  craftedUnpackError = import ../crafted/unpack-error-image.nix {
    inherit pkgs lib;
  };
  craftedErofsMaxSize = import ../crafted/erofs-max-size-image.nix {
    inherit pkgs lib;
  };

  mkVm =
    args:
    import ./mkVm.nix (
      {
        inherit
          pkgs
          lib
          microvm
          nixpkgs
          containerdPackage
          runcPackage
          ;
      }
      // args
    );

  mkVmCheck = import ./mkVmCheck.nix {
    inherit
      pkgs
      lib
      ;
  };

  #
  # baseline (V-4)
  #
  baselineVm = mkVm {
    sink = "baseline";
    hostname = "containerd-baseline";
  };
  baselineCheck = mkVmCheck {
    name = "baseline";
    vm = baselineVm;
    sentinels = [
      "CONTAINERD_VM_DAEMON_UP_PASS"
      "CONTAINERD_VM_ROOT_DIR_MODE_PASS"
      "CONTAINERD_VM_STATE_DIR_MODE_PASS"
      "CONTAINERD_VM_SOCKET_MODE_PASS"
      "CONTAINERD_VM_SOCKET_OWNER_PASS"
      "CONTAINERD_VM_NO_DEBUG_SOCKET_PASS"
      "CONTAINERD_VM_NO_METRICS_PASS"
      "CONTAINERD_VM_CTR_ROUNDTRIP_PASS"
      "CONTAINERD_VM_CONTENT_DIR_PASS"
      "CONTAINERD_VM_BOLT_DIR_PASS"
      "CONTAINERD_VM_DB_MODE_PASS"
    ];
    failPattern = "CONTAINERD_VM_.*_FAIL";
  };

  #
  # unpack-error (V-3, SR-1-002)
  #
  # On the review HEAD the assertion is the DISCLOSURE itself: the host
  # snapshot path appears in the client-visible error. expectRedaction=true
  # (fix-branch verification) inverts it.
  #
  unpackErrorVm = mkVm {
    sink = "unpack-error";
    hostname = "containerd-unpack-error";
    craftedImage = craftedUnpackError;
    inherit expectRedaction;
  };
  unpackErrorCheck = mkVmCheck {
    name = "unpack-error";
    vm = unpackErrorVm;
    sentinels = [
      "CONTAINERD_VM_DAEMON_UP_PASS"
      "CONTAINERD_VM_IMPORT_REJECTED_PASS"
      "CONTAINERD_VM_BAD_ENTRY_NAMED_PASS"
      (
        if expectRedaction then "CONTAINERD_VM_HOST_PATH_REDACTED_PASS"
        else "CONTAINERD_VM_HOST_PATH_DISCLOSED_PASS"
      )
    ];
    failPattern = "CONTAINERD_VM_.*_FAIL";
  };

  #
  # erofs-max-size (V-2, SR-1-001)
  #
  # On the review HEAD the assertion is the inheritance itself: the image
  # layer annotation appears as a committed-snapshot label. expectStripped
  # = true (fix-branch verification) inverts that assertion; the consumption
  # checks (default boundary, label->mkfs.size->rwlayer.img) stay as-is —
  # they exercise the sanctioned path the fix must preserve.
  #
  erofsMaxSizeVm = mkVm {
    sink = "erofs-max-size";
    hostname = "containerd-erofs-max-size";
    craftedErofsImage = craftedErofsMaxSize;
    inherit expectStripped;
  };
  erofsMaxSizeCheck = mkVmCheck {
    name = "erofs-max-size";
    vm = erofsMaxSizeVm;
    sentinels = [
      "CONTAINERD_VM_DAEMON_UP_PASS"
      "CONTAINERD_VM_IMPORT_UNPACKS_PASS"
      "CONTAINERD_VM_SNAPSHOT_EXISTS_PASS"
      (
        if expectStripped then "CONTAINERD_VM_LABEL_STRIPPED_PASS"
        else "CONTAINERD_VM_LABEL_FROM_IMAGE_PASS"
      )
      "CONTAINERD_VM_DEFAULT_SIZE_PASS"
      "CONTAINERD_VM_MATERIALIZED_SIZE_PASS"
    ];
    failPattern = "CONTAINERD_VM_.*_FAIL";
  };
in
{
  vms = {
    baseline = baselineVm;
    unpack-error = unpackErrorVm;
    erofs-max-size = erofsMaxSizeVm;
  };

  apps = {
    test-baseline-vm = baselineCheck.app;
    test-unpack-error-vm = unpackErrorCheck.app;
    test-erofs-max-size-vm = erofsMaxSizeCheck.app;
  };

  checks = {
    vm-baseline = baselineCheck.check;
    vm-unpack-error = unpackErrorCheck.check;
    vm-erofs-max-size = erofsMaxSizeCheck.check;
  };
}
