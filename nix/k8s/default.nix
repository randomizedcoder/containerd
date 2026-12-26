# Single-node Kubernetes tests using the daemon built from this checkout.
{
  pkgs,
  lib,
  microvm,
  nixpkgs,
  containerdPackage,
  runcPackage,
  expectRedaction ? false,
  expectStripped ? false,
}:
let
  pauseImage = import ../crafted/pause-image.nix { inherit pkgs lib; };
  errorImage = import ../crafted/unpack-error-image.nix {
    inherit pkgs lib;
    format = "oci";
  };
  erofsImage = import ../crafted/erofs-max-size-image.nix { inherit pkgs lib; };
  erofsLargeImage = import ../crafted/erofs-max-size-image.nix {
    inherit pkgs lib;
    maxSizeBytes = 1073741824;
  };
  erofsDenseImage = import ../crafted/erofs-max-size-image.nix {
    inherit pkgs lib;
    maxSizeBytes = 1073741824;
    densePayloadMiB = 100;
  };
  mkVm = args: import ./mkVm.nix ({
    inherit pkgs lib microvm nixpkgs containerdPackage runcPackage pauseImage;
  } // args);
  mkVmCheck = import ../microvms/mkVmCheck.nix { inherit pkgs lib; };

  errorVm = mkVm {
    caseName = "unpack-error";
    image = errorImage;
    inherit expectRedaction;
  };
  errorCheck = mkVmCheck {
    name = "k8s-unpack-error";
    vm = errorVm;
    timeout = "15m";
    sentinels = [
      "CONTAINERD_VM_K8S_API_PASS"
      "CONTAINERD_VM_K8S_NODE_PASS"
      "CONTAINERD_VM_REGISTRY_PASS"
      "CONTAINERD_VM_TENANT_AUTH_PASS"
      "CONTAINERD_VM_TENANT_POD_PASS"
      "CONTAINERD_VM_TENANT_EVENT_PASS"
      (if expectRedaction then "CONTAINERD_VM_POD_EVENT_REDACTED_PASS" else "CONTAINERD_VM_POD_EVENT_PATH_PASS")
    ];
    failPattern = "CONTAINERD_VM_.*_FAIL";
  };

  erofsVm = mkVm {
    caseName = "erofs-size";
    image = erofsImage;
    inherit expectStripped;
  };
  erofsCheck = mkVmCheck {
    name = "k8s-erofs-size";
    vm = erofsVm;
    timeout = "15m";
    sentinels = [
      "CONTAINERD_VM_K8S_API_PASS"
      "CONTAINERD_VM_K8S_NODE_PASS"
      "CONTAINERD_VM_REGISTRY_PASS"
      "CONTAINERD_VM_TENANT_AUTH_PASS"
      "CONTAINERD_VM_TENANT_POD_PASS"
      "CONTAINERD_VM_TENANT_EVENT_PASS"
      "CONTAINERD_VM_POD_SIZE_PASS"
    ];
    failPattern = "CONTAINERD_VM_.*_FAIL";
  };

  erofsBoundedVm = mkVm {
    caseName = "erofs-bounded";
    image = erofsLargeImage;
    boundedStore = true;
    inherit expectStripped;
  };
  erofsBoundedCheck = mkVmCheck {
    name = "k8s-erofs-bounded";
    vm = erofsBoundedVm;
    timeout = "15m";
    sentinels = [
      "CONTAINERD_VM_K8S_API_PASS"
      "CONTAINERD_VM_K8S_NODE_PASS"
      "CONTAINERD_VM_REGISTRY_PASS"
      "CONTAINERD_VM_TENANT_AUTH_PASS"
      "CONTAINERD_VM_BOUNDED_MOUNT_PASS"
      "CONTAINERD_VM_VICTIM_BEFORE_PASS"
      "CONTAINERD_VM_TENANT_POD_PASS"
      "CONTAINERD_VM_TENANT_EVENT_PASS"
      "CONTAINERD_VM_POD_SIZE_PASS"
      "CONTAINERD_VM_VICTIM_AFTER_OBSERVED_PASS"
    ];
    failPattern = "CONTAINERD_VM_.*_FAIL";
  };

  erofsDenseVm = mkVm {
    caseName = "erofs-dense";
    image = erofsDenseImage;
    boundedStore = true;
    boundedDiskMiB = 256;
    densePayload = true;
    inherit expectStripped;
  };
  erofsDenseCheck = mkVmCheck {
    name = "k8s-erofs-dense";
    vm = erofsDenseVm;
    timeout = "20m";
    sentinels = [
      "CONTAINERD_VM_K8S_API_PASS"
      "CONTAINERD_VM_K8S_NODE_PASS"
      "CONTAINERD_VM_REGISTRY_PASS"
      "CONTAINERD_VM_TENANT_AUTH_PASS"
      "CONTAINERD_VM_BOUNDED_MOUNT_PASS"
      "CONTAINERD_VM_VICTIM_BEFORE_PASS"
      "CONTAINERD_VM_TENANT_POD_PASS"
      "CONTAINERD_VM_TENANT_EVENT_PASS"
      "CONTAINERD_VM_DENSE_STATE_PASS"
      (if expectStripped then "CONTAINERD_VM_DENSE_INNER_LIMIT_PASS" else "CONTAINERD_VM_DENSE_OUTER_PRESSURE_PASS")
      "CONTAINERD_VM_VICTIM_AFTER_OBSERVED_PASS"
    ];
    failPattern = "CONTAINERD_VM_.*_FAIL";
  };
in
{
  packages = {
    vm-k8s-unpack-error = errorVm;
    vm-k8s-erofs-size = erofsVm;
    vm-k8s-erofs-bounded = erofsBoundedVm;
    vm-k8s-erofs-dense = erofsDenseVm;
  };
  apps = {
    test-k8s-unpack-error-vm = errorCheck.app;
    test-k8s-erofs-size-vm = erofsCheck.app;
    test-k8s-erofs-bounded-vm = erofsBoundedCheck.app;
    test-k8s-erofs-dense-vm = erofsDenseCheck.app;
  };
  checks = {
    vm-k8s-unpack-error = errorCheck.check;
    vm-k8s-erofs-size = erofsCheck.check;
    vm-k8s-erofs-bounded = erofsBoundedCheck.check;
    vm-k8s-erofs-dense = erofsDenseCheck.check;
  };
}
