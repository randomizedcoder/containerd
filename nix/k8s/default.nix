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
  erofsConcurrentVm = mkVm {
    caseName = "erofs-concurrent";
    image = erofsDenseImage;
    boundedStore = true;
    boundedDiskMiB = 256;
    densePayload = true;
    concurrentPressure = true;
    inherit expectStripped;
  };
  erofsConcurrentCheck = mkVmCheck {
    name = "k8s-erofs-concurrent";
    vm = erofsConcurrentVm;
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
      "CONTAINERD_VM_VICTIM_REGISTRY_PASS"
      "CONTAINERD_VM_CONCURRENT_EVIDENCE_PASS"
    ];
    failPattern = "CONTAINERD_VM_.*_FAIL";
  };
  erofsFloodVm = mkVm {
    caseName = "erofs-flood";
    image = erofsDenseImage;
    boundedStore = true;
    boundedDiskMiB = 2048;
    densePayload = true;
    floodPressure = true;
    inherit expectStripped;
  };
  erofsBurstVm = mkVm {
    caseName = "erofs-burst";
    image = erofsDenseImage;
    boundedStore = true;
    boundedDiskMiB = 2048;
    densePayload = true;
    floodPressure = true;
    floodCount = 0;
    inherit expectStripped;
  };
  erofsWindowVm = mkVm {
    caseName = "erofs-window";
    image = erofsDenseImage;
    boundedStore = true;
    boundedDiskMiB = 2048;
    densePayload = true;
    floodPressure = true;
    floodCount = 350;
    victimAt = 250;
    inherit expectStripped;
  };
  erofsLoadSentinels = [
    "CONTAINERD_VM_K8S_API_PASS"
    "CONTAINERD_VM_K8S_NODE_PASS"
    "CONTAINERD_VM_REGISTRY_PASS"
    "CONTAINERD_VM_VICTIM_REGISTRY_PASS"
    "CONTAINERD_VM_TENANT_AUTH_PASS"
    "CONTAINERD_VM_BOUNDED_MOUNT_PASS"
    "CONTAINERD_VM_VICTIM_BEFORE_PASS"
    "CONTAINERD_VM_FLOOD_EVIDENCE_PASS"
    "CONTAINERD_VM_FLOOD_RUN_PASS"
    "CONTAINERD_VM_VICTIM_AFTER_OBSERVED_PASS"
  ];
  erofsFloodCheck = mkVmCheck {
    name = "k8s-erofs-flood";
    vm = erofsFloodVm;
    timeout = "30m";
    sentinels = erofsLoadSentinels;
    failPattern = "CONTAINERD_VM_.*_FAIL";
  };
  erofsBurstCheck = mkVmCheck {
    name = "k8s-erofs-burst";
    vm = erofsBurstVm;
    timeout = "20m";
    sentinels = erofsLoadSentinels;
    failPattern = "CONTAINERD_VM_.*_FAIL";
  };
  erofsWindowCheck = mkVmCheck {
    name = "k8s-erofs-window";
    vm = erofsWindowVm;
    timeout = "20m";
    sentinels = erofsLoadSentinels;
    failPattern = "CONTAINERD_VM_.*_FAIL";
  };
in
{
  packages = {
    vm-k8s-unpack-error = errorVm;
    vm-k8s-erofs-size = erofsVm;
    vm-k8s-erofs-bounded = erofsBoundedVm;
    vm-k8s-erofs-dense = erofsDenseVm;
    vm-k8s-erofs-concurrent = erofsConcurrentVm;
    vm-k8s-erofs-burst = erofsBurstVm;
    vm-k8s-erofs-window = erofsWindowVm;
    vm-k8s-erofs-flood = erofsFloodVm;
  };
  apps = {
    test-k8s-unpack-error-vm = errorCheck.app;
    test-k8s-erofs-size-vm = erofsCheck.app;
    test-k8s-erofs-bounded-vm = erofsBoundedCheck.app;
    test-k8s-erofs-dense-vm = erofsDenseCheck.app;
    test-k8s-erofs-concurrent-vm = erofsConcurrentCheck.app;
    test-k8s-erofs-burst-vm = erofsBurstCheck.app;
    test-k8s-erofs-window-vm = erofsWindowCheck.app;
    test-k8s-erofs-flood-vm = erofsFloodCheck.app;
  };
  checks = {
    vm-k8s-unpack-error = errorCheck.check;
    vm-k8s-erofs-size = erofsCheck.check;
    vm-k8s-erofs-bounded = erofsBoundedCheck.check;
    vm-k8s-erofs-dense = erofsDenseCheck.check;
    vm-k8s-erofs-concurrent = erofsConcurrentCheck.check;
    vm-k8s-erofs-burst = erofsBurstCheck.check;
    vm-k8s-erofs-window = erofsWindowCheck.check;
    vm-k8s-erofs-flood = erofsFloodCheck.check;
  };
}
