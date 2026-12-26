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
#   cri-socket-reachability V-6 T5.1 socket reachability / CVE-2020-15257
#                     posture: guest root (control), guest nobody (perms),
#                     hostNetwork pod (mount-ns isolation). Also the CRI
#                     foundation for the later flavors (V-5/V-10). CRI is
#                     driven with grpcurl + the vendored api.proto; the
#                     pause fixture stands in for the pinned sandbox image.
#   metadata-bomb V-7 T6.5 untrusted labels capped at 4096 B end-to-end:
#                     the V-2 snapshot-label vector rejected at import
#                     (oversized containerd.io/snapshot/* annotation), the
#                     under-cap control stored intact, and the images store
#                     rejecting oversized labels over the daemon API
#                     (grpcurl + the vendored images.proto).
#   pull-escape   V-8 T1.1 crafted-layer extraction suite: through-symlink
#                     writes (CVE-2025-47290 pattern), dot-dot and absolute
#                     entry names, deep nesting — sanitized in-root, host
#                     sentinels clean, every marker inside the snapshot.
#   cri + criChecks = "spec-diff"
#                 V-10 T2.1/T2.2/T2.4 image-config to OCI spec translation:
#                     User/Env/WorkingDir/Entrypoint+Cmd in the bundle
#                     config.json process fields, reserved image labels
#                     stripped from the container record, runtime fidelity
#                     via ExecSync, and the CVE-2024-40635 User-overflow
#                     pattern rejected at create.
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
  craftedUnpackErrorOci = import ../crafted/unpack-error-image.nix {
    inherit pkgs lib;
    format = "oci";
  };
  craftedErofsMaxSize = import ../crafted/erofs-max-size-image.nix {
    inherit pkgs lib;
  };
  craftedPause = import ../crafted/pause-image.nix {
    inherit pkgs lib;
  };
  # The vendored CRI api.proto (self-contained, no imports) for grpcurl.
  criApiProto = ../../vendor/k8s.io/cri-api/pkg/apis/runtime/v1/api.proto;

  # The vendored containerd images API protos for grpcurl (V-7): the
  # service proto imports "types/descriptor.proto" relative to the import
  # path root, so the two land in one dir.
  containerdImagesProto = pkgs.runCommand "containerd-images-api-protos" { } ''
    mkdir -p $out/types
    cp ${../../vendor/github.com/containerd/containerd/api/services/images/v1/images.proto} $out/images.proto
    cp ${../../vendor/github.com/containerd/containerd/api/types/descriptor.proto} $out/types/descriptor.proto
  '';

  # V-7 metadata-bomb fixtures: the same OCI image twice, differing only in
  # the containerd.io/snapshot/max-size annotation value — 4100 chars
  # (key+value 4129 B > 4096 cap: the vector) vs 4000 chars (4029 B <= cap:
  # the control that must import cleanly).
  craftedBombOversized = import ../crafted/metadata-bomb-image.nix {
    inherit pkgs lib;
    name = "docker.io/library/sr-v7-bomb-oversized:latest";
    annotationValue = lib.concatStrings (lib.replicate 4100 "a");
  };
  craftedBombControl = import ../crafted/metadata-bomb-image.nix {
    inherit pkgs lib;
    name = "docker.io/library/sr-v7-bomb-control:latest";
    annotationValue = lib.concatStrings (lib.replicate 4000 "a");
  };

  # V-8 pull/extraction-escape fixture: the TestBreakouts patterns in one
  # layer (through-symlink writes, dot-dot and absolute entry names, deep
  # nesting, control).
  craftedPullEscape = import ../crafted/pull-escape-image.nix {
    inherit pkgs lib;
  };

  # V-10 spec-translation fixtures: the same busybox rootfs, two configs —
  # the probe payload (User/Env/WorkingDir/Entrypoint/Labels) and the
  # CVE-2024-40635 pattern (User above MaxInt32).
  pauseEntrypoint = [
    "/bin/sh"
    "-c"
    "trap 'exit 0' TERM; while :; do sleep 1; done"
  ];
  craftedSpecProbe = import ../crafted/spec-probe-image.nix {
    inherit pkgs lib;
    name = "docker.io/library/sr-v10-spec-probe:latest";
    user = "1000:1000";
    env = [ "SR_V10_ENV=from-image" ];
    workingDir = "/work";
    labels = {
      "containerd.io/sr-v10-reserved" = "must-not-survive";
      "sr.v10/label" = "ok";
    };
    entrypoint = pauseEntrypoint;
  };
  craftedUserOverflow = import ../crafted/spec-probe-image.nix {
    inherit pkgs lib;
    name = "docker.io/library/sr-v10-user-overflow:latest";
    user = "2147483648";
    entrypoint = pauseEntrypoint;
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

  unpackErrorCriVm = mkVm {
    sink = "unpack-error";
    hostname = "containerd-unpack-error-cri";
    craftedImage = craftedUnpackErrorOci;
    unpackErrorCri = true;
    inherit criApiProto expectRedaction;
  };
  unpackErrorCriCheck = mkVmCheck {
    name = "unpack-error-cri";
    vm = unpackErrorCriVm;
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
      "CONTAINERD_VM_IMAGE_ALONE_NO_MKFS_PASS"
      "CONTAINERD_VM_DEFAULT_SIZE_PASS"
      "CONTAINERD_VM_MATERIALIZED_SIZE_PASS"
    ];
    failPattern = "CONTAINERD_VM_.*_FAIL";
  };

  erofsCriMaxSizeVm = mkVm {
    sink = "erofs-cri-max-size";
    hostname = "containerd-erofs-cri-max-size";
    craftedErofsImage = craftedErofsMaxSize;
    inherit criApiProto expectStripped;
  };
  erofsCriMaxSizeCheck = mkVmCheck {
    name = "erofs-cri-max-size";
    vm = erofsCriMaxSizeVm;
    sentinels = [
      "CONTAINERD_VM_DAEMON_UP_PASS"
      "CONTAINERD_VM_CRI_PULL_PASS"
      "CONTAINERD_VM_CRI_LABEL_PASS"
      "CONTAINERD_VM_CRI_SIZE_PASS"
    ];
    failPattern = "CONTAINERD_VM_.*_FAIL";
  };

  erofsCriLocalMaxSizeVm = mkVm {
    sink = "erofs-cri-max-size";
    hostname = "containerd-erofs-cri-local-max-size";
    craftedErofsImage = craftedErofsMaxSize;
    erofsCriLocalPull = true;
    inherit criApiProto expectStripped;
  };
  erofsCriLocalMaxSizeCheck = mkVmCheck {
    name = "erofs-cri-local-max-size";
    vm = erofsCriLocalMaxSizeVm;
    sentinels = [
      "CONTAINERD_VM_DAEMON_UP_PASS"
      "CONTAINERD_VM_CRI_PULL_PASS"
      "CONTAINERD_VM_CRI_LABEL_PASS"
      "CONTAINERD_VM_CRI_SIZE_PASS"
    ];
    failPattern = "CONTAINERD_VM_.*_FAIL";
  };

  #
  # cri-socket-reachability (V-6, T5.1)
  #
  # The full battery: CRI up by default, pause fixture LocalResolve (no
  # network), hostNetwork sandbox + workload container, ExecSync probes,
  # socket modes/owners, non-root reachability, bundle-dir modes.
  #
  criSocketReachabilityVm = mkVm {
    sink = "cri";
    hostname = "containerd-cri-socket";
    craftedPauseImage = craftedPause;
    inherit criApiProto;
  };
  criSocketReachabilityCheck = mkVmCheck {
    name = "cri-socket-reachability";
    vm = criSocketReachabilityVm;
    sentinels = [
      "CONTAINERD_VM_DAEMON_UP_PASS"
      "CONTAINERD_VM_CRI_UP_PASS"
      "CONTAINERD_VM_PAUSE_IMPORTED_PASS"
      "CONTAINERD_VM_CRI_SEES_IMAGE_PASS"
      "CONTAINERD_VM_RUNP_PASS"
      "CONTAINERD_VM_SANDBOX_READY_PASS"
      "CONTAINERD_VM_CONTAINER_CREATED_PASS"
      "CONTAINERD_VM_CONTAINER_STARTED_PASS"
      "CONTAINERD_VM_CONTAINER_RUNNING_PASS"
      "CONTAINERD_VM_EXEC_ROUNDTRIP_PASS"
      "CONTAINERD_VM_POD_NO_STATE_DIR_PASS"
      "CONTAINERD_VM_POD_SOCK_VISIBLE_PASS"
      "CONTAINERD_VM_POD_NO_ABSTRACT_SOCK_PASS"
      "CONTAINERD_VM_ROOT_CONNECT_PASS"
      "CONTAINERD_VM_NOBODY_DAEMON_SOCK_PASS"
      "CONTAINERD_VM_SHIM_SOCKET_MODE_PASS"
      "CONTAINERD_VM_NOBODY_SHIM_SOCK_PASS"
      "CONTAINERD_VM_BUNDLE_MODE_PASS"
    ];
    failPattern = "CONTAINERD_VM_.*_FAIL";
  };

  #
  # cri-spec-diff (V-10, T2.1/T2.2/T2.4)
  #
  # Image-config values translated into the generated OCI bundle spec
  # (no CRI-request overrides): User/Env/WorkingDir/Entrypoint+Cmd land in
  # the process fields; the reserved-namespace image label is stripped
  # from the container record while the regular one merges; runtime
  # fidelity via ExecSync; and the CVE-2024-40635 pattern (User above
  # MaxInt32) is rejected at create with "out of range".
  #
  criSpecDiffVm = mkVm {
    sink = "cri";
    hostname = "containerd-cri-spec-diff";
    criChecks = "spec-diff";
    craftedPauseImage = craftedPause;
    inherit criApiProto;
    craftedSpecProbeImage = craftedSpecProbe;
    craftedUserOverflowImage = craftedUserOverflow;
  };
  criSpecDiffCheck = mkVmCheck {
    name = "cri-spec-diff";
    vm = criSpecDiffVm;
    sentinels = [
      "CONTAINERD_VM_DAEMON_UP_PASS"
      "CONTAINERD_VM_CRI_UP_PASS"
      "CONTAINERD_VM_FIXTURES_IMPORTED_PASS"
      "CONTAINERD_VM_CRI_SEES_PROBE_PASS"
      "CONTAINERD_VM_RUNP_PASS"
      "CONTAINERD_VM_SANDBOX_READY_PASS"
      "CONTAINERD_VM_SPEC_CREATED_PASS"
      "CONTAINERD_VM_SPEC_RUNNING_PASS"
      "CONTAINERD_VM_SPEC_MATCHES_PASS"
      "CONTAINERD_VM_LABELS_STRIPPED_PASS"
      "CONTAINERD_VM_EXEC_FIDELITY_PASS"
      "CONTAINERD_VM_OVERFLOW_REJECTED_PASS"
    ];
    failPattern = "CONTAINERD_VM_.*_FAIL";
  };

  #
  # cri-stream-soak (V-5, T7.1)
  #
  # Streaming lifecycle soak: 25 rounds of 6 concurrent ExecSyncs
  # (quick/slow/marker/non-zero-exit — the shared execInternal lifecycle)
  # plus the request-timeout SIGKILL path, an Exec/Attach/PortForward
  # token storm against the cri-streaming request cache, and pre/post
  # goroutine dumps from the debug socket (enabled by this flavor's
  # config as the observation instrument) diffed for leaks: no lingering
  # exec/attach/resize/drain frames, bounded goroutine count delta.
  #
  criStreamSoakVm = mkVm {
    sink = "cri";
    hostname = "containerd-cri-stream-soak";
    criChecks = "stream-soak";
    craftedPauseImage = craftedPause;
    inherit criApiProto;
    craftedSpecProbeImage = craftedSpecProbe;
  };
  criStreamSoakCheck = mkVmCheck {
    name = "cri-stream-soak";
    vm = criStreamSoakVm;
    sentinels = [
      "CONTAINERD_VM_DAEMON_UP_PASS"
      "CONTAINERD_VM_DEBUG_UP_PASS"
      "CONTAINERD_VM_FIXTURES_IMPORTED_PASS"
      "CONTAINERD_VM_RUNP_PASS"
      "CONTAINERD_VM_SANDBOX_READY_PASS"
      "CONTAINERD_VM_CONTAINER_RUNNING_PASS"
      "CONTAINERD_VM_BASELINE_DUMP_PASS"
      "CONTAINERD_VM_SOAK_EXEC_PASS"
      "CONTAINERD_VM_SOAK_TIMEOUT_PASS"
      "CONTAINERD_VM_SOAK_STREAMS_PASS"
      "CONTAINERD_VM_NO_LINGERING_PASS"
      "CONTAINERD_VM_GOROUTINE_DELTA_PASS"
    ];
    failPattern = "CONTAINERD_VM_.*_FAIL";
  };

  #
  # metadata-bomb (V-7, T6.5)
  #
  # Untrusted labels capped at 4096 B end-to-end: the image-reachable
  # snapshots path (layer-descriptor annotation inherited into snapshot
  # labels — the same vector as V-2) rejects an oversized value at import,
  # stores an under-cap one intact; the images store rejects oversized
  # labels over the daemon API (grpcurl + the vendored images.proto).
  #
  metadataBombVm = mkVm {
    sink = "metadata-bomb";
    hostname = "containerd-metadata-bomb";
    inherit craftedBombOversized craftedBombControl containerdImagesProto;
  };
  metadataBombCheck = mkVmCheck {
    name = "metadata-bomb";
    vm = metadataBombVm;
    sentinels = [
      "CONTAINERD_VM_DAEMON_UP_PASS"
      "CONTAINERD_VM_IMPORT_REJECTED_PASS"
      "CONTAINERD_VM_REJECTION_MESSAGE_PASS"
      "CONTAINERD_VM_IMPORT_CONTROL_PASS"
      "CONTAINERD_VM_CONTROL_LABEL_PASS"
      "CONTAINERD_VM_IMAGE_LABEL_REJECTED_PASS"
      "CONTAINERD_VM_IMAGE_LABEL_ACCEPTED_PASS"
    ];
    failPattern = "CONTAINERD_VM_.*_FAIL";
  };

  #
  # pull-escape (V-8, T1.1)
  #
  # The TestBreakouts patterns end-to-end: through-symlink writes with
  # absolute targets (one naming the daemon state dir), a 6-level
  # dot-dot entry name, an absolute entry name, deep legal nesting, and
  # a normal-extraction control. Expected: import completes (sanitized,
  # not rejected), every marker lands INSIDE the layer snapshot, and no
  # marker at the host destinations the entries name.
  #
  pullEscapeVm = mkVm {
    sink = "pull-escape";
    hostname = "containerd-pull-escape";
    craftedPullEscapeImage = craftedPullEscape;
  };
  pullEscapeCheck = mkVmCheck {
    name = "pull-escape";
    vm = pullEscapeVm;
    sentinels = [
      "CONTAINERD_VM_DAEMON_UP_PASS"
      "CONTAINERD_VM_IMPORT_COMPLETES_PASS"
      "CONTAINERD_VM_HOST_SENTINELS_PASS"
      "CONTAINERD_VM_PREPARE_PASS"
      "CONTAINERD_VM_IN_ROOT_PASS"
    ];
    failPattern = "CONTAINERD_VM_.*_FAIL";
  };

  #
  # mock-registry (V-9, T4.2/T4.4)
  #
  # Runtime netpolicy against a loopback mock registry (python stdlib:
  # a registry listener with clean/foreign/redirect images + a
  # honey-token listener one foreign URL names), pulled through CRI
  # PullImage with the DEFAULT config (enforce on): the clean control
  # pulls; foreign descriptor urls are denied before dial (daemon log
  # line, zero honey hits); a blob 302 to the cloud metadata address is
  # denied with the sanitized "destination policy:" error client-visible.
  #
  mockRegistryVm = mkVm {
    sink = "mock-registry";
    hostname = "containerd-mock-registry";
    inherit criApiProto;
  };
  mockRegistryCheck = mkVmCheck {
    name = "mock-registry";
    vm = mockRegistryVm;
    sentinels = [
      "CONTAINERD_VM_DAEMON_UP_PASS"
      "CONTAINERD_VM_CRI_UP_PASS"
      "CONTAINERD_VM_MOCK_UP_PASS"
      "CONTAINERD_VM_CLEAN_PULL_PASS"
      "CONTAINERD_VM_CLEAN_LISTED_PASS"
      "CONTAINERD_VM_FOREIGN_DENIED_PASS"
      "CONTAINERD_VM_FOREIGN_NO_CALLBACK_PASS"
      "CONTAINERD_VM_REDIRECT_DENIED_PASS"
    ];
    failPattern = "CONTAINERD_VM_.*_FAIL";
  };
in
{
  vms = {
    baseline = baselineVm;
    unpack-error = unpackErrorVm;
    unpack-error-cri = unpackErrorCriVm;
    erofs-max-size = erofsMaxSizeVm;
    erofs-cri-max-size = erofsCriMaxSizeVm;
    erofs-cri-local-max-size = erofsCriLocalMaxSizeVm;
    cri-socket-reachability = criSocketReachabilityVm;
    cri-spec-diff = criSpecDiffVm;
    cri-stream-soak = criStreamSoakVm;
    metadata-bomb = metadataBombVm;
    pull-escape = pullEscapeVm;
    mock-registry = mockRegistryVm;
  };

  apps = {
    test-baseline-vm = baselineCheck.app;
    test-unpack-error-vm = unpackErrorCheck.app;
    test-unpack-error-cri-vm = unpackErrorCriCheck.app;
    test-erofs-max-size-vm = erofsMaxSizeCheck.app;
    test-erofs-cri-max-size-vm = erofsCriMaxSizeCheck.app;
    test-erofs-cri-local-max-size-vm = erofsCriLocalMaxSizeCheck.app;
    test-cri-socket-reachability-vm = criSocketReachabilityCheck.app;
    test-cri-spec-diff-vm = criSpecDiffCheck.app;
    test-cri-stream-soak-vm = criStreamSoakCheck.app;
    test-metadata-bomb-vm = metadataBombCheck.app;
    test-pull-escape-vm = pullEscapeCheck.app;
    test-mock-registry-vm = mockRegistryCheck.app;
  };

  checks = {
    vm-baseline = baselineCheck.check;
    vm-unpack-error = unpackErrorCheck.check;
    vm-unpack-error-cri = unpackErrorCriCheck.check;
    vm-erofs-max-size = erofsMaxSizeCheck.check;
    vm-erofs-cri-max-size = erofsCriMaxSizeCheck.check;
    vm-erofs-cri-local-max-size = erofsCriLocalMaxSizeCheck.check;
    vm-cri-socket-reachability = criSocketReachabilityCheck.check;
    vm-cri-spec-diff = criSpecDiffCheck.check;
    vm-cri-stream-soak = criStreamSoakCheck.check;
    vm-metadata-bomb = metadataBombCheck.check;
    vm-pull-escape = pullEscapeCheck.check;
    vm-mock-registry = mockRegistryCheck.check;
  };
}
