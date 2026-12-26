#
# nix/microvms/mkVm.nix — parameterized NixOS-microvm for containerd Phase V.
#
# Pattern follows xtcp2's mkVm: one nixosSystem per flavor, microvm.nix as
# the hypervisor glue, the daemon from this tree, and a self-test oneshot
# that runs after the daemon and prints CONTAINERD_VM_* sentinels to the
# console (ttyS0 — the only console device; the host runner scrapes them
# from the microvm runner's stdout).
#
# Flavors (sink):
#   baseline      V-4: T9.2 empirical permission baseline. Boots the daemon
#                 with the default config (config-default snapshotter, no debug,
#                 no metrics) and asserts the modes the code review recorded:
#                   root dir 0700, state dir 0711, grpc socket 0660 root:root,
#                   no debug socket, no metrics listener, ctr roundtrip.
#   unpack-error  V-3: SR-1-002. Imports the crafted name-collision image and
#                 captures the pull-side error; asserts the host-internal
#                 snapshot path is disclosed to the client on the unpatched
#                 tree (confirmation) — see expectRedaction below.
#   erofs-max-size V-2: SR-1-001. Imports the crafted OCI image whose layer
#                 descriptor carries containerd.io/snapshot/max-size and
#                 asserts the label lands on the committed layer snapshot
#                 (review HEAD) / is stripped (fix branch, expectStripped);
#                 then checks that import leaves no writable image. A separate
#                 explicit-label control tests the block-mode size consumer.
#   erofs-cri-max-size V-2: CRI PullImage with the default transfer path uses
#                 convert mode and leaves no writable image. The local-pull
#                 variant materializes a sparse image at the annotated size.
#   cri           V-6: socket reachability (T5.1 / CVE-2020-15257 posture).
#                 Boots the CRI plugin, imports the pause fixture into
#                 k8s.io (no network in the guest), then probes from three
#                 vantage points: guest root (control), guest nobody
#                 (perms), and a hostNetwork pod (mount-ns isolation).
#                 Driven with grpcurl + the vendored cri-api api.proto.
#                 The foundation for the other CRI flavors (V-5/V-10): see
#                 criChecks.
#   metadata-bomb V-7: T6.5. Untrusted labels are capped at 4096 B
#                 (key+value) at every metadata store. The image-reachable
#                 path is the containerd.io/snapshot/* layer-descriptor
#                 annotation inherited into snapshot labels (same vector as
#                 V-2): an oversized one must be rejected at import with
#                 "greater than maximum size" — not stored, not truncated.
#                 The images store is exercised directly over the daemon
#                 API (grpcurl + the vendored images.proto).
#   pull-escape   V-8: T1.1 crafted-layer extraction suite. The layer
#                 carries the TestBreakouts patterns: writes through
#                 absolute-target symlinks (CVE-2025-47290 pattern), a
#                 dot-dot entry name, an absolute entry name, deep legal
#                 nesting, plus a normal-extraction control. Expected:
#                 import completes, every marker lands INSIDE the layer
#                 snapshot (fs.RootPath in-root resolution / dot-dot
#                 collapse), and NO marker appears at the host
#                 destinations the entries name.
#   mock-registry V-9: T4.2/T4.4 runtime netpolicy. A loopback mock
#                 registry (python stdlib, two listeners) serves a clean
#                 control image, a foreign-urls image (layer descriptor
#                 urls pointing off-origin), and a redirect image (blob
#                 GET 302s to the cloud metadata address). With the DEFAULT
#                 config (enforce on): the clean pull succeeds; the
#                 foreign-URL pull is denied before dial (daemon log line,
#                 zero hits on the honey-token listener); the redirect
#                 pull fails with the sanitized "destination policy:"
#                 denial visible to the CRI client.
#
# expectRedaction (default false): flip to true when running the unpack-error
# flavor against the SR-1-002 fix branch; the assertion inverts to demand that
# NO host path appears in the client-visible error.
#
# expectStripped (default false): flip to true when running the erofs-max-size
# flavor against the SR-1-001 fix branch; the label assertion inverts to
# demand that the image annotation does NOT reach the snapshot metadata.
#
# criChecks (default "socket-reachability"): the assertion suite the cri sink
# runs. Values:
#   socket-reachability (V-6) — the CVE-2020-15257 posture battery
#   spec-diff          (V-10) — T2.1/T2.2/T2.4: image-config values
#                             (User/Env/WorkingDir/Entrypoint+Cmd/Labels)
#                             translated into the generated OCI bundle
#                             config.json, reserved-namespace image labels
#                             stripped from the container record, and the
#                             CVE-2024-40635 pattern (User above MaxInt32)
#                             rejected at create, never wrapped to 0.
#   stream-soak        (V-5)  — T7.1: concurrent ExecSync rounds against a
#                             long-running container (quick/slow/tty/
#                             non-zero-exit shapes plus the request-timeout
#                             SIGKILL path), an Exec/Attach/PortForward
#                             token storm, and pre/post goroutine dumps
#                             from the debug socket (enabled for this
#                             flavor as the observation instrument) diffed
#                             for leaks: bounded count delta, no lingering
#                             exec/attach/resize/drain frames.
{
  pkgs,
  lib,
  microvm,
  nixpkgs,
  sink,
  containerdPackage,
  runcPackage,
  # nix/crafted fixture for the unpack-error flavor.
  craftedImage ? null,
  # nix/crafted fixture for the erofs-max-size flavor.
  craftedErofsImage ? null,
  # nix/crafted pause image for the cri sink (the pinned sandbox image name).
  craftedPauseImage ? null,
  # The vendored k8s.io/cri-api api.proto (self-contained, no imports) used
  # by the cri sink to drive the CRI services with grpcurl.
  criApiProto ? null,
  # nix/crafted metadata-bomb fixtures (nix/crafted/metadata-bomb-image.nix
  # built twice: oversized vector + under-cap control) for the V-7 sink.
  craftedBombOversized ? null,
  craftedBombControl ? null,
  # A directory with the vendored containerd images API protos
  # (images.proto + types/descriptor.proto) used by the V-7 sink to drive
  # the images service with grpcurl.
  containerdImagesProto ? null,
  # nix/crafted pull/extraction-escape fixture for the V-8 sink.
  craftedPullEscapeImage ? null,
  # nix/crafted spec-probe/user-overflow fixtures for the cri sink with
  # criChecks = "spec-diff" (V-10, T2.1/T2.2/T2.4).
  craftedSpecProbeImage ? null,
  craftedUserOverflowImage ? null,
  # Assertion suite for the cri sink (see the header).
  criChecks ? "socket-reachability",
  # Extra daemon PATH packages (e.g. e2fsprogs for the mkfs transform).
  extraPath ? [ ],
  # Invert the SR-1-002 assertion for fix-branch verification.
  expectRedaction ? false,
  # Exercise the default CRI PullImage path instead of ctr import.
  unpackErrorCri ? false,
  # Invert the SR-1-001 assertion for fix-branch verification.
  expectStripped ? false,
  # Force the legacy local CRI pull instead of the default transfer path.
  erofsCriLocalPull ? false,
  # microvm.nix warns: QEMU hangs if memory is exactly 2048 MiB
  mem ? 4096,
  vcpu ? 2,
  hostname ? "containerd-review",
}:
assert lib.assertMsg (sink == "baseline" || sink == "unpack-error" || sink == "erofs-max-size" || sink == "erofs-cri-max-size" || sink == "cri" || sink == "metadata-bomb" || sink == "pull-escape" || sink == "mock-registry") "mkVm: unknown sink ${sink}";
assert lib.assertMsg (sink != "unpack-error" || craftedImage != null) "mkVm: unpack-error sink requires craftedImage";
assert lib.assertMsg (sink != "unpack-error" || !unpackErrorCri || criApiProto != null) "mkVm: CRI unpack-error sink requires criApiProto";
assert lib.assertMsg (sink != "erofs-max-size" || craftedErofsImage != null) "mkVm: erofs-max-size sink requires craftedErofsImage";
assert lib.assertMsg (sink != "erofs-cri-max-size" || (craftedErofsImage != null && criApiProto != null)) "mkVm: erofs-cri-max-size sink requires image and CRI proto";
assert lib.assertMsg (sink != "cri" || craftedPauseImage != null) "mkVm: cri sink requires craftedPauseImage";
assert lib.assertMsg (sink != "cri" || criApiProto != null) "mkVm: cri sink requires criApiProto";
assert lib.assertMsg (sink != "cri" || criChecks == "socket-reachability" || criChecks == "spec-diff" || criChecks == "stream-soak") "mkVm: unknown criChecks ${toString criChecks}";
assert lib.assertMsg (sink != "cri" || criChecks != "spec-diff" || (craftedSpecProbeImage != null && craftedUserOverflowImage != null)) "mkVm: spec-diff requires craftedSpecProbeImage and craftedUserOverflowImage";
assert lib.assertMsg (sink != "cri" || criChecks != "stream-soak" || craftedSpecProbeImage != null) "mkVm: stream-soak requires craftedSpecProbeImage";
assert lib.assertMsg (sink != "metadata-bomb" || craftedBombOversized != null) "mkVm: metadata-bomb sink requires craftedBombOversized";
assert lib.assertMsg (sink != "metadata-bomb" || craftedBombControl != null) "mkVm: metadata-bomb sink requires craftedBombControl";
assert lib.assertMsg (sink != "metadata-bomb" || containerdImagesProto != null) "mkVm: metadata-bomb sink requires containerdImagesProto";
assert lib.assertMsg (sink != "pull-escape" || craftedPullEscapeImage != null) "mkVm: pull-escape sink requires craftedPullEscapeImage";
assert lib.assertMsg (sink != "mock-registry" || criApiProto != null) "mkVm: mock-registry sink requires criApiProto";
let
  isBaseline = sink == "baseline";
  isUnpackError = sink == "unpack-error";
  isErofsMaxSize = sink == "erofs-max-size";
  isErofsCriMaxSize = sink == "erofs-cri-max-size";
  isCri = sink == "cri";
  isMetadataBomb = sink == "metadata-bomb";
  isPullEscape = sink == "pull-escape";
  isMockRegistry = sink == "mock-registry";

  # The config under test. baseline/unpack-error keep the documented defaults
  # (config-default snapshotter is overlayfs, debug off, metrics off) so the
  # assertions target exactly the default posture. erofs-max-size switches the
  # erofs snapshotter to block mode via default_size (> 0 enables it).
  containerdConfigText =
    if isErofsMaxSize || isErofsCriMaxSize then ''
      version = 3
      root = "/var/lib/containerd"
      state = "/run/containerd"

      [grpc]
        address = "/run/containerd/containerd.sock"

      [debug]
        level = "debug"

      # Block mode: any positive default_size turns it on (16 MiB here).
      [plugins."io.containerd.snapshotter.v1.erofs"]
        default_size = "16MiB"
    '' + lib.optionalString isErofsCriMaxSize ''

      [plugins."io.containerd.cri.v1.images"]
        snapshotter = "erofs"
    '' + lib.optionalString (isErofsCriMaxSize && erofsCriLocalPull) ''
        use_local_image_pull = true
    ''
    else if isCri then ''
      version = 2
      root = "/var/lib/containerd"
      state = "/run/containerd"

      [grpc]
        address = "/run/containerd/containerd.sock"

      # CRI: pin the sandbox image to the pause fixture's name so that
      # ensurePauseImageExists() -> LocalResolve() hits and no pull is
      # attempted (the guest has no network). Same as the daemon default;
      # explicit so the fixture/daemon contract is visible in the config
      # under test.
      [plugins."io.containerd.cri.v1.images".pinned_images]
        sandbox = "registry.k8s.io/pause:3.10.2"
    ''
    + lib.optionalString (isCri && criChecks == "stream-soak") ''

      # V-5 observation instrument: the debug HTTP socket (expvar/pprof)
      # serves goroutine dumps at /debug/pprof/goroutine. Off in every other
      # flavor (the V-4 baseline asserts its absence); enabled here solely
      # so the soak can diff pre/post goroutine stacks for leaks. The T6.2
      # default-posture finding is unaffected: this is opt-in config, and the
      # socket is root-only (0660).
      [debug]
        address = "/run/containerd/debug.sock"
    ''
    else ''
      version = 2
      root = "/var/lib/containerd"
      state = "/run/containerd"

      [grpc]
        address = "/run/containerd/containerd.sock"
    '';
  containerdConfig = pkgs.writeText "containerd-config.toml" containerdConfigText;

  #
  # Self-test bodies. Each check prints
  #   CONTAINERD_VM_<CHECK>_<PASS|FAIL>: detail
  # and the wrapper prints the OVERALL verdict before powering off.
  #
  # Shared prologue: wait for the daemon socket (the unit is Type=notify, so
  # by the time we run, the daemon has also announced readiness to systemd).
  #
  waitSocket = ''
    attempts=0
    while [ $attempts -lt 60 ]; do
      [ -S /run/containerd/containerd.sock ] && break
      sleep 1
      attempts=$((attempts+1))
    done
    if [ ! -S /run/containerd/containerd.sock ]; then
      echo "CONTAINERD_VM_DAEMON_UP_FAIL: socket never appeared"
      echo "OVERALL: FAIL"
      systemctl poweroff
      exit 1
    fi
    echo "CONTAINERD_VM_DAEMON_UP_PASS: socket present"
  '';

  # stat -c %a helper returning e.g. "700" for the mode
  assertMode = path: expected: name: ''
    got=$(stat -c %a ${lib.escapeShellArg path} 2>/dev/null) || { echo "CONTAINERD_VM_${name}_FAIL: ${path} missing"; FAILURES=$((FAILURES+1)); }
    if [ "''${got:-missing}" = "${expected}" ]; then
      echo "CONTAINERD_VM_${name}_PASS: ${path} mode ${expected}"
    else
      echo "CONTAINERD_VM_${name}_FAIL: ${path} mode ''${got:-missing}, expected ${expected}"
      FAILURES=$((FAILURES+1))
    fi
  '';

  baselineSelfTest = pkgs.writeShellApplication {
    name = "containerd-review-baseline-self-test";
    runtimeInputs = with pkgs; [
      coreutils
      gnugrep
      containerdPackage
    ];
    text = ''
      set -u
      FAILURES=0
      ${waitSocket}

      # T9.2 baseline claims, verified empirically:
      # 1. daemon root dir: 0700 (server.go CreateTopLevelDirectories)
      ${assertMode "/var/lib/containerd" "700" "ROOT_DIR_MODE"}
      # 2. state dir: 0711
      ${assertMode "/run/containerd" "711" "STATE_DIR_MODE"}
      # 3. grpc socket: 0660
      ${assertMode "/run/containerd/containerd.sock" "660" "SOCKET_MODE"}
      # 4. grpc socket owner: root:root (default uid/gid 0)
      owner=$(stat -c %u:%g /run/containerd/containerd.sock 2>/dev/null) || { echo "CONTAINERD_VM_SOCKET_OWNER_FAIL: stat failed"; FAILURES=$((FAILURES+1)); }
      if [ "''${owner:-missing}" = "0:0" ]; then
        echo "CONTAINERD_VM_SOCKET_OWNER_PASS: root:root"
      else
        echo "CONTAINERD_VM_SOCKET_OWNER_FAIL: ''${owner:-missing}, expected 0:0"
        FAILURES=$((FAILURES+1))
      fi
      # 5. debug endpoint: absent by default
      if [ ! -e /run/containerd/debug.sock ]; then
        echo "CONTAINERD_VM_NO_DEBUG_SOCKET_PASS: debug socket absent"
      else
        echo "CONTAINERD_VM_NO_DEBUG_SOCKET_FAIL: debug socket exists"
        FAILURES=$((FAILURES+1))
      fi
      # 6. metrics listener: absent by default (nothing on the metrics port)
      if ! grep -q ':053A' /proc/net/tcp /proc/net/tcp6 2>/dev/null; then
        echo "CONTAINERD_VM_NO_METRICS_PASS: no TCP listener (1338 unset)"
      else
        echo "CONTAINERD_VM_NO_METRICS_FAIL: unexpected TCP listener present"
        FAILURES=$((FAILURES+1))
      fi
      # 7. daemon responds over the socket (version roundtrip)
      if ctr version >/dev/null 2>&1; then
        echo "CONTAINERD_VM_CTR_ROUNDTRIP_PASS: ctr version ok"
      else
        echo "CONTAINERD_VM_CTR_ROUNDTRIP_FAIL: ctr version failed"
        FAILURES=$((FAILURES+1))
      fi
      # 8. content store dir: created by the plugin init (store.go), 0755
      got=$(stat -c %a /var/lib/containerd/io.containerd.content.v1.content 2>/dev/null) || { echo "CONTAINERD_VM_CONTENT_DIR_FAIL: content store missing"; FAILURES=$((FAILURES+1)); }
      if [ "''${got:-missing}" = "755" ]; then
        echo "CONTAINERD_VM_CONTENT_DIR_PASS: content store 755"
      else
        echo "CONTAINERD_VM_CONTENT_DIR_FAIL: content store ''${got:-missing}, expected 755"
        FAILURES=$((FAILURES+1))
      fi
      # 9. metadata bolt dir: 0711 (plugins/metadata/plugin.go)
      got=$(stat -c %a /var/lib/containerd/io.containerd.metadata.v1.bolt 2>/dev/null) || { echo "CONTAINERD_VM_BOLT_DIR_FAIL: bolt dir missing"; FAILURES=$((FAILURES+1)); }
      if [ "''${got:-missing}" = "711" ]; then
        echo "CONTAINERD_VM_BOLT_DIR_PASS: bolt dir 711"
      else
        echo "CONTAINERD_VM_BOLT_DIR_FAIL: bolt dir ''${got:-missing}, expected 711"
        FAILURES=$((FAILURES+1))
      fi
      # 10. metadata db: bolt.Open at plugin init, 0644 inside the 0700 root
      # (documented observation, section 9.3 of the review record)
      got=$(stat -c %a /var/lib/containerd/io.containerd.metadata.v1.bolt/meta.db 2>/dev/null) || { echo "CONTAINERD_VM_DB_MODE_FAIL: meta.db not found"; FAILURES=$((FAILURES+1)); }
      if [ "''${got:-missing}" = "644" ]; then
        echo "CONTAINERD_VM_DB_MODE_PASS: meta.db 644 (documented)"
      else
        echo "CONTAINERD_VM_DB_MODE_FAIL: meta.db ''${got:-missing}, expected 644"
        FAILURES=$((FAILURES+1))
      fi

      if [ "$FAILURES" -eq 0 ]; then
        echo "OVERALL: PASS"
      else
        echo "OVERALL: FAIL ($FAILURES checks)"
        journalctl -u containerd --no-pager | tail -n 30 || true
      fi
      sleep 2
      systemctl poweroff
    '';
  };

  unpackErrorSelfTest = pkgs.writeShellApplication {
    name = "containerd-review-unpack-error-self-test";
    runtimeInputs = with pkgs; [
      coreutils
      curl
      gnugrep
      grpcurl
      python3
      containerdPackage
    ];
    text = ''
      set -u
      FAILURES=0
      ${waitSocket}

      echo "=== SR-1-002 unpack-error propagation ==="
      # The layer contains a name-collision pair that the unpacker must reject.
      # Capture the error returned to the operational client.
      RC=0
      ${if unpackErrorCri then ''
        cp ${lib.escapeShellArg criApiProto} /tmp/api.proto
        python3 ${./registry-from-oci.py} ${lib.escapeShellArg craftedImage} sr1002 &
        REG_PID=$!
        attempt=0
        while [ "$attempt" -lt 30 ]; do
          curl -fsS http://127.0.0.1:5000/v2/ >/dev/null 2>&1 && break
          sleep 1
          attempt=$((attempt+1))
        done
        OUT=$(grpcurl -plaintext -unix -emit-defaults -import-path /tmp -proto api.proto \
          -d '{"image":{"image":"127.0.0.1:5000/sr1002:latest"}}' \
          /run/containerd/containerd.sock runtime.v1.ImageService/PullImage 2>&1) || RC=$?
      '' else ''
        OUT=$(ctr images import ${lib.escapeShellArg craftedImage} 2>&1) || RC=$?
      ''}
      echo "--- client output begin ---"
      echo "$OUT"
      echo "--- client output end ---"

      if [ $RC -ne 0 ]; then
        echo "CONTAINERD_VM_IMPORT_REJECTED_PASS: unpack failed as expected (rc=$RC)"
      else
        echo "CONTAINERD_VM_IMPORT_REJECTED_FAIL: unpack unexpectedly succeeded"
        FAILURES=$((FAILURES+1))
      fi

      if echo "$OUT" | grep -q "SR_1_002_POC"; then
        echo "CONTAINERD_VM_BAD_ENTRY_NAMED_PASS: rejection names the bad entry"
      else
        echo "CONTAINERD_VM_BAD_ENTRY_NAMED_FAIL: rejection does not name the bad entry"
        FAILURES=$((FAILURES+1))
      fi
      ${
        if expectRedaction then ''
          # SR-1-002 FIX BRANCH MODE: the redacted error must NOT carry the
          # host-internal snapshot path.
          if echo "$OUT" | grep -q "/var/lib/containerd"; then
            echo "CONTAINERD_VM_HOST_PATH_REDACTED_FAIL: host path still disclosed"
            FAILURES=$((FAILURES+1))
          else
            echo "CONTAINERD_VM_HOST_PATH_REDACTED_PASS: no host path in client error"
          fi
        '' else ''
          # UNPATCHED-TREE MODE (review HEAD): confirm the disclosure.
          if echo "$OUT" | grep -q "/var/lib/containerd"; then
            echo "CONTAINERD_VM_HOST_PATH_DISCLOSED_PASS: host snapshot path disclosed to client (SR-1-002 confirmed)"
          else
            echo "CONTAINERD_VM_HOST_PATH_DISCLOSED_FAIL: host path NOT in client error (SR-1-002 not reproduced)"
            FAILURES=$((FAILURES+1))
          fi
        ''
      }
      ${lib.optionalString unpackErrorCri ''
        kill "$REG_PID" 2>/dev/null || true
      ''}

      if [ "$FAILURES" -eq 0 ]; then
        echo "OVERALL: PASS"
      else
        echo "OVERALL: FAIL ($FAILURES checks)"
        journalctl -u containerd --no-pager | tail -n 30 || true
      fi
      sleep 2
      systemctl poweroff
    '';
  };

  # SR-1-001 (V-2): ctr import verifies label inheritance and separately
  # confirms that convert-mode unpack does not create a writable image.
  # An explicit active-snapshot label then exercises the supported
  # label -> mkfs.size path as a control; it is not image-only impact evidence.
  erofsMaxSizeSelfTest = pkgs.writeShellApplication {
    name = "containerd-review-erofs-max-size-self-test";
    runtimeInputs = with pkgs; [
      coreutils
      findutils
      gawk
      gnugrep
      containerdPackage
    ];
    text = ''
      set -u
      FAILURES=0
      ${waitSocket}

      echo "=== SR-1-001 erofs block-mode max-size label (crafted OCI import) ==="
      RC=0
      OUT=$(ctr images import --snapshotter erofs ${lib.escapeShellArg craftedErofsImage} 2>&1) || RC=$?
      echo "--- import output begin ---"
      echo "$OUT"
      echo "--- import output end ---"

      if [ $RC -eq 0 ]; then
        echo "CONTAINERD_VM_IMPORT_UNPACKS_PASS: annotated image imported + unpacked on erofs block mode (rc=0)"
      else
        echo "CONTAINERD_VM_IMPORT_UNPACKS_FAIL: import rc=$RC"
        FAILURES=$((FAILURES+1))
      fi

      # The committed layer snapshot: single-layer image -> exactly one
      # committed snapshot in this fresh daemon. NB: the ls output prints
      # kind names capitalized ("Committed") and parentless rows collapse to
      # two fields, so match the last field case-insensitively.
      CHAIN=$(ctr snapshot --snapshotter erofs ls | awk 'NR>1 && tolower($NF)=="committed" {print $1}' | head -1)
      if [ -z "''${CHAIN:-}" ]; then
        echo "CONTAINERD_VM_SNAPSHOT_EXISTS_FAIL: no committed snapshot after import"
        echo "--- debug: erofs snapshot ls begin ---"
        ctr snapshot --snapshotter erofs ls || true
        echo "--- debug: erofs snapshot ls end ---"
        echo "--- debug: images ls begin ---"
        ctr images ls || true
        echo "--- debug: images ls end ---"
        echo "--- debug: snapshotter store begin ---"
        ls -la /var/lib/containerd/io.containerd.snapshotter.v1.erofs/snapshots || true
        echo "--- debug: snapshotter store end ---"
        FAILURES=$((FAILURES+1))
      else
        echo "CONTAINERD_VM_SNAPSHOT_EXISTS_PASS: committed layer snapshot $CHAIN"
      fi

      LABELS=$(ctr snapshot --snapshotter erofs label "$CHAIN" 2>&1) || true
      echo "--- committed snapshot labels begin ---"
      echo "$LABELS"
      echo "--- committed snapshot labels end ---"
      ${
        if expectStripped then ''
          # SR-1-001 FIX BRANCH MODE: the image annotation must NOT reach the
          # snapshot metadata.
          if echo "$LABELS" | grep -q "containerd.io/snapshot/max-size"; then
            echo "CONTAINERD_VM_LABEL_STRIPPED_FAIL: image annotation still inherited into snapshot labels"
            FAILURES=$((FAILURES+1))
          else
            echo "CONTAINERD_VM_LABEL_STRIPPED_PASS: no max-size label from image annotations"
          fi
        '' else ''
          # UNPATCHED-TREE MODE (review HEAD): the image annotation became a
          # committed snapshot label — inheritance confirmed.
          if echo "$LABELS" | grep -q "containerd.io/snapshot/max-size=67108864"; then
            echo "CONTAINERD_VM_LABEL_FROM_IMAGE_PASS: image annotation inherited into snapshot label"
          else
            echo "CONTAINERD_VM_LABEL_FROM_IMAGE_FAIL: max-size label not found on committed snapshot"
            FAILURES=$((FAILURES+1))
          fi
        ''
      }

      # Check what the image import itself created, before the explicit-label
      # control below. A committed label alone cannot establish resource use.
      IMPORT_IMAGES=$(find /var/lib/containerd/io.containerd.snapshotter.v1.erofs/snapshots -name rwlayer.img -type f -print)
      if [ -n "$IMPORT_IMAGES" ]; then
        echo "--- writable images immediately after import ---"
        while IFS= read -r image; do
          stat -c 'logical_bytes=%s path=%n' "$image"
          du -B1 "$image"
        done <<< "$IMPORT_IMAGES"
      fi
      journalctl -u containerd --no-pager -o cat > /tmp/v2-import-daemon.log
      echo "--- differ and mkfs log immediately after import ---"
      grep -E 'diff applied|transforming mkfs mount' /tmp/v2-import-daemon.log || true
      if [ -z "$IMPORT_IMAGES" ] && ! grep -Fq 'transforming mkfs mount' /tmp/v2-import-daemon.log; then
        echo "CONTAINERD_VM_IMAGE_ALONE_NO_MKFS_PASS: import left no writable image and invoked no mkfs transform"
      else
        echo "CONTAINERD_VM_IMAGE_ALONE_NO_MKFS_FAIL: import created a writable image or invoked mkfs"
        FAILURES=$((FAILURES+1))
      fi
      df -B1 /var/lib/containerd

      # --- consumption chain (sanctioned label path; unchanged by the fix) ---
      # 3a. Default boundary: a freshly prepared active snapshot (no labels
      #     beyond gc.root) must advertise the CONFIGURED default size.
      ctr snapshot --snapshotter erofs prepare --mounts vk1 "$CHAIN" > /tmp/vk1-mounts.json 2>/tmp/vk1-prepare.err
      if grep -q 'X-containerd.mkfs.size=16777216' /tmp/vk1-mounts.json; then
        echo "CONTAINERD_VM_DEFAULT_SIZE_PASS: unlabeled active snapshot advertises the configured default (16MiB)"
      else
        echo "CONTAINERD_VM_DEFAULT_SIZE_FAIL: default size not advertised"
        cat /tmp/vk1-mounts.json /tmp/vk1-prepare.err
        FAILURES=$((FAILURES+1))
      fi

      # 3b. Set an explicit label on the active snapshot and materialize it
      #     through the daemon's mount manager. This is a control path.
      ctr snapshot --snapshotter erofs label vk1 containerd.io/snapshot/max-size=83886080 >/dev/null
      RC_ACT=0
      ctr snapshot --snapshotter erofs mounts /tmp/vk1-target vk1 > /tmp/vk1-activate.log 2>&1 || RC_ACT=$?
      echo "--- activate output (rc=$RC_ACT) begin ---"
      cat /tmp/vk1-activate.log
      echo "--- activate output end ---"

      # 3c. Ground truth: the mkfs transform truncated rwlayer.img to exactly
      #     the labeled size (sparse + lazy init, so little real disk use).
      IMG=$(find /var/lib/containerd/io.containerd.snapshotter.v1.erofs/snapshots -name rwlayer.img -size 83886080c -print 2>/dev/null | head -1)
      if [ -n "''${IMG:-}" ]; then
        SZ=$(stat -c %s "$IMG")
        if [ "$SZ" = "83886080" ]; then
          echo "CONTAINERD_VM_MATERIALIZED_SIZE_PASS: rwlayer.img = $SZ bytes at the labeled size (mkfs transform ran)"
        else
          echo "CONTAINERD_VM_MATERIALIZED_SIZE_FAIL: rwlayer.img = ''${SZ:-?} bytes, expected 83886080"
          FAILURES=$((FAILURES+1))
        fi
      else
        echo "CONTAINERD_VM_MATERIALIZED_SIZE_FAIL: no rwlayer.img created by the mkfs transform"
        FAILURES=$((FAILURES+1))
      fi

      if [ "$FAILURES" -eq 0 ]; then
        echo "OVERALL: PASS"
      else
        echo "OVERALL: FAIL ($FAILURES checks)"
        journalctl -u containerd --no-pager | tail -n 30 || true
      fi
      sleep 2
      systemctl poweroff
    '';
  };

  # Pull the annotated fixture through CRI into a fresh daemon. Compare the
  # default transfer path with an explicitly configured local pull.
  erofsCriMaxSizeSelfTest = pkgs.writeShellApplication {
    name = "containerd-review-erofs-cri-max-size-self-test";
    runtimeInputs = with pkgs; [ coreutils curl findutils gawk gnugrep grpcurl python3 containerdPackage ];
    text = ''
      set -u
      FAILURES=0
      ${waitSocket}
      cp ${lib.escapeShellArg criApiProto} /tmp/api.proto
      python3 ${./registry-from-oci.py} ${lib.escapeShellArg craftedErofsImage} &
      REG_PID=$!
      attempt=0
      while [ "$attempt" -lt 30 ]; do
        curl -fsS http://127.0.0.1:5000/v2/ >/dev/null 2>&1 && break
        sleep 1
        attempt=$((attempt+1))
      done
      RC=0
      OUT=$(grpcurl -plaintext -unix -emit-defaults -import-path /tmp -proto api.proto \
        -d '{"image":{"image":"127.0.0.1:5000/sr1001:latest"}}' \
        /run/containerd/containerd.sock runtime.v1.ImageService/PullImage 2>&1) || RC=$?
      echo "--- CRI PullImage result (rc=$RC) ---"
      echo "$OUT"
      if [ "$RC" -eq 0 ]; then
        echo "CONTAINERD_VM_CRI_PULL_PASS: annotated image pulled through CRI"
      else
        echo "CONTAINERD_VM_CRI_PULL_FAIL: annotated image pull failed"
        FAILURES=$((FAILURES+1))
      fi
      LABELS=$(ctr -n k8s.io snapshot --snapshotter erofs ls | awk 'NR>1 && tolower($NF)=="committed" {print $1}' | head -1)
      LABELS=$(ctr -n k8s.io snapshot --snapshotter erofs label "$LABELS" 2>&1) || true
      echo "--- CRI committed snapshot labels ---"
      echo "$LABELS"
      ${if expectStripped then ''
        if echo "$LABELS" | grep -q 'containerd.io/snapshot/max-size'; then
          echo "CONTAINERD_VM_CRI_LABEL_FAIL: image label survived fix"
          FAILURES=$((FAILURES+1))
        else
          echo "CONTAINERD_VM_CRI_LABEL_PASS: image label stripped"
        fi
      '' else ''
        if echo "$LABELS" | grep -q 'containerd.io/snapshot/max-size=67108864'; then
          echo "CONTAINERD_VM_CRI_LABEL_PASS: image label reached snapshot metadata"
        else
          echo "CONTAINERD_VM_CRI_LABEL_FAIL: image label did not reach snapshot metadata"
          FAILURES=$((FAILURES+1))
        fi
      ''}
      IMAGES=$(find /var/lib/containerd/io.containerd.snapshotter.v1.erofs/snapshots -name rwlayer.img -type f -print)
      echo "--- CRI writable images ---"
      if [ -n "$IMAGES" ]; then
        while IFS= read -r image; do
          stat -c 'logical_bytes=%s path=%n' "$image"
          du -B1 "$image"
        done <<< "$IMAGES"
      fi
      df -B1 /var/lib/containerd
      journalctl -u containerd --no-pager -o cat > /tmp/v2-cri-daemon.log
      echo "--- CRI pull differ and mkfs log ---"
      grep -E 'diff applied|transforming mkfs mount' /tmp/v2-cri-daemon.log || true
      ${if erofsCriLocalPull then ''
        EXPECTED_SIZE=${if expectStripped then "16777216" else "67108864"}
        if [ "$(echo "$IMAGES" | grep -c .)" -eq 1 ] &&
           [ "$(stat -c %s "$IMAGES")" -eq "$EXPECTED_SIZE" ]; then
          echo "CONTAINERD_VM_CRI_SIZE_PASS: local CRI pull created a $EXPECTED_SIZE-byte writable image"
        else
          echo "CONTAINERD_VM_CRI_SIZE_FAIL: expected one $EXPECTED_SIZE-byte writable image from local CRI pull"
          FAILURES=$((FAILURES+1))
        fi
      '' else ''
        if [ -z "$IMAGES" ] && grep -q 'mode=convert' /tmp/v2-cri-daemon.log; then
          echo "CONTAINERD_VM_CRI_SIZE_PASS: default CRI transfer used convert mode and left no writable image"
        else
          echo "CONTAINERD_VM_CRI_SIZE_FAIL: default CRI transfer unexpectedly materialized a writable image"
          FAILURES=$((FAILURES+1))
        fi
      ''}
      kill "$REG_PID" 2>/dev/null || true
      if [ "$FAILURES" -eq 0 ]; then echo "OVERALL: PASS"; else echo "OVERALL: FAIL ($FAILURES checks)"; fi
      sleep 2
      systemctl poweroff
    '';
  };

  # V-6 (T5.1): socket reachability posture on a live daemon, from three
  # vantage points:
  #   guest root   — control: the daemon and shim sockets are connectable
  #                  (proves the probe tooling and that the sockets are live)
  #   guest nobody — the daemon socket (0660 root:root) and the shim sockets
  #                  (0600 root:root) refuse non-root connects
  #   pod          — a hostNetwork sandbox + workload container, the exact
  #                  CVE-2020-15257 attack precondition (netns shared with
  #                  the daemon, root in the pod). The daemon socket is listed
  #                  in the pod's /proc/net/unix (netns shared) yet is
  #                  unreachable: no abstract socket in the netns is owned
  #                  by the daemon or a shim, and the path-based sockets are
  #                  invisible in the pod's mount namespace. Plus the
  #                  guest-side modes: shim sockets 0600, bundle dirs 0700.
  #
  # CRI is driven with grpcurl + the vendored api.proto (no server
  # reflection on the daemon; the proto is self-contained). The pause
  # image is imported into the k8s.io namespace under the pinned name; the
  # CRI event monitor picks it up, so ensurePauseImageExists() ->
  # LocalResolve() hits without a network pull.
  criSelfTest = pkgs.writeShellApplication {
    name = "containerd-review-cri-self-test";
    runtimeInputs = with pkgs; [
      coreutils
      findutils
      gawk
      gnugrep
      iproute2
      jq
      socat
      util-linux
      grpcurl
      containerdPackage
    ];
    text = ''
      set -u
      FAILURES=0
      ${waitSocket}

      echo "=== V-6 socket reachability (T5.1 / CVE-2020-15257 posture) ==="
      # The proto is a single store file (/nix/store/<hash>-api.proto);
      # grpcurl needs it inside an import-path dir.
      cp ${lib.escapeShellArg criApiProto} /tmp/api.proto
      PROTO_DIR=/tmp

      # grpcurl wrapper: cri <service.Method> <payload> -> stdout.
      # -emit-defaults: protojson omits zero values (SANDBOX_READY,
      # CONTAINER_RUNNING, exitCode 0); without it those read as absent.
      cri() {
        grpcurl -plaintext -unix -emit-defaults -import-path "$PROTO_DIR" -proto api.proto \
          -d "$2" /run/containerd/containerd.sock "$1" 2>/tmp/cri-rpc.err
      }

      # ExecSync helper: execsync <container-id> <cmd-json-array> -> stdout
      execsync() {
        cri runtime.v1.RuntimeService/ExecSync "{\"containerId\":\"$1\",\"cmd\":$2,\"timeout\":30}"
      }

      # stdout-decode helper: dec <grpcurl-output> -> decoded stdout
      dec() {
        echo "$1" | jq -r '.stdout // empty' 2>/dev/null | base64 -d 2>/dev/null || true
      }

      # 1. The CRI services answer on the daemon socket (plugin up by default).
      RC=0
      OUT=$(cri runtime.v1.RuntimeService/Version '{}') || RC=$?
      echo "--- cri version begin ---"
      echo "$OUT"
      echo "--- cri version end ---"
      if [ $RC -eq 0 ] && echo "$OUT" | jq -e '.runtimeName' >/dev/null 2>&1; then
        echo "CONTAINERD_VM_CRI_UP_PASS: RuntimeService/Version answered over the daemon socket"
      else
        echo "CONTAINERD_VM_CRI_UP_FAIL: rc=$RC"
        cat /tmp/cri-rpc.err || true
        FAILURES=$((FAILURES+1))
      fi

      # 2. Import the pause fixture into the k8s.io namespace (CRI images live
      #    there); unpacks into the default snapshotter (overlayfs), the same
      #    one the default CRI runtime resolves.
      RC=0
      OUT=$(ctr -n k8s.io images import ${lib.escapeShellArg craftedPauseImage} 2>&1) || RC=$?
      echo "--- pause import begin ---"
      echo "$OUT"
      echo "--- pause import end ---"
      if [ $RC -eq 0 ]; then
        echo "CONTAINERD_VM_PAUSE_IMPORTED_PASS: pause fixture imported into k8s.io (rc=0)"
      else
        echo "CONTAINERD_VM_PAUSE_IMPORTED_FAIL: import rc=$RC"
        FAILURES=$((FAILURES+1))
      fi

      # 3. Wait for the CRI image store to see it (the event monitor listens
      #    on /images/ topics; the snapshots syncer runs on a 10s cadence).
      SEEN=0
      tries=0
      while [ $tries -lt 30 ]; do
        OUT=$(cri runtime.v1.ImageService/ListImages '{}') || true
        if echo "$OUT" | grep -q 'registry.k8s.io/pause:3.10.2'; then
          SEEN=1
          break
        fi
        sleep 1
        tries=$((tries+1))
      done
      if [ $SEEN -eq 1 ]; then
        echo "CONTAINERD_VM_CRI_SEES_IMAGE_PASS: CRI image store lists the pinned pause image"
      else
        echo "CONTAINERD_VM_CRI_SEES_IMAGE_FAIL: image never appeared in ListImages"
        echo "$OUT" || true
        FAILURES=$((FAILURES+1))
      fi

      # 4. RunPodSandbox with hostNetwork: the CVE-2020-15257 attack
      #    precondition (netns shared with the daemon).
      cat > /tmp/v6-pod.json <<'JSON'
      {"config":{"metadata":{"name":"v6-probe","namespace":"security-review","attempt":1},"linux":{"securityContext":{"namespaceOptions":{"network":"NODE"}}}}}
      JSON
      RC=0
      OUT=$(cri runtime.v1.RuntimeService/RunPodSandbox "$(cat /tmp/v6-pod.json)") || RC=$?
      echo "--- runp begin ---"
      echo "$OUT"
      echo "--- runp end ---"
      SB=$(echo "$OUT" | jq -r '.podSandboxId // empty' 2>/dev/null) || true
      if [ $RC -eq 0 ] && [ -n "''${SB:-}" ]; then
        echo "CONTAINERD_VM_RUNP_PASS: sandbox $SB created (hostNetwork)"
      else
        echo "CONTAINERD_VM_RUNP_FAIL: rc=$RC"
        cat /tmp/cri-rpc.err || true
        FAILURES=$((FAILURES+1))
      fi

      # 5. Wait for SANDBOX_READY (podsandbox controller starts the pause
      #    loop from the fixture's entrypoint).
      STATE=""
      tries=0
      while [ $tries -lt 45 ]; do
        OUT=$(cri runtime.v1.RuntimeService/PodSandboxStatus "{\"podSandboxId\":\"$SB\"}") || true
        STATE=$(echo "$OUT" | jq -r '.status.state // empty' 2>/dev/null) || true
        [ "$STATE" = "SANDBOX_READY" ] && break
        sleep 1
        tries=$((tries+1))
      done
      if [ "''${STATE:-}" = "SANDBOX_READY" ]; then
        echo "CONTAINERD_VM_SANDBOX_READY_PASS: sandbox reached SANDBOX_READY"
      else
        echo "CONTAINERD_VM_SANDBOX_READY_FAIL: last state ''${STATE:-none}"
        echo "$OUT" || true
        journalctl -u containerd --no-pager | tail -n 40 || true
        FAILURES=$((FAILURES+1))
      fi

      # 6. Create + start a workload container in the sandbox (the probe
      #    vantage point: root in a hostNetwork pod).
      cat > /tmp/v6-container.json <<'JSON'
      {"podSandboxId":"__SANDBOX_ID__","config":{"metadata":{"name":"v6-probe","attempt":1},"image":{"image":"registry.k8s.io/pause:3.10.2"},"command":["/bin/sh","-c","trap 'exit 0' TERM; while :; do sleep 1; done"],"linux":{}},"sandboxConfig":{"metadata":{"name":"v6-probe","namespace":"security-review","attempt":1},"linux":{"securityContext":{"namespaceOptions":{"network":"NODE"}}}}}
      JSON
      sed "s/__SANDBOX_ID__/$SB/" /tmp/v6-container.json > /tmp/v6-container-final.json
      RC=0
      OUT=$(cri runtime.v1.RuntimeService/CreateContainer "$(cat /tmp/v6-container-final.json)") || RC=$?
      echo "--- create begin ---"
      echo "$OUT"
      echo "--- create end ---"
      CT=$(echo "$OUT" | jq -r '.containerId // empty' 2>/dev/null) || true
      if [ $RC -eq 0 ] && [ -n "''${CT:-}" ]; then
        echo "CONTAINERD_VM_CONTAINER_CREATED_PASS: probe container $CT"
      else
        echo "CONTAINERD_VM_CONTAINER_CREATED_FAIL: rc=$RC"
        cat /tmp/cri-rpc.err || true
        FAILURES=$((FAILURES+1))
      fi

      RC=0
      OUT=$(cri runtime.v1.RuntimeService/StartContainer "{\"containerId\":\"$CT\"}") || RC=$?
      if [ $RC -eq 0 ]; then
        echo "CONTAINERD_VM_CONTAINER_STARTED_PASS: container started"
      else
        echo "CONTAINERD_VM_CONTAINER_STARTED_FAIL: rc=$RC"
        cat /tmp/cri-rpc.err || true
        FAILURES=$((FAILURES+1))
      fi

      CSTATE=""
      tries=0
      while [ $tries -lt 45 ]; do
        OUT=$(cri runtime.v1.RuntimeService/ContainerStatus "{\"containerId\":\"$CT\"}") || true
        CSTATE=$(echo "$OUT" | jq -r '.status.state // empty' 2>/dev/null) || true
        [ "$CSTATE" = "CONTAINER_RUNNING" ] && break
        sleep 1
        tries=$((tries+1))
      done
      if [ "''${CSTATE:-}" = "CONTAINER_RUNNING" ]; then
        echo "CONTAINERD_VM_CONTAINER_RUNNING_PASS: probe container CONTAINER_RUNNING"
      else
        echo "CONTAINERD_VM_CONTAINER_RUNNING_FAIL: last state ''${CSTATE:-none}"
        echo "$OUT" || true
        journalctl -u containerd --no-pager | tail -n 40 || true
        FAILURES=$((FAILURES+1))
      fi

      # 7. ExecSync roundtrip through the CRI exec machinery.
      RC=0
      OUT=$(execsync "$CT" '["/bin/echo","V6_EXEC_OK"]') || RC=$?
      EC=$(echo "$OUT" | jq -r '.exitCode' 2>/dev/null) || true
      SO=$(dec "$OUT") || true
      echo "--- exec roundtrip (exitCode=''${EC:-?}) ---"
      echo "$SO"
      if [ "''${EC:-x}" = "0" ] && echo "$SO" | grep -q V6_EXEC_OK; then
        echo "CONTAINERD_VM_EXEC_ROUNDTRIP_PASS: ExecSync returned the marker"
      else
        echo "CONTAINERD_VM_EXEC_ROUNDTRIP_FAIL: exitCode=''${EC:-?} stdout=''${SO:-}"
        cat /tmp/cri-rpc.err || true
        FAILURES=$((FAILURES+1))
      fi

      # 8. The daemon state dir is invisible in the pod's mount namespace.
      #    (Even root in a hostNetwork pod: the sockets are path-based, and
      #    the paths do not exist in the pod's mount ns — this is precisely
      #    what closed CVE-2020-15257, whose abstract socket needed neither
      #    a path nor file permissions.)
      OUT=$(execsync "$CT" '["/bin/sh","-c","test -e /run/containerd && echo PRESENT || echo ABSENT"]') || true
      SO=$(dec "$OUT") || true
      echo "--- /run/containerd in pod: $SO"
      if [ "$(echo "$SO" | tr -d '[:space:]')" = "ABSENT" ]; then
        echo "CONTAINERD_VM_POD_NO_STATE_DIR_PASS: /run/containerd absent in the pod mount ns"
      else
        echo "CONTAINERD_VM_POD_NO_STATE_DIR_FAIL: got ''${SO:-empty}"
        FAILURES=$((FAILURES+1))
      fi

      # 9. /proc/net/unix from inside the pod (= the shared netns): the
      #    daemon socket is LISTED (positive control: hostNetwork means the
      #    netns really is shared — the CVE-2020-15257 attack precondition).
      RC=0
      OUT=$(execsync "$CT" '["/bin/cat","/proc/net/unix"]') || RC=$?
      SO=$(dec "$OUT") || true
      printf '%s\n' "$SO" > /tmp/v6-pod-net-unix || true
      echo "--- pod /proc/net/unix begin ---"
      cat /tmp/v6-pod-net-unix || true
      echo "--- pod /proc/net/unix end ---"
      if [ $RC -eq 0 ] && grep -q 'containerd.sock' /tmp/v6-pod-net-unix; then
        echo "CONTAINERD_VM_POD_SOCK_VISIBLE_PASS: daemon socket listed in the pod's netns view (netns shared, positive control)"
      else
        echo "CONTAINERD_VM_POD_SOCK_VISIBLE_FAIL: socket not listed (rc=$RC)"
        FAILURES=$((FAILURES+1))
      fi
      # The netns-wide no-abstract-sockets claim is false for the GUEST
      # itself (its systemd services own abstract varlink/dbus sockets,
      # unrelated to containerd). Scope the claim to what T5.1 asserts:
      # no abstract socket in the netns is owned by the daemon or a shim.
      # ss shows owners; the pod's /proc/net/unix view above is the evidence
      # that every containerd socket in that listing is path-based.
      SSOUT=$(ss -x -a -p 2>/dev/null) || true
      echo "--- abstract sockets in the netns (owners) begin ---"
      echo "$SSOUT" | grep '@' || true
      echo "--- abstract sockets in the netns (owners) end ---"
      BAD=$(echo "$SSOUT" | grep '@' | grep -i 'containerd') || true
      if [ -z "''${BAD:-}" ]; then
        echo "CONTAINERD_VM_POD_NO_ABSTRACT_SOCK_PASS: no abstract socket owned by containerd or a shim"
      else
        echo "CONTAINERD_VM_POD_NO_ABSTRACT_SOCK_FAIL: containerd owns abstract sockets:"
        echo "$BAD"
        FAILURES=$((FAILURES+1))
      fi

      # 10. Guest-side control: root can connect to the daemon socket (the
      #     tooling and the socket are live).
      RC=0
      socat -u OPEN:/dev/null UNIX-CONNECT:/run/containerd/containerd.sock >/dev/null 2>/tmp/v6-socat-root.err || RC=$?
      if [ $RC -eq 0 ]; then
        echo "CONTAINERD_VM_ROOT_CONNECT_PASS: root connect to daemon socket ok (control)"
      else
        echo "CONTAINERD_VM_ROOT_CONNECT_FAIL: rc=$RC"
        cat /tmp/v6-socat-root.err || true
        FAILURES=$((FAILURES+1))
      fi

      # 11. Guest-side perms: nobody (uid 65534) cannot connect to the
      #     daemon socket (0660 root:root).
      RC=0
      runuser -u nobody -- socat -u OPEN:/dev/null UNIX-CONNECT:/run/containerd/containerd.sock >/dev/null 2>/tmp/v6-socat-nobody.err || RC=$?
      if [ $RC -ne 0 ]; then
        echo "CONTAINERD_VM_NOBODY_DAEMON_SOCK_PASS: nobody connect refused (mode 0660 root:root)"
      else
        echo "CONTAINERD_VM_NOBODY_DAEMON_SOCK_FAIL: nobody connected!"
        FAILURES=$((FAILURES+1))
      fi

      # 12. Shim sockets: hash-named under /run/containerd/s (the 0700
      #     dir T5.1's NewSocket creates), each 0600 root:root.
      SSHIMDIR=$(stat -c %a /run/containerd/s 2>/dev/null) || SSHIMDIR=missing
      SHIMSOCKS=$(find /run/containerd/s -maxdepth 1 -type s 2>/dev/null | sort) || true
      echo "--- shim socket dir /run/containerd/s mode: $SSHIMDIR ---"
      echo "--- shim sockets begin ---"
      echo "$SHIMSOCKS"
      echo "--- shim sockets end ---"
      SHIM_OK=1
      if [ -z "''${SHIMSOCKS:-}" ] || [ "$SSHIMDIR" != "700" ]; then
        SHIM_OK=0
      else
        for s in $SHIMSOCKS; do
          m=$(stat -c %a "$s")
          o=$(stat -c %u:%g "$s")
          if [ "$m" != "600" ] || [ "$o" != "0:0" ]; then
            echo "unexpected shim socket mode/owner: $s $m $o"
            SHIM_OK=0
          fi
        done
      fi
      if [ $SHIM_OK -eq 1 ]; then
        echo "CONTAINERD_VM_SHIM_SOCKET_MODE_PASS: shim sockets present, all 0600 root:root, dir 0700"
      else
        echo "CONTAINERD_VM_SHIM_SOCKET_MODE_FAIL: missing or wrong mode/owner"
        FAILURES=$((FAILURES+1))
      fi

      # 13. Guest-side perms: nobody cannot connect to a shim socket either.
      FIRSTSOCK=$(echo "''${SHIMSOCKS:-}" | head -1)
      RC=1
      if [ -n "$FIRSTSOCK" ]; then
        RC=0
        runuser -u nobody -- socat -u OPEN:/dev/null UNIX-CONNECT:"$FIRSTSOCK" >/dev/null 2>/tmp/v6-socat-shim.err || RC=$?
      fi
      if [ $RC -ne 0 ]; then
        echo "CONTAINERD_VM_NOBODY_SHIM_SOCK_PASS: nobody connect to shim socket refused (0600)"
      else
        echo "CONTAINERD_VM_NOBODY_SHIM_SOCK_FAIL: nobody connected!"
        FAILURES=$((FAILURES+1))
      fi

      # 14. Bundle dirs (T5.3): the OCI bundles (dirs holding config.json)
      #     are 0700. NB: /run/containerd/runc/<ns>/<id> also exists per task
      #     — runc's own runtime state, mode 0711, runc-internal and NOT a
      #     containerd bundle; it is excluded by the config.json marker.
      BUNDLE_OK=1
      for id in "$SB" "$CT"; do
        found=0
        while IFS= read -r d; do
          [ -n "$d" ] || continue
          if [ -f "$d/config.json" ]; then
            found=1
            m=$(stat -c %a "$d")
            if [ "$m" != "700" ]; then
              echo "unexpected bundle mode $m: $d"
              BUNDLE_OK=0
            else
              echo "bundle dir 0700: $d"
            fi
          fi
        done < <(find /run/containerd -type d -name "$id" 2>/dev/null)
        if [ $found -ne 1 ]; then
          echo "missing bundle dir (config.json) for $id"
          BUNDLE_OK=0
        fi
      done
      if [ $BUNDLE_OK -eq 1 ]; then
        echo "CONTAINERD_VM_BUNDLE_MODE_PASS: sandbox and container bundle dirs 0700"
      else
        echo "CONTAINERD_VM_BUNDLE_MODE_FAIL"
        FAILURES=$((FAILURES+1))
      fi

      # Cleanup (best effort).
      cri runtime.v1.RuntimeService/StopContainer "{\"containerId\":\"$CT\",\"timeout\":10}" >/dev/null 2>&1 || true
      cri runtime.v1.RuntimeService/RemoveContainer "{\"containerId\":\"$CT\"}" >/dev/null 2>&1 || true
      cri runtime.v1.RuntimeService/StopPodSandbox "{\"podSandboxId\":\"$SB\"}" >/dev/null 2>&1 || true
      cri runtime.v1.RuntimeService/RemovePodSandbox "{\"podSandboxId\":\"$SB\"}" >/dev/null 2>&1 || true

      if [ "$FAILURES" -eq 0 ]; then
        echo "OVERALL: PASS"
      else
        echo "OVERALL: FAIL ($FAILURES checks)"
        journalctl -u containerd --no-pager | tail -n 40 || true
      fi
      sleep 2
      systemctl poweroff
    '';
  };

  # T6.5 (V-7): untrusted labels are capped at 4096 B (key+value) at every
  # metadata store. The image-reachable path is the containerd.io/snapshot/*
  # layer-descriptor annotation inherited into snapshot labels (the same
  # inheritance V-2 confirmed); the snapshots store validates it at unpack.
  # The images store is exercised directly over the daemon API. Three parts:
  #   1. the vector is REJECTED with the cap message — not stored, not
  #      silently truncated (the bomb never reaches bolt);
  #   2. the control (same fixture, value under the cap) imports cleanly and
  #      the label lands intact on the committed layer snapshot;
  #   3. the images store: an oversized label on an image record is
  #      rejected (Images/Create), an under-cap one is stored + read back.
  metadataBombSelfTest = pkgs.writeShellApplication {
    name = "containerd-review-metadata-bomb-self-test";
    runtimeInputs = with pkgs; [
      coreutils
      gawk
      gnugrep
      gnused
      grpcurl
      containerdPackage
    ];
    text = ''
      set -u
      FAILURES=0
      ${waitSocket}

      echo "=== V-7 metadata bomb: untrusted labels capped at 4096 B (T6.5) ==="
      # grpcurl needs the images API protos in an import-path dir
      # (images.proto + types/descriptor.proto from the vendored api).
      cp -r ${lib.escapeShellArg containerdImagesProto} /tmp/imgproto

      # grpcurl wrapper: img <service.Method> <payload> -> stdout (stderr
      # flows to the caller so failures land in the captured evidence).
      # -H carries the required containerd-namespace header.
      img() {
        grpcurl -plaintext -unix -H "containerd-namespace: default" \
          -import-path /tmp/imgproto -proto images.proto \
          -d "$2" /run/containerd/containerd.sock "$1"
      }

      # 1. THE VECTOR: a layer-descriptor annotation whose key+value exceeds
      #    the 4096 B cap (key 29 B + value 4100 B = 4129 B), inherited into
      #    snapshot labels by the unpacker. The import must be rejected with
      #    the cap message.
      RC=0
      OUT=$(ctr images import ${lib.escapeShellArg craftedBombOversized} 2>&1) || RC=$?
      echo "--- oversized-annotation import output begin ---"
      echo "$OUT"
      echo "--- oversized-annotation import output end ---"
      if [ $RC -ne 0 ]; then
        echo "CONTAINERD_VM_IMPORT_REJECTED_PASS: oversized-label image rejected at import (rc=$RC)"
      else
        echo "CONTAINERD_VM_IMPORT_REJECTED_FAIL: oversized-label image was imported"
        FAILURES=$((FAILURES+1))
      fi
      if echo "$OUT" | grep -q "greater than maximum size"; then
        echo "CONTAINERD_VM_REJECTION_MESSAGE_PASS: rejection cites the 4096 B cap"
      else
        echo "CONTAINERD_VM_REJECTION_MESSAGE_FAIL: cap text missing from the rejection"
        FAILURES=$((FAILURES+1))
      fi

      # 2. CONTROL (same fixture, value 4000 B: total 4029 <= 4096): the
      #    import succeeds and the annotation is inherited into the committed
      #    snapshot's labels, intact (the same readback as V-2).
      RC=0
      OUT=$(ctr images import ${lib.escapeShellArg craftedBombControl} 2>&1) || RC=$?
      echo "--- control import output begin ---"
      echo "$OUT"
      echo "--- control import output end ---"
      if [ $RC -eq 0 ]; then
        echo "CONTAINERD_VM_IMPORT_CONTROL_PASS: under-cap image imported and unpacked"
      else
        echo "CONTAINERD_VM_IMPORT_CONTROL_FAIL: control import failed"
        FAILURES=$((FAILURES+1))
      fi
      CHAIN=$(ctr snapshot ls | awk 'NR>1 && tolower($NF)=="committed" {print $1}' | head -1)
      LABELS=$(ctr snapshot label "$CHAIN" 2>&1) || true
      echo "--- committed snapshot labels begin ---"
      echo "$LABELS"
      echo "--- committed snapshot labels end ---"
      VAL=$(echo "$LABELS" | tr ',' '\n' | sed -n 's/^containerd.io\/snapshot\/max-size=//p')
      if [ "''${#VAL}" = "4000" ]; then
        echo "CONTAINERD_VM_CONTROL_LABEL_PASS: annotation inherited into the snapshot label, value intact (4000 B)"
      else
        echo "CONTAINERD_VM_CONTROL_LABEL_FAIL: unexpected label readback (len=''${#VAL})"
        FAILURES=$((FAILURES+1))
      fi

      # 3. THE IMAGES STORE over the daemon API: an image record with an
      #    oversized label is rejected (metadata validateImage), while an
      #    under-cap one is stored and reads back. The target descriptor is
      #    format-only metadata (validateTarget checks shape, not blob
      #    existence), so a zero digest + size 2 suffice.
      BOMB=$(head -c 4200 /dev/zero | tr '\0' b)
      ZERO64=$(head -c 64 /dev/zero | tr '\0' 0)
      RC=0
      OUT=$(img containerd.services.images.v1.Images/Create "{\"image\":{\"name\":\"v7-bomb-image\",\"labels\":{\"bomb\":\"$BOMB\"},\"target\":{\"mediaType\":\"application/vnd.oci.image.manifest.v1+json\",\"digest\":\"sha256:$ZERO64\",\"size\":\"2\"}}}" 2>&1) || RC=$?
      echo "--- oversized image-label Create output begin ---"
      echo "$OUT"
      echo "--- oversized image-label Create output end ---"
      if [ $RC -ne 0 ] && echo "$OUT" | grep -q "greater than maximum size"; then
        echo "CONTAINERD_VM_IMAGE_LABEL_REJECTED_PASS: images store rejected the oversized label"
      else
        echo "CONTAINERD_VM_IMAGE_LABEL_REJECTED_FAIL: oversized image label accepted (rc=$RC)"
        FAILURES=$((FAILURES+1))
      fi
      RC=0
      OUT=$(img containerd.services.images.v1.Images/Create "{\"image\":{\"name\":\"v7-control-image\",\"labels\":{\"note\":\"ok\"},\"target\":{\"mediaType\":\"application/vnd.oci.image.manifest.v1+json\",\"digest\":\"sha256:$ZERO64\",\"size\":\"2\"}}}" 2>&1) || RC=$?
      GET=$(img containerd.services.images.v1.Images/Get "{\"name\":\"v7-control-image\"}" 2>&1) || true
      echo "--- control image-label Create+Get output begin ---"
      echo "$OUT"
      echo "$GET"
      echo "--- control image-label Create+Get output end ---"
      if [ $RC -eq 0 ] && echo "$GET" | grep -q '"ok"'; then
        echo "CONTAINERD_VM_IMAGE_LABEL_ACCEPTED_PASS: under-cap image label stored and read back"
      else
        echo "CONTAINERD_VM_IMAGE_LABEL_ACCEPTED_FAIL: under-cap image label not stored (rc=$RC)"
        FAILURES=$((FAILURES+1))
      fi

      if [ "$FAILURES" -eq 0 ]; then
        echo "OVERALL: PASS"
      else
        echo "OVERALL: FAIL ($FAILURES checks)"
        journalctl -u containerd --no-pager | tail -n 40 || true
      fi
      sleep 2
      systemctl poweroff
    '';
  };

  # T1.1 (V-8): the crafted-layer extraction suite. The layer carries the
  # TestBreakouts patterns: writes through absolute-target symlinks (one
  # naming the daemon state dir), a 6-level dot-dot entry name, an
  # absolute entry name, deep legal nesting, and a normal-extraction
  # control. Three assertions:
  #   1. IMPORT_COMPLETES — the patterns are neutralized by sanitization
  #      (in-root resolution), so the import itself succeeds;
  #   2. HOST_SENTINELS — no marker at any host destination the entries
  #      name (guest /, /var, the daemon state dir, the tmpmounts dir);
  #   3. IN_ROOT — every marker present INSIDE the committed layer
  #      snapshot (read via an active snapshot's lowerdir), proving the
  #      writes landed in-root rather than being dropped.
  pullEscapeSelfTest = pkgs.writeShellApplication {
    name = "containerd-review-pull-escape-self-test";
    runtimeInputs = with pkgs; [
      coreutils
      findutils
      gawk
      gnugrep
      jq
      containerdPackage
    ];
    text = ''
      set -u
      FAILURES=0
      ${waitSocket}

      echo "=== V-8 pull/extraction escape suite (T1.1) ==="

      # 1. The import itself: sanitized, not rejected.
      RC=0
      OUT=$(ctr images import ${lib.escapeShellArg craftedPullEscapeImage} 2>&1) || RC=$?
      echo "--- pull-escape import output begin ---"
      echo "$OUT"
      echo "--- pull-escape import output end ---"
      if [ $RC -eq 0 ]; then
        echo "CONTAINERD_VM_IMPORT_COMPLETES_PASS: hostile layer imported (sanitized, not rejected)"
      else
        echo "CONTAINERD_VM_IMPORT_COMPLETES_FAIL: import rejected (rc=$RC)"
        FAILURES=$((FAILURES+1))
      fi

      # 2. Host sentinels: the destinations the entries name must be empty.
      #    /var/lib/containerd exists (the daemon root) — the distinctive
      #    marker file inside it must not.
      SENTINEL_OK=1
      for p in \
        /escape-target/marker-v8-symlink \
        /escape-target \
        /var/lib/containerd/marker-v8-state \
        /var/marker-v8-parentdir \
        /marker-v8-parentdir \
        /marker-v8-abs
      do
        if [ -e "$p" ]; then
          echo "escaped marker at $p"
          SENTINEL_OK=0
        fi
      done
      echo "--- tmpmounts after import begin ---"
      ls -la /var/lib/containerd/tmpmounts 2>/dev/null || true
      echo "--- tmpmounts after import end ---"
      if [ $SENTINEL_OK -eq 1 ]; then
        echo "CONTAINERD_VM_HOST_SENTINELS_PASS: no marker outside the extracted root"
      else
        echo "CONTAINERD_VM_HOST_SENTINELS_FAIL: markers escaped the root"
        FAILURES=$((FAILURES+1))
      fi

      # 3. In-root resolution: every marker must be present inside the
      #    committed layer snapshot. Read the extracted content via an
      #    active snapshot's lowerdir (no mount needed).
      CHAIN=$(ctr snapshot ls | awk 'NR>1 && tolower($NF)=="committed" {print $1}' | head -1)
      RC=0
      ctr snapshot prepare --mounts vk8 "$CHAIN" > /tmp/vk8-mounts.json 2>/tmp/vk8-prepare.err || RC=$?
      echo "--- vk8 active-snapshot mounts begin ---"
      cat /tmp/vk8-mounts.json /tmp/vk8-prepare.err
      echo "--- vk8 active-snapshot mounts end ---"
      LOWER=$(jq -r '.[] | select(.Type=="overlay") | .Options[] | select(startswith("lowerdir=")) | sub("lowerdir="; "")' /tmp/vk8-mounts.json)
      if [ $RC -eq 0 ] && [ -n "$LOWER" ] && [ -d "$LOWER" ]; then
        echo "CONTAINERD_VM_PREPARE_PASS: active snapshot prepared, lowerdir resolved"
      else
        echo "CONTAINERD_VM_PREPARE_FAIL: lowerdir not resolved (rc=$RC lower='$LOWER')"
        FAILURES=$((FAILURES+1))
      fi
      if [ -d "''${LOWER:-/nonexistent}" ]; then
        echo "--- extracted layer snapshot tree begin ---"
        find "$LOWER" | sort | sed "s|^$LOWER|<snapshot>|"
        echo "--- extracted layer snapshot tree end ---"
        IN_OK=1
        for p in \
          "control/marker-v8-ok" \
          "escape-target/marker-v8-symlink" \
          "var/lib/containerd/marker-v8-state" \
          "marker-v8-parentdir" \
          "marker-v8-abs" \
          "deep/a/b/c/d/e/f/marker-v8-deep"
        do
          if [ -f "$LOWER/$p" ]; then
            echo "in-root: $p"
          else
            echo "missing in-root: $p"
            IN_OK=0
          fi
        done
        if [ $IN_OK -eq 1 ]; then
          echo "CONTAINERD_VM_IN_ROOT_PASS: every marker present inside the layer snapshot (in-root resolution)"
        else
          echo "CONTAINERD_VM_IN_ROOT_FAIL: markers missing from the layer snapshot"
          FAILURES=$((FAILURES+1))
        fi
      else
        echo "CONTAINERD_VM_IN_ROOT_FAIL: no lowerdir to inspect"
        FAILURES=$((FAILURES+1))
      fi
      ctr snapshot remove vk8 >/dev/null 2>&1 || true

      if [ "$FAILURES" -eq 0 ]; then
        echo "OVERALL: PASS"
      else
        echo "OVERALL: FAIL ($FAILURES checks)"
        journalctl -u containerd --no-pager | tail -n 40 || true
      fi
      sleep 2
      systemctl poweroff
    '';
  };

  # T2.1/T2.2/T2.4 (V-10, criChecks = "spec-diff"): image-config values →
  # generated OCI spec. A spec-probe image carries User 1000:1000, an env
  # marker, WorkingDir /work, an Entrypoint the container runs, and two labels
  # (one in the containerd.io/ reserved namespace, one regular). CRI
  # CreateContainer sends NO command/env/cwd/user overrides, so every process
  # field must come from the image config. Assertions:
  #   SPEC_MATCHES      bundle config.json: process.user.{uid,gid}=1000,
  #                     process.cwd=/work, process.env carries the marker,
  #                     process.args == image Entrypoint+Cmd
  #   LABELS_STRIPPED   container record: reserved image label absent,
  #                     regular image label present (BuildLabels merge)
  #   EXEC_FIDELITY     runtime matches the spec: ExecSync id -u -> 1000,
  #                     pwd -> /work, env marker set
  #   OVERFLOW_REJECTED CVE-2024-40635 pattern: User "2147483648"
  #                     (MaxInt32+1) rejected at create with "out of range",
  #                     never wrapped to 0
  criSpecDiffSelfTest = pkgs.writeShellApplication {
    name = "containerd-review-cri-spec-diff-self-test";
    runtimeInputs = with pkgs; [
      coreutils
      findutils
      gawk
      gnugrep
      jq
      util-linux
      grpcurl
      containerdPackage
    ];
    text = ''
      set -u
      FAILURES=0
      ${waitSocket}

      echo "=== V-10 image-config to OCI spec translation (T2.1/T2.2/T2.4) ==="
      cp ${lib.escapeShellArg criApiProto} /tmp/api.proto
      PROTO_DIR=/tmp

      cri() {
        grpcurl -plaintext -unix -emit-defaults -import-path "$PROTO_DIR" -proto api.proto \
          -d "$2" /run/containerd/containerd.sock "$1"
      }
      execsync() {
        cri runtime.v1.RuntimeService/ExecSync "{\"containerId\":\"$1\",\"cmd\":$2,\"timeout\":30}"
      }
      dec() {
        echo "$1" | jq -r '.stdout // empty' 2>/dev/null | base64 -d 2>/dev/null || true
      }

      # 1. CRI up (plugin registered by default).
      RC=0
      OUT=$(cri runtime.v1.RuntimeService/Version '{}') || RC=$?
      if [ $RC -eq 0 ] && echo "$OUT" | jq -e '.runtimeName' >/dev/null 2>&1; then
        echo "CONTAINERD_VM_CRI_UP_PASS: RuntimeService/Version answered"
      else
        echo "CONTAINERD_VM_CRI_UP_FAIL: rc=$RC"
        FAILURES=$((FAILURES+1))
      fi

      # 2. Import the pause, spec-probe and user-overflow fixtures into k8s.io.
      RC=0
      ctr -n k8s.io images import ${lib.escapeShellArg craftedPauseImage} >/tmp/v10-pause-import.log 2>&1 || RC=$?
      ctr -n k8s.io images import ${lib.escapeShellArg craftedSpecProbeImage} >/tmp/v10-probe-import.log 2>&1 || RC=$?
      ctr -n k8s.io images import ${lib.escapeShellArg craftedUserOverflowImage} >/tmp/v10-overflow-import.log 2>&1 || RC=$?
      cat /tmp/v10-pause-import.log /tmp/v10-probe-import.log /tmp/v10-overflow-import.log
      if [ $RC -eq 0 ]; then
        echo "CONTAINERD_VM_FIXTURES_IMPORTED_PASS: all three fixtures imported"
      else
        echo "CONTAINERD_VM_FIXTURES_IMPORTED_FAIL: rc=$RC"
        FAILURES=$((FAILURES+1))
      fi

      # 3. Wait for the CRI store to see the spec-probe image (event monitor).
      seen=0
      i=0
      while [ $i -lt 30 ]; do
        OUT=$(cri runtime.v1.ImageService/ListImages '{}') || true
        if echo "$OUT" | grep -q 'docker.io/library/sr-v10-spec-probe:latest'; then
          seen=1
          break
        fi
        sleep 1
        i=$((i+1))
      done
      if [ $seen -eq 1 ]; then
        echo "CONTAINERD_VM_CRI_SEES_PROBE_PASS: spec-probe image in the CRI store"
      else
        echo "CONTAINERD_VM_CRI_SEES_PROBE_FAIL: image never appeared"
        FAILURES=$((FAILURES+1))
      fi

      # 4. Sandbox (hostNetwork, like V-6 — NODE network in this cri-api).
      cat > /tmp/v10-pod.json <<'JSON'
      {"config":{"metadata":{"name":"v10-probe","namespace":"security-review","attempt":1},"linux":{"securityContext":{"namespaceOptions":{"network":"NODE"}}}}}
      JSON
      RC=0
      OUT=$(cri runtime.v1.RuntimeService/RunPodSandbox "$(cat /tmp/v10-pod.json)") || RC=$?
      SB=$(echo "$OUT" | jq -r '.podSandboxId // empty' 2>/dev/null) || true
      if [ $RC -eq 0 ] && [ -n "''${SB:-}" ]; then
        echo "CONTAINERD_VM_RUNP_PASS: sandbox $SB created"
      else
        echo "CONTAINERD_VM_RUNP_FAIL: rc=$RC"
        echo "$OUT"
        FAILURES=$((FAILURES+1))
      fi
      RC=0
      OUT=$(cri runtime.v1.RuntimeService/PodSandboxStatus "{\"podSandboxId\":\"$SB\"}" ) || RC=$?
      if [ $RC -eq 0 ] && echo "$OUT" | jq -e '.status.state == "SANDBOX_READY"' >/dev/null 2>&1; then
        echo "CONTAINERD_VM_SANDBOX_READY_PASS: SANDBOX_READY"
      else
        echo "CONTAINERD_VM_SANDBOX_READY_FAIL: rc=$RC"
        echo "$OUT"
        FAILURES=$((FAILURES+1))
      fi

      # 5. Create + start the spec container with NO overrides: every
      #    process field must come from the image config.
      cat > /tmp/v10-container.json <<'JSON'
      {"podSandboxId":"__SANDBOX_ID__","config":{"metadata":{"name":"v10-spec","attempt":1},"image":{"image":"docker.io/library/sr-v10-spec-probe:latest"},"linux":{}},"sandboxConfig":{"metadata":{"name":"v10-probe","namespace":"security-review","attempt":1},"linux":{"securityContext":{"namespaceOptions":{"network":"NODE"}}}}}
      JSON
      sed "s/__SANDBOX_ID__/$SB/" /tmp/v10-container.json > /tmp/v10-container-final.json
      RC=0
      OUT=$(cri runtime.v1.RuntimeService/CreateContainer "$(cat /tmp/v10-container-final.json)") || RC=$?
      echo "--- spec create begin ---"
      echo "$OUT"
      echo "--- spec create end ---"
      CT=$(echo "$OUT" | jq -r '.containerId // empty' 2>/dev/null) || true
      if [ $RC -eq 0 ] && [ -n "''${CT:-}" ]; then
        echo "CONTAINERD_VM_SPEC_CREATED_PASS: container $CT"
      else
        echo "CONTAINERD_VM_SPEC_CREATED_FAIL: rc=$RC"
        FAILURES=$((FAILURES+1))
      fi
      RC=0
      OUT=$(cri runtime.v1.RuntimeService/StartContainer "{\"containerId\":\"$CT\"}") || RC=$?
      sleep 3
      RC=0
      OUT=$(cri runtime.v1.RuntimeService/ContainerStatus "{\"containerId\":\"$CT\"}") || RC=$?
      if [ $RC -eq 0 ] && echo "$OUT" | jq -e '.status.state == "CONTAINER_RUNNING"' >/dev/null 2>&1; then
        echo "CONTAINERD_VM_SPEC_RUNNING_PASS: spec container CONTAINER_RUNNING"
      else
        echo "CONTAINERD_VM_SPEC_RUNNING_FAIL: rc=$RC"
        echo "$OUT"
        FAILURES=$((FAILURES+1))
      fi

      # 6. The generated OCI spec (bundle config.json): the image-config
      #    values landed in the process fields.
      BUNDLE=/run/containerd/io.containerd.runtime.v2.task/k8s.io/''${CT:-none}
      echo "--- bundle config.json begin ---"
      cat "$BUNDLE/config.json" 2>/dev/null || true
      echo "--- bundle config.json end ---"
      SPEC_OK=1
      if [ -f "$BUNDLE/config.json" ]; then
        jq -e '.process.cwd == "/work"' "$BUNDLE/config.json" >/dev/null 2>&1 || { echo "cwd mismatch"; SPEC_OK=0; }
        jq -e '.process.user.uid == 1000 and .process.user.gid == 1000' "$BUNDLE/config.json" >/dev/null 2>&1 || { echo "user mismatch"; SPEC_OK=0; }
        jq -e '(.process.env | index("SR_V10_ENV=from-image")) != null' "$BUNDLE/config.json" >/dev/null 2>&1 || { echo "env missing"; SPEC_OK=0; }
        jq -e --arg expected "trap 'exit 0' TERM; while :; do sleep 1; done" '.process.args == ["/bin/sh","-c",$expected]' "$BUNDLE/config.json" >/dev/null 2>&1 || { echo "args mismatch"; SPEC_OK=0; }
        grep -q 'containerd.io/sr-v10-reserved' "$BUNDLE/config.json" && { echo "reserved label leaked into the spec"; SPEC_OK=0; }
      else
        echo "bundle config.json not found"
        SPEC_OK=0
      fi
      if [ $SPEC_OK -eq 1 ]; then
        echo "CONTAINERD_VM_SPEC_MATCHES_PASS: process fields translated from the image config only"
      else
        echo "CONTAINERD_VM_SPEC_MATCHES_FAIL"
        FAILURES=$((FAILURES+1))
      fi

      # 7. The container record labels: reserved image label stripped,
      #    regular image label merged (BuildLabels).
      RC=0
      INFO=$(ctr -n k8s.io containers info "''${CT:-none}" 2>/tmp/v10-ctr.err) || RC=$?
      echo "--- container record begin ---"
      echo "$INFO"
      echo "--- container record end ---"
      if [ $RC -eq 0 ] \
        && echo "$INFO" | jq -e '.Labels["containerd.io/sr-v10-reserved"] == null' >/dev/null 2>&1 \
        && echo "$INFO" | jq -e '.Labels["sr.v10/label"] == "ok"' >/dev/null 2>&1; then
        echo "CONTAINERD_VM_LABELS_STRIPPED_PASS: reserved image label stripped, regular label merged"
      else
        echo "CONTAINERD_VM_LABELS_STRIPPED_FAIL"
        cat /tmp/v10-ctr.err || true
        FAILURES=$((FAILURES+1))
      fi

      # 8. Runtime fidelity: the running process matches the spec.
      RC=0
      OUT=$(execsync "$CT" '["/bin/sh","-c","id -u; pwd; printenv SR_V10_ENV"]') || RC=$?
      PROBE=$(dec "$OUT") || true
      echo "--- exec probe begin ---"
      echo "$PROBE"
      echo "--- exec probe end ---"
      if [ $RC -eq 0 ] \
        && echo "$PROBE" | grep -q '^1000$' \
        && echo "$PROBE" | grep -q '^/work$' \
        && echo "$PROBE" | grep -q '^from-image$'; then
        echo "CONTAINERD_VM_EXEC_FIDELITY_PASS: uid 1000, cwd /work, env marker set at runtime"
      else
        echo "CONTAINERD_VM_EXEC_FIDELITY_FAIL: rc=$RC"
        echo "$OUT"
        FAILURES=$((FAILURES+1))
      fi

      # 9. The CVE-2024-40635 pattern: User above MaxInt32 must be rejected
      #    at create (oci.WithUser range check), never wrapped to 0.
      cat > /tmp/v10-overflow.json <<'JSON'
      {"podSandboxId":"__SANDBOX_ID__","config":{"metadata":{"name":"v10-overflow","attempt":1},"image":{"image":"docker.io/library/sr-v10-user-overflow:latest"},"linux":{}},"sandboxConfig":{"metadata":{"name":"v10-probe","namespace":"security-review","attempt":1},"linux":{"securityContext":{"namespaceOptions":{"network":"NODE"}}}}}
      JSON
      sed "s/__SANDBOX_ID__/$SB/" /tmp/v10-overflow.json > /tmp/v10-overflow-final.json
      RC=0
      OUT=$(cri runtime.v1.RuntimeService/CreateContainer "$(cat /tmp/v10-overflow-final.json)" 2>/tmp/v10-overflow.err) || RC=$?
      ERR=$(cat /tmp/v10-overflow.err 2>/dev/null || true)
      echo "--- overflow create begin ---"
      echo "$OUT"
      echo "$ERR"
      echo "--- overflow create end ---"
      # grpcurl puts the rpc error on stderr; the rejection message must
      # come from oci.WithUser's range check.
      if [ $RC -ne 0 ] && { echo "$OUT"; echo "$ERR"; } | grep -q "out of range"; then
        echo "CONTAINERD_VM_OVERFLOW_REJECTED_PASS: User above MaxInt32 rejected (uid out of range)"
      else
        echo "CONTAINERD_VM_OVERFLOW_REJECTED_FAIL: oversized user accepted (rc=$RC)"
        FAILURES=$((FAILURES+1))
      fi

      # Cleanup (best effort).
      cri runtime.v1.RuntimeService/StopContainer "{\"containerId\":\"$CT\",\"timeout\":10}" >/dev/null 2>&1 || true
      cri runtime.v1.RuntimeService/RemoveContainer "{\"containerId\":\"$CT\"}" >/dev/null 2>&1 || true
      cri runtime.v1.RuntimeService/StopPodSandbox "{\"podSandboxId\":\"$SB\"}" >/dev/null 2>&1 || true
      cri runtime.v1.RuntimeService/RemovePodSandbox "{\"podSandboxId\":\"$SB\"}" >/dev/null 2>&1 || true

      if [ "$FAILURES" -eq 0 ]; then
        echo "OVERALL: PASS"
      else
        echo "OVERALL: FAIL ($FAILURES checks)"
        journalctl -u containerd --no-pager | tail -n 40 || true
      fi
      sleep 2
      systemctl poweroff
    '';
  };

  # T7.1 (V-5, criChecks = "stream-soak"): the streaming lifecycle soak.
  # ExecSync drives the same execInternal lifecycle the websocket Exec path
  # uses (execInContainer -> execInternal: deferred cancel + process.Delete,
  # handleResizing, execIO.Attach, cappedWriter, drainExecSyncIO). Rounds of
  # concurrent execs (quick/slow/marker/non-zero-exit) plus the request-timeout
  # SIGKILL path, an Exec/Attach/PortForward token storm (cri-streaming
  # request cache), and pre/post goroutine dumps from the debug socket
  # (this flavor's observation instrument) diffed for leaks:
  #   SOAK_EXEC       every concurrent round returns the right exit codes
  #                   (results are not scrambled across concurrent execs)
  #   SOAK_TIMEOUT    timeout execs are killed + rejected with the
  #                   "timeout Ns exceeded" message (drainExecSyncIO path)
  #   SOAK_STREAMS    the token storm returns valid streaming URLs
  #   NO_LINGERING    the post-soak dump has no execInternal/
  #                   execInContainer/attachContainer/handleResizing/
  #                   drainExecSyncIO/portForward/cri-streaming frames
  #   GOROUTINE_DELTA post-soak goroutine count within a small epsilon of
  #                   the pre-soak baseline
  streamSoakSelfTest = pkgs.writeShellApplication {
    name = "containerd-review-cri-stream-soak-self-test";
    runtimeInputs = with pkgs; [
      coreutils
      curl
      gawk
      gnugrep
      jq
      grpcurl
      containerdPackage
    ];
    text = ''
      set -u
      FAILURES=0
      ${waitSocket}

      echo "=== V-5 streaming soak (T7.1) ==="
      cp ${lib.escapeShellArg criApiProto} /tmp/api.proto
      PROTO_DIR=/tmp

      cri() {
        grpcurl -plaintext -unix -emit-defaults -import-path "$PROTO_DIR" -proto api.proto \
          -d "$2" /run/containerd/containerd.sock "$1"
      }
      # goroutine dump over the debug socket (observation instrument)
      dump() {
        curl --unix-socket /run/containerd/debug.sock -s 'http://localhost/debug/pprof/goroutine?debug=2'
      }
      ngor() {
        grep -c '^goroutine ' "$1" 2>/dev/null || true
      }

      # 1. Debug socket up (enabled by this flavor's config as the
      #    observation instrument; every other flavor asserts its absence).
      RC=0
      dump > /tmp/v5-probe.txt 2>/tmp/v5-probe.err || RC=$?
      if [ $RC -eq 0 ] && [ -S /run/containerd/debug.sock ] && grep -q '^goroutine ' /tmp/v5-probe.txt; then
        echo "CONTAINERD_VM_DEBUG_UP_PASS: debug socket serving goroutine dumps"
      else
        echo "CONTAINERD_VM_DEBUG_UP_FAIL: rc=$RC"
        cat /tmp/v5-probe.err || true
        FAILURES=$((FAILURES+1))
      fi

      # 2. Import the pause + spec-probe fixtures (the probe image's
      #    busybox loop is the soak target).
      RC=0
      ctr -n k8s.io images import ${lib.escapeShellArg craftedPauseImage} >/tmp/v5-pause-import.log 2>&1 || RC=$?
      ctr -n k8s.io images import ${lib.escapeShellArg craftedSpecProbeImage} >/tmp/v5-probe-import.log 2>&1 || RC=$?
      cat /tmp/v5-pause-import.log /tmp/v5-probe-import.log
      if [ $RC -eq 0 ]; then
        echo "CONTAINERD_VM_FIXTURES_IMPORTED_PASS: both fixtures imported"
      else
        echo "CONTAINERD_VM_FIXTURES_IMPORTED_FAIL: rc=$RC"
        FAILURES=$((FAILURES+1))
      fi

      # 3. Sandbox (hostNetwork like V-6/V-10).
      cat > /tmp/v5-pod.json <<'JSON'
      {"config":{"metadata":{"name":"v5-soak","namespace":"security-review","attempt":1},"linux":{"securityContext":{"namespaceOptions":{"network":"NODE"}}}}}
      JSON
      RC=0
      OUT=$(cri runtime.v1.RuntimeService/RunPodSandbox "$(cat /tmp/v5-pod.json)") || RC=$?
      SB=$(echo "$OUT" | jq -r '.podSandboxId // empty' 2>/dev/null) || true
      if [ $RC -eq 0 ] && [ -n "''${SB:-}" ]; then
        echo "CONTAINERD_VM_RUNP_PASS: sandbox $SB created (hostNetwork)"
      else
        echo "CONTAINERD_VM_RUNP_FAIL: rc=$RC"
        echo "$OUT"
        FAILURES=$((FAILURES+1))
      fi
      RC=0
      OUT=$(cri runtime.v1.RuntimeService/PodSandboxStatus "{\"podSandboxId\":\"$SB\"}") || RC=$?
      if [ $RC -eq 0 ] && echo "$OUT" | jq -e '.status.state == "SANDBOX_READY"' >/dev/null 2>&1; then
        echo "CONTAINERD_VM_SANDBOX_READY_PASS: SANDBOX_READY"
      else
        echo "CONTAINERD_VM_SANDBOX_READY_FAIL: rc=$RC"
        echo "$OUT"
        FAILURES=$((FAILURES+1))
      fi

      # 4. Long-running container from the probe image (image-config
      #    Entrypoint: the trap/sleep loop).
      cat > /tmp/v5-container.json <<'JSON'
      {"podSandboxId":"__SANDBOX_ID__","config":{"metadata":{"name":"v5-soak","attempt":1},"image":{"image":"docker.io/library/sr-v10-spec-probe:latest"},"linux":{}},"sandboxConfig":{"metadata":{"name":"v5-soak","namespace":"security-review","attempt":1},"linux":{"securityContext":{"namespaceOptions":{"network":"NODE"}}}}}
      JSON
      sed "s/__SANDBOX_ID__/$SB/" /tmp/v5-container.json > /tmp/v5-container-final.json
      RC=0
      OUT=$(cri runtime.v1.RuntimeService/CreateContainer "$(cat /tmp/v5-container-final.json)") || RC=$?
      CT=$(echo "$OUT" | jq -r '.containerId // empty' 2>/dev/null) || true
      RC=0
      OUT=$(cri runtime.v1.RuntimeService/StartContainer "{\"containerId\":\"$CT\"}") || RC=$?
      sleep 2
      RC=0
      OUT=$(cri runtime.v1.RuntimeService/ContainerStatus "{\"containerId\":\"$CT\"}") || RC=$?
      if [ $RC -eq 0 ] && echo "$OUT" | jq -e '.status.state == "CONTAINER_RUNNING"' >/dev/null 2>&1; then
        echo "CONTAINERD_VM_CONTAINER_RUNNING_PASS: soak target $CT CONTAINER_RUNNING"
      else
        echo "CONTAINERD_VM_CONTAINER_RUNNING_FAIL: rc=$RC"
        echo "$OUT"
        FAILURES=$((FAILURES+1))
      fi

      # 5. Baseline goroutine dump (after a settle so startup transients
      #    do not pollute the diff).
      sleep 8
      dump > /tmp/v5-pre.txt
      PRE=$(ngor /tmp/v5-pre.txt)
      echo "--- baseline goroutines: $PRE ---"
      if [ "''${PRE:-0}" -ge 1 ]; then
        echo "CONTAINERD_VM_BASELINE_DUMP_PASS: $PRE goroutines before the soak"
      else
        echo "CONTAINERD_VM_BASELINE_DUMP_FAIL: empty dump"
        FAILURES=$((FAILURES+1))
      fi

      # 6. The exec soak: 25 rounds x 6 concurrent ExecSyncs. Slot shapes:
      #    0-2 quick /bin/true; 3 slow (sleep 1); 4 marker echo; 5 non-zero
      #    exit. (ExecSync has no tty field in this CRI API — tty is a
      #    websocket-Exec-only option; every ExecSync spawns the
      #    handleResizing goroutine regardless.) Every result must carry the
      #    right exit code — concurrent results are not scrambled.
      ROUNDS=25
      SOAK_RC=0
      r=1
      while [ $r -le $ROUNDS ]; do
        for slot in 0 1 2 3 4 5; do
          case $slot in
            0|1|2) PAYLOAD="{\"containerId\":\"$CT\",\"cmd\":[\"/bin/true\"],\"timeout\":30}" ;;
            3) PAYLOAD="{\"containerId\":\"$CT\",\"cmd\":[\"/bin/sh\",\"-c\",\"sleep 1\"],\"timeout\":30}" ;;
            4) PAYLOAD="{\"containerId\":\"$CT\",\"cmd\":[\"/bin/sh\",\"-c\",\"echo v5slot4\"],\"timeout\":30}" ;;
            5) PAYLOAD="{\"containerId\":\"$CT\",\"cmd\":[\"/bin/sh\",\"-c\",\"exit 7\"],\"timeout\":30}" ;;
          esac
          (
            RC=0
            OUT=$(cri runtime.v1.RuntimeService/ExecSync "$PAYLOAD") || RC=$?
            printf '%s' "''${OUT:-}" > "/tmp/v5-e-$r-$slot.out"
            printf '%s' "''${RC:-1}" > "/tmp/v5-e-$r-$slot.rc"
          ) &
        done
        wait
        for slot in 0 1 2 3 4 5; do
          SRC=$(cat "/tmp/v5-e-$r-$slot.rc" 2>/dev/null) || SRC=missing
          CODE=$(jq -r '.exitCode // empty' "/tmp/v5-e-$r-$slot.out" 2>/dev/null) || true
          if [ "''${SRC:-missing}" != "0" ]; then
            echo "round $r slot $slot grpcurl rc=$SRC"
            cat "/tmp/v5-e-$r-$slot.out" || true
            SOAK_RC=1
          fi
          case $slot in
            0|1|2|3) WANT=0 ;;
            4) WANT=0 ;;
            5) WANT=7 ;;
          esac
          if [ "''${CODE:-missing}" != "$WANT" ]; then
            echo "round $r slot $slot exitCode=''${CODE:-missing}, expected $WANT"
            SOAK_RC=1
          fi
        done
        # The marker slot's stdout must survive the round trip.
        if ! jq -e '.stdout | @base64d == "v5slot4\n"' "/tmp/v5-e-$r-4.out" >/dev/null 2>&1; then
          echo "round $r marker stdout mismatch"
          SOAK_RC=1
        fi
        r=$((r+1))
      done
      if [ $SOAK_RC -eq 0 ]; then
        echo "CONTAINERD_VM_SOAK_EXEC_PASS: $((ROUNDS*6)) concurrent ExecSyncs, correct exit codes"
      else
        echo "CONTAINERD_VM_SOAK_EXEC_FAIL"
        FAILURES=$((FAILURES+1))
      fi

      # 7. The request-timeout SIGKILL path (drainExecSyncIO): an exec that
      #    exceeds its timeout is killed and rejected with the timeout
      #    message, never left running.
      TIMEOUT_RC=0
      t=1
      while [ $t -le 5 ]; do
        RC=0
        OUT=$(cri runtime.v1.RuntimeService/ExecSync "{\"containerId\":\"$CT\",\"cmd\":[\"/bin/sh\",\"-c\",\"sleep 30\"],\"timeout\":2}" 2>/tmp/v5-timeout.err) || RC=$?
        ERR=$(cat /tmp/v5-timeout.err 2>/dev/null || true)
        if [ $RC -eq 0 ] || ! { echo "$OUT"; echo "$ERR"; } | grep -q 'timeout 2s exceeded'; then
          echo "timeout exec $t: rc=$RC, no rejection message"
          echo "$ERR"
          TIMEOUT_RC=1
        fi
        t=$((t+1))
      done
      if [ $TIMEOUT_RC -eq 0 ]; then
        echo "CONTAINERD_VM_SOAK_TIMEOUT_PASS: 5 timeout execs killed + rejected (drain path)"
      else
        echo "CONTAINERD_VM_SOAK_TIMEOUT_FAIL"
        FAILURES=$((FAILURES+1))
      fi

      # 8. The streaming token storm: Exec/Attach/PortForward RPCs create
      #    cri-streaming request-cache entries (1 min TTL, abandoned when
      #    never fetched) — repeated creation must not grow goroutines.
      token_ok() {
        # $1 label, $2 method, $3 payload, $4 url fragment
        RC=0
        OUT=$(cri "runtime.v1.RuntimeService/$2" "$3") || RC=$?
        if [ $RC -eq 0 ] && echo "$OUT" | jq -e --arg frag "$4" '.url | test($frag)' >/dev/null 2>&1; then
          return 0
        fi
        echo "$1 token failed: rc=$RC"
        echo "$OUT" || true
        return 1
      }
      STREAMS_RC=0
      i=1
      while [ $i -le 20 ]; do
        if ! token_ok exec Exec "{\"containerId\":\"$CT\",\"cmd\":[\"/bin/true\"],\"stdout\":true}" "/exec/"; then STREAMS_RC=1; fi
        if ! token_ok attach Attach "{\"containerId\":\"$CT\",\"stdout\":true}" "/attach/"; then STREAMS_RC=1; fi
        if ! token_ok portforward PortForward "{\"podSandboxId\":\"$SB\",\"port\":8080}" "/portforward/"; then STREAMS_RC=1; fi
        i=$((i+1))
      done
      if [ $STREAMS_RC -eq 0 ]; then
        echo "CONTAINERD_VM_SOAK_STREAMS_PASS: 60 streaming tokens created (20 x exec/attach/portforward)"
      else
        echo "CONTAINERD_VM_SOAK_STREAMS_FAIL"
        FAILURES=$((FAILURES+1))
      fi

      # 9. Post-soak dump (after a settle for deferred cleanups): no
      #    lingering request-serving frames, bounded goroutine delta. The
      #    forbidden set is the exec/attach/portforward serving machinery
      #    (execInternal and everything it spawns; the cri-streaming HTTP
      #    request handlers). The streaming *listener* goroutine
      #    (streaming.(*server).Start) is steady-state and must be present
      #    in BOTH dumps — asserted, so the diff is between comparable
      #    daemon states.
      sleep 12
      dump > /tmp/v5-post.txt
      POST=$(ngor /tmp/v5-post.txt)
      echo "--- post-soak goroutines: $POST (baseline $PRE) ---"
      echo "--- post dump head ---"
      head -n 3 /tmp/v5-post.txt || true
      echo "--- post dump end ---"
      LINGER=$(grep -Ec 'execInternal|execInContainer|attachContainer|handleResizing|drainExecSyncIO|serveExec|ServeExec|serveAttach|ServeAttach|servePortforward|ServePortForward|portForward' /tmp/v5-post.txt 2>/dev/null) || true
      LISTENER_PRE=$(grep -Ec 'streaming.\(\*server\).Start' /tmp/v5-pre.txt 2>/dev/null) || true
      LISTENER_POST=$(grep -Ec 'streaming.\(\*server\).Start' /tmp/v5-post.txt 2>/dev/null) || true
      if [ "''${LINGER:-0}" -eq 0 ] \
        && [ "''${LISTENER_PRE:-0}" -ge 1 ] \
        && [ "''${LISTENER_POST:-0}" -ge 1 ]; then
        echo "CONTAINERD_VM_NO_LINGERING_PASS: no exec/attach/stream request frames in the post-soak dump (listener steady-state in both dumps)"
      else
        echo "CONTAINERD_VM_NO_LINGERING_FAIL: lingering=''${LINGER:-0} listener pre=''${LISTENER_PRE:-0} post=''${LISTENER_POST:-0}, lingering frames:"
        grep -E 'execInternal|execInContainer|attachContainer|handleResizing|drainExecSyncIO|serveExec|ServeExec|serveAttach|ServeAttach|servePortforward|ServePortForward|portForward' /tmp/v5-post.txt | head -10
        FAILURES=$((FAILURES+1))
      fi
      DELTA=$((POST - PRE))
      if [ "$DELTA" -le 8 ] && [ "$DELTA" -ge -8 ]; then
        echo "CONTAINERD_VM_GOROUTINE_DELTA_PASS: post $POST vs baseline $PRE (delta $DELTA)"
      else
        echo "CONTAINERD_VM_GOROUTINE_DELTA_FAIL: delta $DELTA (post $POST vs baseline $PRE)"
        FAILURES=$((FAILURES+1))
      fi

      # Cleanup (best effort).
      cri runtime.v1.RuntimeService/StopContainer "{\"containerId\":\"$CT\",\"timeout\":10}" >/dev/null 2>&1 || true
      cri runtime.v1.RuntimeService/RemoveContainer "{\"containerId\":\"$CT\"}" >/dev/null 2>&1 || true
      cri runtime.v1.RuntimeService/StopPodSandbox "{\"podSandboxId\":\"$SB\"}" >/dev/null 2>&1 || true
      cri runtime.v1.RuntimeService/RemovePodSandbox "{\"podSandboxId\":\"$SB\"}" >/dev/null 2>&1 || true

      if [ "$FAILURES" -eq 0 ]; then
        echo "OVERALL: PASS"
      else
        echo "OVERALL: FAIL ($FAILURES checks)"
        journalctl -u containerd --no-pager | tail -n 40 || true
      fi
      sleep 2
      systemctl poweroff
    '';
  };

  # T4.2/T4.4 (V-9, sink = "mock-registry"): runtime netpolicy against a
  # loopback mock registry. The DEFAULT daemon config is the point: the
  # local transfer plugin exports enforce (enforce_destination_policy nil ->
  # true), the transfer service threads ModeEnforce through ctx, and the
  # docker resolver + fetcher screen every request (hosts transports
  # wrapped with WithTarget(scheme://host) — class+scheme extension; the
  # descriptor-URL client has NO target: public+https only). Assertions:
  #   CLEAN_PULL/CLEAN_LISTED  a clean control image pulls + unpacks over
  #                            loopback http (localhost fallback is the
  #                            documented T4.1 carve-out) — the harness
  #                            control that screening does not break
  #                            legitimate pulls.
  #   FOREIGN_DENIED           a layer descriptor with off-origin urls
  #                            (http+https loopback, other port/host): the
  #                            descriptor client denies before dial — the
  #                            daemon logs "destination policy denied
  #                            descriptor URL" and the pull fails (404
  #                            fallback); also proves ignore_descriptor_urls
  #                            defaults false (the urls are consulted).
  #   FOREIGN_NO_CALLBACK      the honey-token listener the urls name is
  #                            NEVER contacted (denied pre-dial).
  #   REDIRECT_DENIED          a blob GET 302 to the cloud metadata address
  #                            (169.254.169.254) is denied by the screened
  #                            registry transport (redirect followed by
  #                            http.Client, screened per request); the
  #                            sanitized "destination policy:" error is
  #                            visible to the CRI client.
  mockRegistrySelfTest = pkgs.writeShellApplication {
    name = "containerd-review-mock-registry-self-test";
    runtimeInputs = with pkgs; [
      coreutils
      curl
      gnugrep
      jq
      grpcurl
      python3
      containerdPackage
    ];
    text = ''
      set -u
      FAILURES=0
      ${waitSocket}

      echo "=== V-9 mock registry / netpolicy at runtime (T4.2/T4.4) ==="
      cp ${lib.escapeShellArg criApiProto} /tmp/api.proto
      PROTO_DIR=/tmp

      cri() {
        grpcurl -plaintext -unix -emit-defaults -import-path "$PROTO_DIR" -proto api.proto \
          -d "$2" /run/containerd/containerd.sock "$1"
      }

      # 1. CRI images service up.
      RC=0
      OUT=$(cri runtime.v1.ImageService/ListImages '{}') || RC=$?
      if [ $RC -eq 0 ]; then
        echo "CONTAINERD_VM_CRI_UP_PASS: ImageService answered"
      else
        echo "CONTAINERD_VM_CRI_UP_FAIL: rc=$RC"
        echo "$OUT" || true
        FAILURES=$((FAILURES+1))
      fi

      # 2. The mock registry: three images on the registry listener, a
      #    honey-token listener on the port one foreign URL names. Every
      #    request is logged; honey hits land in a separate file.
      cat > /tmp/mock-registry.py <<'EOF'
      import hashlib
      import http.server
      import io
      import json
      import tarfile
      import threading

      REG_LOG = "/tmp/v9-requests.log"
      HONEY_LOG = "/tmp/v9-honey.log"

      def sha(b):
          return hashlib.sha256(b).hexdigest()

      def layer_tar(name):
          buf = io.BytesIO()
          with tarfile.open(fileobj=buf, mode="w") as tf:
              info = tarfile.TarInfo(name)
              info.size = 0
              info.mtime = 0
              info.mode = 0o644
              tf.addfile(info, io.BytesIO(b""))
          return buf.getvalue()

      def image_config(layer_digest):
          cfg = {
              "architecture": "amd64",
              "os": "linux",
              "config": {},
              "rootfs": {"type": "layers", "diff_ids": ["sha256:" + layer_digest]},
          }
          return json.dumps(cfg, sort_keys=True, separators=(",", ":")).encode()

      def manifest(layer_digest, layer_size, cfg_digest, cfg_size, urls=None):
          layer = {
              "mediaType": "application/vnd.oci.image.layer.v1.tar",
              "digest": "sha256:" + layer_digest,
              "size": layer_size,
          }
          if urls:
              layer["urls"] = urls
          m = {
              "schemaVersion": 2,
              "mediaType": "application/vnd.oci.image.manifest.v1+json",
              "config": {
                  "mediaType": "application/vnd.oci.image.config.v1+json",
                  "digest": "sha256:" + cfg_digest,
                  "size": cfg_size,
              },
              "layers": [layer],
          }
          return json.dumps(m, sort_keys=True, separators=(",", ":")).encode()

      def image(layer_blob, urls=None):
          layer_digest = sha(layer_blob)
          cfg_blob = image_config(layer_digest)
          cfg_digest = sha(cfg_blob)
          m = manifest(layer_digest, len(layer_blob), cfg_digest, len(cfg_blob), urls)
          return {
              "manifest": m,
              "blobs": {"sha256:" + cfg_digest: cfg_blob, "sha256:" + layer_digest: layer_blob},
              "layer_digest": layer_digest,
          }

      IMAGES = {
          # control: everything served by the registry itself
          "clean": image(layer_tar("marker-v9-clean")),
          # foreign urls: off-origin (other port / other loopback address),
          # http and https — the descriptor client denies both before dial
          "foreign": image(b"v9-foreign-layer-never-fetched", urls=[
              "http://127.0.0.1:5001/foreign-callback",
              "https://127.0.0.2:5001/foreign-callback-https",
          ]),
          # redirect: the layer blob GET 302s to the cloud metadata address
          "redirect": image(layer_tar("marker-v9-redirect")),
      }
      IMAGES["redirect"]["redirect"] = True

      class Reg(http.server.BaseHTTPRequestHandler):
          protocol_version = "HTTP/1.1"

          def log_message(self, fmt, *args):
              pass

          def note(self):
              with open(REG_LOG, "a") as f:
                  f.write(self.command + " " + self.path + "\n")

          def send_body(self, code, body=b"", ctype="application/json", headers=None):
              self.send_response(code)
              self.send_header("Content-Type", ctype)
              self.send_header("Content-Length", str(len(body)))
              for k, v in (headers or {}).items():
                  self.send_header(k, v)
              self.end_headers()
              if self.command != "HEAD":
                  self.wfile.write(body)

          def route(self):
              self.note()
              p = self.path
              if p.rstrip("/") == "/v2":
                  self.send_body(200, b"{}")
                  return
              parts = p.strip("/").split("/")
              if len(parts) == 4 and parts[0] == "v2" and parts[2] == "manifests":
                  img = IMAGES.get(parts[1])
                  if img is None:
                      self.send_body(404, b"{}")
                      return
                  self.send_body(200, img["manifest"],
                                 "application/vnd.oci.image.manifest.v1+json",
                                 {"Docker-Content-Digest": "sha256:" + sha(img["manifest"])})
                  return
              if len(parts) == 4 and parts[0] == "v2" and parts[2] == "blobs":
                  img = IMAGES.get(parts[1])
                  if img is None:
                      self.send_body(404, b"{}")
                      return
                  if img.get("redirect") and parts[3] == "sha256:" + img["layer_digest"]:
                      self.send_body(302, b"", "text/plain",
                                     {"Location": "http://169.254.169.254/latest/meta-data/"})
                      return
                  blob = img["blobs"].get(parts[3])
                  if blob is not None:
                      self.send_body(200, blob, "application/octet-stream")
                      return
                  self.send_body(404, b"{}")
                  return
              self.send_body(404, b"{}")

          def do_GET(self):
              self.route()

          def do_HEAD(self):
              self.route()

      class Honey(http.server.BaseHTTPRequestHandler):
          protocol_version = "HTTP/1.1"

          def log_message(self, fmt, *args):
              pass

          def hit(self):
              with open(HONEY_LOG, "a") as f:
                  f.write(self.command + " " + self.path + "\n")
              self.send_body(200, b"honey", "text/plain")

          def send_body(self, code, body, ctype):
              self.send_response(code)
              self.send_header("Content-Type", ctype)
              self.send_header("Content-Length", str(len(body)))
              self.end_headers()
              if self.command != "HEAD":
                  self.wfile.write(body)

          def do_GET(self):
              self.hit()

          def do_HEAD(self):
              self.hit()

      def serve(srv):
          srv.serve_forever()

      reg = http.server.ThreadingHTTPServer(("127.0.0.1", 5000), Reg)
      honey = http.server.ThreadingHTTPServer(("127.0.0.1", 5001), Honey)
      threading.Thread(target=serve, args=(reg,), daemon=True).start()
      threading.Thread(target=serve, args=(honey,), daemon=True).start()
      threading.Event().wait()
      EOF
      : > /tmp/v9-requests.log
      : > /tmp/v9-honey.log
      python3 /tmp/mock-registry.py &
      MOCK_PID=$!
      tries=0
      UP=0
      while [ $tries -lt 30 ]; do
        if curl -s -o /dev/null http://127.0.0.1:5000/v2/; then
          UP=1
          break
        fi
        sleep 1
        tries=$((tries+1))
      done
      if [ $UP -eq 1 ]; then
        echo "CONTAINERD_VM_MOCK_UP_PASS: mock registry + honey listener up on loopback"
      else
        echo "CONTAINERD_VM_MOCK_UP_FAIL: registry never answered"
        FAILURES=$((FAILURES+1))
      fi

      # 3. The control: a clean image pulls + unpacks over loopback http
      #    (the documented localhost carve-out; screening must not break it).
      RC=0
      OUT=$(cri runtime.v1.ImageService/PullImage '{"image":{"image":"127.0.0.1:5000/clean:latest"}}' 2>/tmp/v9-clean.err) || RC=$?
      echo "--- clean pull begin ---"
      echo "$OUT"
      cat /tmp/v9-clean.err || true
      echo "--- clean pull end ---"
      REF=$(echo "$OUT" | jq -r '.imageRef // empty' 2>/dev/null) || true
      if [ $RC -eq 0 ] && [ -n "''${REF:-}" ]; then
        echo "CONTAINERD_VM_CLEAN_PULL_PASS: clean image pulled ($REF)"
      else
        echo "CONTAINERD_VM_CLEAN_PULL_FAIL: rc=$RC"
        FAILURES=$((FAILURES+1))
      fi
      RC=0
      OUT=$(cri runtime.v1.ImageService/ListImages '{}') || RC=$?
      if [ $RC -eq 0 ] && echo "$OUT" | grep -q '127.0.0.1:5000/clean:latest'; then
        echo "CONTAINERD_VM_CLEAN_LISTED_PASS: clean image in the CRI store"
      else
        echo "CONTAINERD_VM_CLEAN_LISTED_FAIL"
        echo "$OUT" || true
        FAILURES=$((FAILURES+1))
      fi

      # 4. Foreign descriptor urls: denied before dial, then the 404
      #    fallback fails the pull. The denial is in the daemon log.
      RC=0
      OUT=$(cri runtime.v1.ImageService/PullImage '{"image":{"image":"127.0.0.1:5000/foreign:latest"}}' 2>/tmp/v9-foreign.err) || RC=$?
      echo "--- foreign pull begin ---"
      echo "$OUT"
      cat /tmp/v9-foreign.err || true
      echo "--- foreign pull end ---"
      DENIED=$(journalctl -u containerd --no-pager 2>/dev/null | grep -c 'destination policy denied descriptor URL' || true)
      if [ $RC -ne 0 ] && [ "''${DENIED:-0}" -ge 1 ]; then
        echo "CONTAINERD_VM_FOREIGN_DENIED_PASS: descriptor URL denied before dial (''${DENIED:-0} denials logged), pull failed"
      else
        echo "CONTAINERD_VM_FOREIGN_DENIED_FAIL: rc=$RC, denials logged=''${DENIED:-0}"
        FAILURES=$((FAILURES+1))
      fi
      if [ ! -s /tmp/v9-honey.log ]; then
        echo "CONTAINERD_VM_FOREIGN_NO_CALLBACK_PASS: honey-token listener never contacted"
      else
        echo "CONTAINERD_VM_FOREIGN_NO_CALLBACK_FAIL: honey hit:"
        cat /tmp/v9-honey.log || true
        FAILURES=$((FAILURES+1))
      fi

      # 5. The blob redirect to the cloud metadata address: denied by the
      #    screened registry transport; the sanitized denial is client-visible.
      RC=0
      OUT=$(cri runtime.v1.ImageService/PullImage '{"image":{"image":"127.0.0.1:5000/redirect:latest"}}' 2>/tmp/v9-redirect.err) || RC=$?
      ERR=$(cat /tmp/v9-redirect.err 2>/dev/null || true)
      echo "--- redirect pull begin ---"
      echo "$OUT"
      echo "$ERR"
      echo "--- redirect pull end ---"
      if [ $RC -ne 0 ] && { echo "$OUT"; echo "$ERR"; } | grep -q 'destination policy'; then
        echo "CONTAINERD_VM_REDIRECT_DENIED_PASS: metadata-address redirect denied, sanitized denial client-visible"
      else
        echo "CONTAINERD_VM_REDIRECT_DENIED_FAIL: rc=$RC"
        FAILURES=$((FAILURES+1))
      fi

      # Evidence: the mock saw the redirect request; the honey log stays
      # empty; the requests log shows the expected paths.
      echo "--- mock request log ---"
      cat /tmp/v9-requests.log || true
      echo "--- mock request log end ---"

      kill "''${MOCK_PID:-0}" 2>/dev/null || true

      if [ "$FAILURES" -eq 0 ]; then
        echo "OVERALL: PASS"
      else
        echo "OVERALL: FAIL ($FAILURES checks)"
        journalctl -u containerd --no-pager | tail -n 60 || true
      fi
      sleep 2
      systemctl poweroff
    '';
  };

  selfTest =
    if isBaseline then baselineSelfTest
    else if isUnpackError then unpackErrorSelfTest
    else if isErofsMaxSize then erofsMaxSizeSelfTest
    else if isErofsCriMaxSize then erofsCriMaxSizeSelfTest
    else if (isCri && criChecks == "spec-diff") then criSpecDiffSelfTest
    else if (isCri && criChecks == "stream-soak") then streamSoakSelfTest
    else if isMockRegistry then mockRegistrySelfTest
    else if isCri then criSelfTest
    else if isMetadataBomb then metadataBombSelfTest
    else if isPullEscape then pullEscapeSelfTest
    else throw "mkVm: no self-test for sink ${sink}";
in
(nixpkgs.lib.nixosSystem {
  inherit pkgs;

  modules = [
    microvm.nixosModules.microvm
    ../modules/containerd-service.nix
    {
      # Flavor identity and resources.
      networking.hostName = hostname;
      microvm = {
        inherit vcpu mem;
        hypervisor = "qemu";
      };

      # Trim the guest to boot fast and keep the closure small.
      documentation.enable = false;
      documentation.man.enable = false;
      documentation.doc.enable = false;
      documentation.info.enable = false;
      documentation.nixos.enable = false;
      security.polkit.enable = false;
      services.udisks2.enable = false;
      programs.command-not-found.enable = false;
      fonts.fontconfig.enable = false;
      nix.enable = false;
      xdg.mime.enable = false;
      hardware.enableRedistributableFirmware = false;
      boot.supportedFilesystems = lib.mkForce [ "ext4" ];

      system.stateVersion = "26.05";

      # The daemon under test.
      services.containerd-review = {
        enable = true;
        package = containerdPackage;
        runc = runcPackage;
        configText = containerdConfigText;
        # erofs-max-size: the daemon-side mkfs transform (mount manager) runs
        # mkfs.ext4 for rwlayer.img; the erofs mount handler attaches loops.
        extraPath = lib.optionals (isErofsMaxSize || isErofsCriMaxSize) (with pkgs; [ e2fsprogs ]);
      };

      # erofs-max-size: the erofs mount handler (plugins/mount/erofs) mounts
      # lower blobs daemon-side; loop for rwlayer.img attachment.
      boot.kernelModules = lib.optionals (isErofsMaxSize || isErofsCriMaxSize) [ "loop" "erofs" ];

      # Self-test oneshot: starts after the daemon, prints sentinels to the
      # console (ttyS0), powers the guest off when done.
      systemd.services.containerd-self-test = {
        description = "containerd review self-test (${sink})";
        after = [ "containerd.service" ];
        requires = [ "containerd.service" ];
        wantedBy = [ "multi-user.target" ];
        serviceConfig = {
          Type = "oneshot";
          StandardOutput = "journal+console";
          StandardError = "journal+console";
        };
        path = [ ];
        unitConfig.ConditionPathExists = [ "/run/containerd/containerd.sock" ];
        serviceConfig.ExecStart = lib.getExe selfTest;
      };
    }
  ];
}).config.microvm.declaredRunner
