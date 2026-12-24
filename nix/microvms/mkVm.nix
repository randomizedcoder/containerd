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
#                 then demonstrates the consumption end (block-mode
#                 writableSize -> X-containerd.mkfs.size -> the daemon-side
#                 mkfs transform materializes rwlayer.img at the labeled
#                 size) via the sanctioned label path. See expectStripped.
#
# expectRedaction (default false): flip to true when running the unpack-error
# flavor against the SR-1-002 fix branch; the assertion inverts to demand that
# NO host path appears in the client-visible error.
#
# expectStripped (default false): flip to true when running the erofs-max-size
# flavor against the SR-1-001 fix branch; the label assertion inverts to
# demand that the image annotation does NOT reach the snapshot metadata.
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
  # Extra daemon PATH packages (e.g. e2fsprogs for the mkfs transform).
  extraPath ? [ ],
  # Invert the SR-1-002 assertion for fix-branch verification.
  expectRedaction ? false,
  # Invert the SR-1-001 assertion for fix-branch verification.
  expectStripped ? false,
  # microvm.nix warns: QEMU hangs if memory is exactly 2048 MiB
  mem ? 4096,
  vcpu ? 2,
  hostname ? "containerd-review",
}:
assert lib.assertMsg (sink == "baseline" || sink == "unpack-error" || sink == "erofs-max-size") "mkVm: unknown sink ${sink}";
assert lib.assertMsg (sink != "unpack-error" || craftedImage != null) "mkVm: unpack-error sink requires craftedImage";
assert lib.assertMsg (sink != "erofs-max-size" || craftedErofsImage != null) "mkVm: erofs-max-size sink requires craftedErofsImage";
let
  isBaseline = sink == "baseline";
  isUnpackError = sink == "unpack-error";
  isErofsMaxSize = sink == "erofs-max-size";

  # The config under test. baseline/unpack-error keep the documented defaults
  # (config-default snapshotter is overlayfs, debug off, metrics off) so the
  # assertions target exactly the default posture. erofs-max-size switches the
  # erofs snapshotter to block mode via default_size (> 0 enables it).
  containerdConfigText =
    if isErofsMaxSize then ''
      version = 2
      root = "/var/lib/containerd"
      state = "/run/containerd"

      [grpc]
        address = "/run/containerd/containerd.sock"

      # Block mode: any positive default_size turns it on (16 MiB here).
      [plugins."io.containerd.snapshotter.v1.erofs"]
        default_size = "16MiB"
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
      gnugrep
      containerdPackage
    ];
    text = ''
      set -u
      FAILURES=0
      ${waitSocket}

      echo "=== SR-1-002 unpack-error propagation (crafted image import) ==="
      # ctr images import unpacks by default; the layer contains a name-collision
      # pair (file where a directory is needed) the unpacker must reject with
      # ENOTDIR. What we measure is the ERROR STRING the client receives.
      # NB: writeShellApplication enables errexit; capture the failure without
      # aborting (|| RC=$? pattern).
      RC=0
      OUT=$(ctr images import ${lib.escapeShellArg craftedImage} 2>&1) || RC=$?
      echo "--- import output begin ---"
      echo "$OUT"
      echo "--- import output end ---"

      if [ $RC -ne 0 ]; then
        echo "CONTAINERD_VM_IMPORT_REJECTED_PASS: import failed as expected (rc=$RC)"
      else
        echo "CONTAINERD_VM_IMPORT_REJECTED_FAIL: import unexpectedly succeeded"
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

  # SR-1-001 (V-2): three observable halves, all daemon-side, all via ctr:
  #   1. IMPORT_UNPACKS: the annotated manifest imports/unpacks cleanly on
  #      the block-mode erofs snapshotter (the annotation alone is inert
  #      during extraction — the exposure is the LABEL it leaves behind).
  #   2. LABEL_FROM_IMAGE: `ctr snapshot label <chain>` (no args = Stat +
  #      print) shows the committed layer snapshot carries the image-authored
  #      containerd.io/snapshot/max-size label. Review HEAD: present (the
  #      finding). Fix branch (expectStripped): absent.
  #   3. The consumption chain, via the sanctioned label path: prepare an
  #      active snapshot (default boundary: X-containerd.mkfs.size=16MiB from
  #      config), label it (exactly what the inherited image label does on
  #      every unpack-time active snapshot), then `ctr snapshot mounts` —
  #      which calls the daemon's mount manager Activate — the mkfs transform
  #      (core/mount/manager/mkfs.go) truncates + mkfs.ext4's rwlayer.img at
  #      the labeled size. Unchanged by the fix: the sanctioned path must
  #      keep working.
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
          # node snapshot label — SR-1-001 confirmed.
          if echo "$LABELS" | grep -q "containerd.io/snapshot/max-size=999999999"; then
            echo "CONTAINERD_VM_LABEL_FROM_IMAGE_PASS: image annotation inherited into snapshot label (SR-1-001 confirmed)"
          else
            echo "CONTAINERD_VM_LABEL_FROM_IMAGE_FAIL: max-size label not found on committed snapshot"
            FAILURES=$((FAILURES+1))
          fi
        ''
      }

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

      # 3b. Set the label on the active snapshot — exactly what the inherited
      #     image label does automatically on the unpack's active snapshots
      #     — and materialize it through the daemon's mount manager.
      ctr snapshot --snapshotter erofs label vk1 containerd.io/snapshot/max-size=999999999 >/dev/null
      RC_ACT=0
      ctr snapshot --snapshotter erofs mounts /tmp/vk1-target vk1 > /tmp/vk1-activate.log 2>&1 || RC_ACT=$?
      echo "--- activate output (rc=$RC_ACT) begin ---"
      cat /tmp/vk1-activate.log
      echo "--- activate output end ---"

      # 3c. Ground truth: the mkfs transform truncated rwlayer.img to exactly
      #     the labeled size (sparse + lazy init, so little real disk use).
      IMG=$(find /var/lib/containerd/io.containerd.snapshotter.v1.erofs/snapshots -name rwlayer.img -print 2>/dev/null | head -1)
      if [ -n "''${IMG:-}" ]; then
        SZ=$(stat -c %s "$IMG")
        if [ "$SZ" = "999999999" ]; then
          echo "CONTAINERD_VM_MATERIALIZED_SIZE_PASS: rwlayer.img = $SZ bytes at the labeled size (mkfs transform ran)"
        else
          echo "CONTAINERD_VM_MATERIALIZED_SIZE_FAIL: rwlayer.img = ''${SZ:-?} bytes, expected 999999999"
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

  selfTest =
    if isBaseline then baselineSelfTest
    else if isUnpackError then unpackErrorSelfTest
    else if isErofsMaxSize then erofsMaxSizeSelfTest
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
        extraPath = lib.optionals isErofsMaxSize (with pkgs; [ e2fsprogs ]);
      };

      # erofs-max-size: the erofs mount handler (plugins/mount/erofs) mounts
      # lower blobs daemon-side; loop for rwlayer.img attachment.
      boot.kernelModules = lib.optionals isErofsMaxSize [ "loop" "erofs" ];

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
