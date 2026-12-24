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
#                 with the default config (native snapshotter, no debug, no
#                 metrics) and asserts the modes the code review recorded:
#                   root dir 0700, state dir 0711, grpc socket 0660 root:root,
#                   no debug socket, no metrics listener, ctr roundtrip.
#   unpack-error  V-3: SR-1-002. Imports the crafted path-escape image and
#                 captures the pull-side error; asserts the host-internal
#                 snapshot path is disclosed to the client on the unpatched
#                 tree (confirmation) — see expectRedaction below.
#
# expectRedaction (default false): flip to true when running this flavor
# against the SR-1-002 fix branch; the assertion inverts to demand that NO
# host path appears in the client-visible error.
#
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
  # Invert the SR-1-002 assertion for fix-branch verification.
  expectRedaction ? false,
  # microvm.nix warns: QEMU hangs if memory is exactly 2048 MiB
  mem ? 4096,
  vcpu ? 2,
  hostname ? "containerd-review",
}:
assert lib.assertMsg (sink == "baseline" || sink == "unpack-error") "mkVm: unknown sink ${sink}";
assert lib.assertMsg (sink != "unpack-error" || craftedImage != null) "mkVm: unpack-error sink requires craftedImage";
let
  isBaseline = sink == "baseline";
  isUnpackError = sink == "unpack-error";

  # The config under test. Kept minimal and identical to the documented
  # defaults for everything the baseline asserts: the default snapshotter
  # (overlayfs), debug off, metrics off, sockets at their default paths.
  containerdConfig = pkgs.writeText "containerd-config.toml" ''
    version = 2
    root = "/var/lib/containerd"
    state = "/run/containerd"

    [grpc]
      address = "/run/containerd/containerd.sock"
  '';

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

  selfTest =
    if isBaseline then baselineSelfTest
    else if isUnpackError then unpackErrorSelfTest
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
        configText = builtins.readFile containerdConfig;
      };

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
