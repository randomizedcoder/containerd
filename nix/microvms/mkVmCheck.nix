#
# nix/microvms/mkVmCheck.nix — host-side runner for a microvm flavor.
#
# Simplified from xtcp2's mkVmCheck (single console device instead of the
# TCP serial/virtcon pair). Three products from one definition:
#
#   app    test-<name>-vm: boots the guest, captures the serial console to
#          an evidence directory, greps the sentinels, prints a summary.
#          Exit 0 pass, 1 fail. Evidence under
#          ${XDG_CACHE_HOME:-~/.cache}/containerd-review/<name>/<timestamp>.
#   check  derivation running the same under a timeout with KVM
#          (requiredSystemFeatures), for nix flake check - gated off by
#          default (VM boots are slow); wired in when wanted.
#
# The guest self-test powers the VM off when done, so the runner's job is:
# run under `timeout`, save the log, scrape sentinels, report.
#
{
  pkgs,
  lib,
}:
{
  # Flavor name (used in runner/app names and the evidence path).
  name,
  # The microvm declaredRunner script (mkVm.nix output).
  vm,
  # Each of these strings must appear in the serial log on a pass.
  sentinels,
  # Regex; any matching line fails the run (checked before sentinels).
  # null disables the check entirely.
  failPattern ? null,
  # Hard wall-clock cap for the whole guest run.
  timeout ? "8m",
  # QEMU acceleration: kvm, tcg, or auto (kvm then tcg).
  accel ? "kvm",
}:
let
  accelOpts = {
    auto = "-machine accel=kvm:tcg";
    kvm = "-machine accel=kvm";
    tcg = "-machine accel=tcg";
  }."${accel}";
  runner = pkgs.writeShellApplication {
    name = "vm-run-${name}";
    runtimeInputs = with pkgs; [
      coreutils
      gnugrep
      gnused
    ];
    text = ''
      usage() {
        echo "usage: vm-run-${name} EVIDENCE_DIR" >&2
        exit 2
      }
      [ "$#" -eq 1 ] || usage
      evidence=$1
      mkdir -p "$evidence"
      evidence=$(cd "$evidence" && pwd)

      work=$(mktemp -d "''${XDG_RUNTIME_DIR:-''${TMPDIR:-/tmp}}/containerd-vm.XXXXXX")
      trap 'rm -rf -- "$work"' EXIT

      case "''${QEMU_ACCEL:-kvm}" in
        auto) export QEMU_OPTS="-machine accel=kvm:tcg" ;;
        kvm)  export QEMU_OPTS="-machine accel=kvm" ;;
        tcg)  export QEMU_OPTS="-machine accel=tcg" ;;
        *) echo "vm-run-${name}: QEMU_ACCEL must be auto, kvm or tcg" >&2; exit 2 ;;
      esac

      echo "==> launching microvm (${name}); serial log -> $evidence/serial.log"
      # The declaredRunner boots qemu with the guest console on stdio.
      ( cd "$work" && timeout --signal=TERM --kill-after=30s ${timeout} ${lib.escapeShellArg vm}/bin/microvm-run ) \
        > "$evidence/serial.log" 2>&1
      rc=$?

      echo "==> guest exited rc=$rc (124 = timeout, still judged by sentinels below)"

      fail=0
      ${lib.optionalString (failPattern != null) ''
        if grep -Eq '${failPattern}' "$evidence/serial.log"; then
          echo "FAIL: failPattern matched:"
          grep -E '${failPattern}' "$evidence/serial.log" | head -5
          fail=1
        fi
      ''}
      ${lib.concatMapStrings (s: ''
        if grep -qF '${s}' "$evidence/serial.log"; then
          echo "PASS sentinel: ${s}"
        else
          echo "FAIL sentinel missing: ${s}"
          fail=1
        fi
      '') sentinels}
      if grep -qF 'OVERALL: PASS' "$evidence/serial.log"; then
        echo "PASS sentinel: OVERALL: PASS"
      else
        echo "FAIL sentinel missing: OVERALL: PASS"
        fail=1
      fi

      if [ "$fail" -ne 0 ]; then
        echo "==> last 40 lines of serial.log:"
        tail -n 40 "$evidence/serial.log" || true
        echo "OVERALL VERDICT: FAIL"
        exit 1
      fi
      echo "OVERALL VERDICT: PASS"
      exit 0
    '';
  };
in
{
  # nix run .#test-<name>-vm
  app = {
    type = "app";
    program = lib.getExe runner;
  };

  inherit runner;

  # Derivation form (off by default; wire into checks when a flavor is
  # stable enough to gate on).
  check = pkgs.runCommand "vm-check-${name}"
    {
      requiredSystemFeatures = [ "kvm" ];
      nativeBuildInputs = [ runner ];
    }
    ''
      mkdir -p "$out"
      vm-run-${name} "$out" || {
        echo "vm-check-${name} FAILED; see $out/serial.log" >&2
        exit 1
      }
    '';
}
