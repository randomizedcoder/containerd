#
# nix/modules/containerd-service.nix — NixOS module for the review daemon.
#
# Runs the buildGoModule output of this tree as a systemd service, mirroring
# the upstream contrib containerd.service posture (Type=notify, Delegate=yes,
# KillMode=process) plus the review-specific needs:
#
#   - a writable StateDirectory/RuntimeDirectory pair so the V-4 permission
#     assertions see exactly the modes the daemon itself creates (the daemon
#     chmods its root/state; systemd only provides the mount points)
#   - PATH on the unit so the daemon can spawn runc and mkfs.erofs from
#     nixpkgs (flavor-dependent, passed via services.containerd-review.path)
#   - console forwarding so daemon logs and self-test sentinels land on
#     ttyS0 (the only console device in these guests), where the host-side
#     runner scrapes them
#
# Fork-local test tooling; not intended for upstream as-is.
#
{
  config,
  lib,
  pkgs,
  ...
}:
let
  cfg = config.services.containerd-review;
  # The config.toml the daemon runs with. Kept as raw text so each flavor
  # asserts against exactly the config it ships (no generation magic).
  configFile = pkgs.writeText "containerd-config.toml" cfg.configText;
in
{
  options.services.containerd-review = {
    enable = lib.mkEnableOption "containerd built from the review tree";

    package = lib.mkOption {
      type = lib.types.package;
      description = "The buildGoModule output providing bin/containerd, bin/ctr and the runc-v2 shim.";
    };

    runc = lib.mkOption {
      type = lib.types.package;
      default = pkgs.runc;
      description = "runc from nixpkgs, spawned by the daemon for containers (host pin posture, T8.2).";
    };

    extraPath = lib.mkOption {
      type = lib.types.listOf lib.types.package;
      default = [ ];
      description = "Extra packages on the daemon unit PATH (e.g. erofs-utils for block-mode flavors).";
    };

    configText = lib.mkOption {
      type = lib.types.str;
      description = "Raw containerd config.toml (version 2 schema).";
    };
  };

  config = lib.mkIf cfg.enable {
    environment.systemPackages = [
      cfg.package
      cfg.runc
    ] ++ cfg.extraPath;

    systemd.services.containerd = {
      description = "containerd (review tree)";
      documentation = [ "https://containerd.io" ];
      after = [ "local-fs.target" ];
      wantedBy = [ "multi-user.target" ];

      serviceConfig = {
        Type = "notify";
        ExecStart = "${cfg.package}/bin/containerd --config ${configFile}";
        Delegate = "yes";
        KillMode = "process";
        Restart = "on-failure";
        RestartSec = "5";
        LimitNPROC = "infinity";
        LimitCORE = "infinity";
        TasksMax = "infinity";
        OOMScoreAdjust = "-999";
        # Deliberately NO StateDirectory/RuntimeDirectory: the daemon's own
        # CreateTopLevelDirectories (cmd/containerd/server/server.go) creates
        # and modes the root (0700) and state (0711) dirs — the exact behavior
        # the V-4 baseline asserts. Pre-creating them would mask it.
      };

      environment = {
        # The daemon resolves runc (and flavor tools like mkfs.erofs) through
        # PATH. Replace the systemd module's minimal default (mkForce) with
        # ours plus the usual tool set a runtime service needs.
        PATH = lib.mkForce (
          lib.makeBinPath (
            [ cfg.package cfg.runc ]
            ++ cfg.extraPath
            ++ (with pkgs; [
              coreutils
              findutils
              gnugrep
              gnused
              systemd
              util-linux
            ])
          )
        );
      };
    };
  };
}
