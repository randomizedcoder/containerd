#
# nix/crafted/unpack-error-image.nix — SR-1-002 test fixture (fork-local).
#
# A docker-archive (docker save format) tarball whose single layer contains
# a name-collision pair: a regular file `SR_1_002_POC` followed by a regular
# file `SR_1_002_POC/child`. The second entry forces a directory where a
# file already exists, so mkparent (pkg/archive/tar.go) fails with
# ENOTDIR carrying the FULL HOST PATH, and the unpacker's topHalf wraps it
# as `failed to extract layer (...) to /var/lib/containerd/... as ...` —
# the host-layout disclosure that is SR-1-002.
#
# (An earlier draft used a `../../../../`-escape name; that does NOT error:
# fs.RootPath lexically collapses dot-dots against "/", so the entry is
# silently placed inside the snapshot root. Worth knowing; not the PoC.)
#
# This is a disclosure-of-layout demonstration fixture, not a weaponizable
# artifact: the entries are empty, the marker name is fixed, and the daemon
# under test is our own build in a disposable microvm (plan section 9.3/D4).
#
# Deterministic: fixed tar entries, fixed mtimes, no network, no compression.
#
{
  pkgs,
  lib,
}:
let
  # Layer tar: the collision pair.
  layerTar = pkgs.runCommand "sr-1-002-layer.tar" { } ''
    ${lib.getExe pkgs.python3} - <<'EOF'
    import io, tarfile

    def reg(name):
        info = tarfile.TarInfo(name)
        info.size = 0
        info.mtime = 0
        info.mode = 0o644
        info.type = tarfile.REGTYPE
        return info

    with tarfile.open("layer.tar", "w", format=tarfile.GNU_FORMAT) as tf:
        tf.addfile(reg("SR_1_002_POC"), io.BytesIO(b""))
        tf.addfile(reg("SR_1_002_POC/child"), io.BytesIO(b""))
    EOF
    install -m 0644 layer.tar $out
  '';

  # diff_id = sha256 of the uncompressed layer tar; the image config
  # references it, so the fixture is internally consistent and the daemon
  # gets as far as the (deliberately failing) extraction.
  diffId = builtins.hashFile "sha256" layerTar;
in
pkgs.runCommand "sr-1-002-unpack-error-image.tar"
  {
    inherit layerTar;
    inherit diffId;
  }
  ''
    ${lib.getExe pkgs.python3} - <<'EOF'
    import io, json, os, tarfile

    layer_path = os.environ["layerTar"]
    diff_id = os.environ["diffId"]

    config = {
        "architecture": "amd64",
        "os": "linux",
        "config": {},
        "rootfs": {"type": "layers", "diff_ids": ["sha256:" + diff_id]},
    }
    config_bytes = json.dumps(config, sort_keys=True).encode()

    manifest = [
        {
            "Config": "config.json",
            "RepoTags": ["localhost/sr-1-002/unpack-error:latest"],
            "Layers": ["layer.tar"],
        }
    ]

    with tarfile.open("image.tar", "w", format=tarfile.GNU_FORMAT) as tf:
        def add(name, data):
            info = tarfile.TarInfo(name)
            info.size = len(data)
            info.mtime = 0
            info.mode = 0o644
            tf.addfile(info, io.BytesIO(data))

        add("config.json", config_bytes)
        add("manifest.json", json.dumps(manifest, sort_keys=True).encode())
        tf.add(layer_path, arcname="layer.tar")
    EOF
    install -m 0644 image.tar $out
  ''
