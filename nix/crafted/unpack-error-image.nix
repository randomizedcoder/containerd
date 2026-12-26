#
# nix/crafted/unpack-error-image.nix — SR-1-002 test fixture (fork-local).
#
# A docker-archive or OCI-layout tarball whose single layer contains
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
# The OCI form is served by the loopback registry for the CRI PullImage check.
# Deterministic: fixed tar entries, fixed mtimes, no network, no compression.
#
{
  pkgs,
  lib,
  format ? "docker",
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
if format == "oci" then
  pkgs.runCommand "sr-1-002-unpack-error-oci-image.tar"
    {
      inherit layerTar diffId;
    }
    ''
      ${lib.getExe pkgs.python3} - <<'EOF'
      import hashlib, io, json, os, tarfile

      def canon(value):
          return json.dumps(value, sort_keys=True, separators=(",", ":")).encode()

      def digest(value):
          return "sha256:" + hashlib.sha256(value).hexdigest()

      with open(os.environ["layerTar"], "rb") as source:
          layer = source.read()
      config = canon({
          "architecture": "amd64",
          "os": "linux",
          "config": {},
          "rootfs": {"type": "layers", "diff_ids": ["sha256:" + os.environ["diffId"]]},
      })
      manifest = canon({
          "schemaVersion": 2,
          "mediaType": "application/vnd.oci.image.manifest.v1+json",
          "config": {
              "mediaType": "application/vnd.oci.image.config.v1+json",
              "digest": digest(config),
              "size": len(config),
          },
          "layers": [{
              "mediaType": "application/vnd.oci.image.layer.v1.tar",
              "digest": digest(layer),
              "size": len(layer),
          }],
      })
      index = canon({
          "schemaVersion": 2,
          "mediaType": "application/vnd.oci.image.index.v1+json",
          "manifests": [{
              "mediaType": "application/vnd.oci.image.manifest.v1+json",
              "digest": digest(manifest),
              "size": len(manifest),
          }],
      })
      blobs = {digest(layer): layer, digest(config): config, digest(manifest): manifest}

      with tarfile.open("image.tar", "w", format=tarfile.GNU_FORMAT) as archive:
          def add(name, data):
              info = tarfile.TarInfo(name)
              info.size = len(data)
              info.mtime = 0
              info.mode = 0o644
              archive.addfile(info, io.BytesIO(data))

          add("oci-layout", b'{"imageLayoutVersion":"1.0.0"}')
          add("index.json", index)
          for name in sorted(blobs):
              add("blobs/sha256/" + name.split(":", 1)[1], blobs[name])
      EOF
      install -m 0644 image.tar $out
    ''
else if format == "docker" then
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
else
  throw "unpack-error-image: unsupported format ${format}"
