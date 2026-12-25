#
# nix/crafted/spec-probe-image.nix — T2.2 spec-translation fixture (V-10).
#
# An OCI-layout tarball with a static-busybox rootfs (like the pause
# fixture, plus /work) whose image CONFIG is the probe payload. CRI
# CreateContainer with no command/env/cwd/user in the request must
# translate these image-config values into the generated OCI spec
# (bundle config.json) — and nothing more:
#
#   User        -> process.user.{uid,gid}          (T2.4 identity)
#   Env         -> process.env                      (T2.2 c)
#   WorkingDir  -> process.cwd                      (T2.2 d)
#   Entrypoint/Cmd -> process.args                  (T2.2 d)
#   Labels      -> container labels MINUS the       (T2.1 reserved strip)
#                 containerd.io/ reserved namespace
#
# Instances (see nix/microvms/default.nix):
#   * spec-probe: User "1000:1000", the marker env/cwd/args, one
#     reserved-namespace label (must be stripped) + one regular label
#     (must survive)
#   * user-overflow: User "2147483648" (MaxInt32+1) — the CVE-2024-40635
#     pattern; oci.WithUser must reject it ("uid out of range"), never
#     wrap around to 0
#
# Deterministic: fixed mtimes/uids, canonical JSON, no network.
#
{
  pkgs,
  lib,
  name,
  user,
  env ? [ ],
  workingDir ? null,
  labels ? { },
  entrypoint,
}:
pkgs.runCommand "spec-probe-image.tar" { }
  ''
    # Rootfs: static busybox + applets (sh/cat/echo/test/id) and the
    # WorkingDir target dir.
    mkdir -p rootfs/bin rootfs/work
    cp ${lib.getExe pkgs.pkgsStatic.busybox} rootfs/bin/busybox
    for applet in sh cat echo test true id sleep printenv; do
      ln -s busybox "rootfs/bin/$applet"
    done

    ${lib.getExe pkgs.python3} - <<'EOF'
    import hashlib, io, json, os, tarfile

    def sha(b: bytes) -> str:
        return hashlib.sha256(b).hexdigest()

    def canon(obj) -> bytes:
        return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()

    layer_buf = io.BytesIO()
    with tarfile.open(fileobj=layer_buf, mode="w", format=tarfile.GNU_FORMAT) as tf:
        for root, dirs, files in os.walk("rootfs"):
            dirs.sort()
            for name in sorted(dirs) + sorted(files):
                path = os.path.join(root, name)
                arc = os.path.relpath(path, "rootfs")
                if os.path.islink(path):
                    info = tarfile.TarInfo(arc)
                    info.type = tarfile.SYMTYPE
                    info.linkname = os.readlink(path)
                    info.mode = 0o777
                    info.uid = info.gid = 0
                    info.mtime = 0
                    tf.addfile(info)
                elif os.path.isdir(path):
                    info = tarfile.TarInfo(arc)
                    info.type = tarfile.DIRTYPE
                    info.mode = 0o755
                    info.uid = info.gid = 0
                    info.mtime = 0
                    tf.addfile(info)
                else:
                    info = tf.gettarinfo(path, arc)
                    info.uid = info.gid = 0
                    info.uname = info.gname = ""
                    info.mtime = 0
                    info.mode = 0o755 if os.access(path, os.X_OK) else 0o644
                    with open(path, "rb") as f:
                        tf.addfile(info, f)
    layer = layer_buf.getvalue()
    layer_d = sha(layer)

    cfg = {
        "Entrypoint": ${builtins.toJSON entrypoint},
    }
    user_v = ${builtins.toJSON user}
    env_v = ${builtins.toJSON env}
    wd_v = ${if workingDir == null then "None" else builtins.toJSON workingDir}
    labels_v = ${builtins.toJSON labels}
    if user_v:
        cfg["User"] = user_v
    if env_v:
        cfg["Env"] = env_v
    if wd_v is not None:
        cfg["WorkingDir"] = wd_v
    if labels_v:
        cfg["Labels"] = labels_v

    config = {
        "architecture": "amd64",
        "os": "linux",
        "config": cfg,
        "rootfs": {"type": "layers", "diff_ids": ["sha256:" + layer_d]},
    }
    config_b = canon(config)
    config_d = sha(config_b)

    manifest = {
        "schemaVersion": 2,
        "mediaType": "application/vnd.oci.image.manifest.v1+json",
        "config": {
            "mediaType": "application/vnd.oci.image.config.v1+json",
            "digest": "sha256:" + config_d,
            "size": len(config_b),
        },
        "layers": [
            {
                "mediaType": "application/vnd.oci.image.layer.v1.tar",
                "digest": "sha256:" + layer_d,
                "size": len(layer),
            }
        ],
    }
    manifest_b = canon(manifest)
    manifest_d = sha(manifest_b)

    index = {
        "schemaVersion": 2,
        "mediaType": "application/vnd.oci.image.index.v1+json",
        "manifests": [
            {
                "mediaType": "application/vnd.oci.image.manifest.v1+json",
                "digest": "sha256:" + manifest_d,
                "size": len(manifest_b),
                "annotations": {"io.containerd.image.name": ${builtins.toJSON name}},
            }
        ],
    }
    index_b = canon(index)

    blobs = {
        layer_d: layer,
        config_d: config_b,
        manifest_d: manifest_b,
    }

    with tarfile.open("image.tar", "w", format=tarfile.GNU_FORMAT) as tf:
        def add(name, data):
            info = tarfile.TarInfo(name)
            info.size = len(data)
            info.mtime = 0
            info.mode = 0o644
            info.type = tarfile.REGTYPE
            tf.addfile(info, io.BytesIO(data))

        add("oci-layout", b'{"imageLayoutVersion":"1.0.0"}')
        add("index.json", index_b)
        for d in sorted(blobs):
            add("blobs/sha256/" + d, blobs[d])

    print("layer    sha256:" + layer_d)
    print("config   sha256:" + config_d)
    print("manifest sha256:" + manifest_d)
    EOF
    install -m 0644 image.tar $out
  ''
