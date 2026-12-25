#
# nix/crafted/pause-image.nix — CRI-flavor fixture (fork-local).
#
# An OCI-layout tarball named `registry.k8s.io/pause:3.10.2` — the
# containerd default pinned sandbox image — whose single layer is a
# STATIC busybox rootfs and whose config runs the classic pause loop
# (podsandbox builds the sandbox process from the image entrypoint:
# sandbox_run_linux.go errors when both Entrypoint and Cmd are empty).
#
# The CRI flavors import it into the k8s.io namespace; the CRI image
# service's event monitor then adds it to its store, so
# ensurePauseImageExists() -> LocalResolve() hits and the daemon never
# attempts a pull (the guest has no network).
#
# Deterministic: fixed mtimes/uids, canonical JSON, no network. This is
# a probe tool for the review VMs, not a mimic of the upstream pause
# binary.
#
{
  pkgs,
  lib,
}:
pkgs.runCommand "cri-pause-image.tar" { }
  ''
    # Rootfs: /bin/busybox (static) plus relative applet symlinks. The
    # applet set covers the V-6 probes (sh/cat/echo/test) and leaves room
    # for later flavors (ps/awk/grep/netstat).
    mkdir -p rootfs/bin
    cp ${lib.getExe pkgs.pkgsStatic.busybox} rootfs/bin/busybox
    for applet in sh cat echo test true ls ps awk grep sleep uname id netstat; do
      ln -s busybox "rootfs/bin/$applet"
    done

    ${lib.getExe pkgs.python3} - <<'EOF'
    import hashlib, io, json, os, tarfile

    def sha(b: bytes) -> str:
        return hashlib.sha256(b).hexdigest()

    def canon(obj) -> bytes:
        return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()

    # --- layer tar: the rootfs/ tree, walked deterministically ---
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
                    if os.access(path, os.X_OK):
                        info.mode = 0o755
                    else:
                        info.mode = 0o644
                    with open(path, "rb") as f:
                        tf.addfile(info, f)
    layer = layer_buf.getvalue()
    layer_d = sha(layer)

    # --- image config: the pause loop the sandbox runs as PID 1 ---
    config = {
        "architecture": "amd64",
        "os": "linux",
        "config": {
            "Entrypoint": [
                "/bin/sh",
                "-c",
                "trap 'exit 0' TERM; while :; do sleep 1; done",
            ],
        },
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

    # The name the CRI pinned_images entry (and thus ensurePauseImageExists)
    # resolves: the containerd default sandbox image.
    index = {
        "schemaVersion": 2,
        "mediaType": "application/vnd.oci.image.index.v1+json",
        "manifests": [
            {
                "mediaType": "application/vnd.oci.image.manifest.v1+json",
                "digest": "sha256:" + manifest_d,
                "size": len(manifest_b),
                "annotations": {
                    "io.containerd.image.name": "registry.k8s.io/pause:3.10.2"
                },
            }
        ],
    }
    index_b = canon(index)

    layout = b'{"imageLayoutVersion":"1.0.0"}'

    blobs = {
        layer_d: layer,
        config_d: config_b,
        manifest_d: manifest_b,
    }

    with tarfile.open("image.tar", "w", format=tarfile.GNU_FORMAT) as tf:
        def add(name: str, data: bytes):
            info = tarfile.TarInfo(name)
            info.size = len(data)
            info.mtime = 0
            info.mode = 0o644
            info.type = tarfile.REGTYPE
            tf.addfile(info, io.BytesIO(data))

        add("oci-layout", layout)
        add("index.json", index_b)
        for d in sorted(blobs):
            add("blobs/sha256/" + d, blobs[d])

    print("layer   sha256:" + layer_d)
    print("config  sha256:" + config_d)
    print("manifest sha256:" + manifest_d)
    EOF
    install -m 0644 image.tar $out
  ''
