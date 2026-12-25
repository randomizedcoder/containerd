#
# nix/crafted/pull-escape-image.nix — T1 pull/extraction escape suite (V-8).
#
# An OCI-layout tarball whose single layer carries the classic breakout
# patterns from pkg/archive's TestBreakouts, so the recorded defenses are
# assertable end-to-end through `ctr images import` on a live daemon:
#
#   control/                       normal extraction (positive control)
#   escape-target/                 in-root dir used by the symlink cases
#   escape-link -> /escape-target  absolute symlink target (CVE-2025-47290
#                                  pattern: write THROUGH an escaping link;
#                                  fs.RootPath resolves the target in-root)
#   escape-link/marker-v8-symlink  the through-symlink write
#   var/lib/containerd/            in-root dirs so the state-dir-named
#                                  target's parents exist
#   state-link -> /var/lib/containerd
#                                  absolute symlink naming the daemon state
#                                  dir (the juicy host destination)
#   state-link/marker-v8-state     write through it -> must land in-root
#   ../marker-v8-parentdir         dot-dot in the entry NAME (RootPath
#                                  collapses it in-root: sanitization, not
#                                  rejection — recorded T1 observation)
#   /marker-v8-abs                 absolute entry NAME (-> in-root)
#   deep/a/.../f/marker-v8-deep    deep-but-legal nesting (positive control)
#
# Expected on the fixed tree (T1.1/T1.2 records): the import succeeds,
# every marker lands INSIDE the extracted layer snapshot at the in-root
# resolution, and no marker appears at the host destinations the entries
# name (guest /, /var, /var/lib/containerd). A regression (2.1.0-style
# applyNaive reordering or RootPath escape) writes the markers OUTSIDE
# the root and fails the host-sentinel checks.
#
# Deterministic: fixed entries, mtimes, modes, canonical JSON, no network.
# Disclosure-of-behavior markers only (distinctive names, no payload).
#
{
  pkgs,
  lib,
  name ? "docker.io/library/sr-v8-pull-escape:latest",
}:
pkgs.runCommand "sr-v8-pull-escape-oci.tar" { }
  ''
    ${lib.getExe pkgs.python3} - <<'EOF'
    import hashlib, io, json, tarfile

    def sha(b: bytes) -> str:
        return hashlib.sha256(b).hexdigest()

    def canon(obj) -> bytes:
        return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()

    def entry(tf, name, kind, content=b"", link="", mode=0o644):
        info = tarfile.TarInfo(name)
        info.mtime = 0
        info.mode = 0o755 if kind == tarfile.DIRTYPE else mode
        info.type = kind
        info.uid = 0
        info.gid = 0
        info.uname = ""
        info.gname = ""
        if kind == tarfile.REGTYPE:
            info.size = len(content)
            tf.addfile(info, io.BytesIO(content))
        else:
            info.linkname = link
            tf.addfile(info)

    markers = {
        "ok": b"v8 normal extraction marker\n",
        "symlink": b"v8 through-escaping-symlink marker\n",
        "state": b"v8 through-state-dir-symlink marker\n",
        "parentdir": b"v8 parent-dir marker\n",
        "abs": b"v8 absolute-name marker\n",
        "deep": b"v8 deep-path marker\n",
    }

    layer_buf = io.BytesIO()
    with tarfile.open(fileobj=layer_buf, mode="w", format=tarfile.GNU_FORMAT) as tf:
        entry(tf, "control", tarfile.DIRTYPE)
        entry(tf, "control/marker-v8-ok", tarfile.REGTYPE, markers["ok"])
        # symlink case: write through a link with an absolute target
        entry(tf, "escape-target", tarfile.DIRTYPE)
        entry(tf, "escape-link", tarfile.SYMTYPE, link="/escape-target")
        entry(tf, "escape-link/marker-v8-symlink", tarfile.REGTYPE, markers["symlink"])
        # symlink case 2: the target NAMES the daemon state dir
        for d in ("var", "var/lib", "var/lib/containerd"):
            entry(tf, d, tarfile.DIRTYPE)
        entry(tf, "state-link", tarfile.SYMTYPE, link="/var/lib/containerd")
        entry(tf, "state-link/marker-v8-state", tarfile.REGTYPE, markers["state"])
        # dot-dot in the entry name: sanitized in-root, not rejected
        # (6 x .. from the extraction root /var/lib/containerd/tmpmounts/
        # containerd-mountXXX = guest /, the unsanitized destination)
        entry(tf, "../../../../../../marker-v8-parentdir", tarfile.REGTYPE, markers["parentdir"])
        # absolute entry name
        entry(tf, "/marker-v8-abs", tarfile.REGTYPE, markers["abs"])
        # deep-but-legal nesting
        for d in ("deep", "deep/a", "deep/a/b", "deep/a/b/c", "deep/a/b/c/d", "deep/a/b/c/d/e", "deep/a/b/c/d/e/f"):
            entry(tf, d, tarfile.DIRTYPE)
        entry(tf, "deep/a/b/c/d/e/f/marker-v8-deep", tarfile.REGTYPE, markers["deep"])

    layer = layer_buf.getvalue()
    layer_d = sha(layer)  # uncompressed: diff_id == digest

    config = {
        "architecture": "amd64",
        "os": "linux",
        "config": {},
        "rootfs": {"type": "layers", "diff_ids": ["sha256:" + layer_d]},
        "history": [{"created_by": "sr-v8 pull-escape fixture"}],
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
                "platform": {"architecture": "amd64", "os": "linux"},
                "annotations": {"io.containerd.image.name": ${builtins.toJSON name}},
            }
        ],
    }

    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w", format=tarfile.GNU_FORMAT) as tf:
        def add_bytes(path, data):
            info = tarfile.TarInfo(path)
            info.size = len(data)
            info.mtime = 0
            info.mode = 0o644
            info.uid = 0
            info.gid = 0
            info.uname = ""
            info.gname = ""
            tf.addfile(info, io.BytesIO(data))

        def add_dir(path):
            info = tarfile.TarInfo(path)
            info.type = tarfile.DIRTYPE
            info.mtime = 0
            info.mode = 0o755
            info.uid = 0
            info.gid = 0
            info.uname = ""
            info.gname = ""
            tf.addfile(info)

        add_dir(".")
        add_dir("blobs")
        add_dir("blobs/sha256")
        add_bytes("oci-layout", canon({"imageLayoutVersion": "1.0.0"}))
        add_bytes("index.json", canon(index))
        add_bytes("blobs/sha256/" + layer_d, layer)
        add_bytes("blobs/sha256/" + config_d, config_b)
        add_bytes("blobs/sha256/" + manifest_d, manifest_b)

    import pathlib
    pathlib.Path("image.tar").write_bytes(out.getvalue())
    print("layer    sha256:" + layer_d)
    print("config   sha256:" + config_d)
    print("manifest sha256:" + manifest_d)
    EOF
    install -m 0644 image.tar $out
  ''
