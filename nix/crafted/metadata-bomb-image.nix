#
# nix/crafted/metadata-bomb-image.nix — T6.5 metadata-bomb fixture (fork-local).
#
# An OCI-layout tarball whose single manifest layer descriptor carries
#
#   annotations: {"containerd.io/snapshot/max-size": <annotationValue>}
#
# containerd.io/snapshot/* layer-descriptor annotations are inherited into
# snapshot labels on unpack (FilterInheritedLabels), so this is the image-
# reachable path into the metadata (bolt) store: an untrusted image can
# propose an arbitrarily large label. T6.5 records that every metadata
# store validates labels at 4096 B (key+value, pkg/labels/validate.go),
# so the import must be rejected with "greater than maximum size" —
# this fixture makes that assertable end-to-end (V-7).
#
# Instances (see nix/microvms/default.nix):
#   * oversized: value of 4100 chars, key 29 chars -> total 4129 > 4096 (vector)
#   * control:   value of 4000 chars, total 4029 <= 4096 (imports cleanly,
#     label lands on the committed layer snapshot — the same readback as V-2)
#
# The value is a run of 'a's, not a plausible byte size: a disclosure-of-
# behavior marker, inert on overlayfs (only erofs block-mode consumes it).
#
# OCI layout (not docker-archive) is deliberate: the docker-save importer
# rebuilds the manifest and would drop layer annotations; the OCI importer
# stores the manifest blob verbatim, preserving them.
#
# Deterministic: fixed tar entries, fixed mtimes, canonical JSON, no network.
#
{
  pkgs,
  lib,
  # Image name, set as the io.containerd.image.name index annotation.
  name,
  # Value for the containerd.io/snapshot/max-size layer-descriptor
  # annotation — the metadata-bomb payload.
  annotationValue,
}:
pkgs.runCommand "sr-v7-metadata-bomb-oci.tar" { }
  ''
    ${lib.getExe pkgs.python3} - <<'EOF'
    import hashlib, io, json, tarfile

    def sha(b: bytes) -> str:
        return hashlib.sha256(b).hexdigest()

    def canon(obj) -> bytes:
        return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()

    annotation_value = "a" * ${toString (builtins.stringLength annotationValue)}
    name = ${builtins.toJSON name}
    payload = b"SR-V7 metadata-bomb label marker\n"

    # --- layer tar: one regular marker file ---
    layer_buf = io.BytesIO()
    with tarfile.open(fileobj=layer_buf, mode="w", format=tarfile.GNU_FORMAT) as tf:
        info = tarfile.TarInfo("SR_V7_POC")
        info.size = len(payload)
        info.mtime = 0
        info.mode = 0o644
        info.type = tarfile.REGTYPE
        tf.addfile(info, io.BytesIO(payload))
    layer = layer_buf.getvalue()
    layer_d = sha(layer)  # uncompressed: diff_id == digest

    # --- image config ---
    config = {
        "architecture": "amd64",
        "os": "linux",
        "config": {},
        "rootfs": {"type": "layers", "diff_ids": ["sha256:" + layer_d]},
        "history": [{"created_by": "sr-v7 metadata-bomb fixture"}],
    }
    config_b = canon(config)
    config_d = sha(config_b)

    # --- manifest: the layer descriptor carries the oversized annotation ---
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
                "annotations": {"containerd.io/snapshot/max-size": annotation_value},
            }
        ],
    }
    manifest_b = canon(manifest)
    manifest_d = sha(manifest_b)

    # --- OCI layout tarball ---
    index = {
        "schemaVersion": 2,
        "mediaType": "application/vnd.oci.image.index.v1+json",
        "manifests": [
            {
                "mediaType": "application/vnd.oci.image.manifest.v1+json",
                "digest": "sha256:" + manifest_d,
                "size": len(manifest_b),
                "platform": {"architecture": "amd64", "os": "linux"},
                "annotations": {"io.containerd.image.name": name},
            }
        ],
    }

    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w", format=tarfile.GNU_FORMAT) as tf:
        def add_bytes(path: str, data: bytes):
            info = tarfile.TarInfo(path)
            info.size = len(data)
            info.mtime = 0
            info.mode = 0o644
            info.uid = 0
            info.gid = 0
            info.uname = ""
            info.gname = ""
            tf.addfile(info, io.BytesIO(data))

        def add_dir(path: str):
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
    print("annotation value length:", len(annotation_value))
    EOF
    install -m 0644 image.tar $out
  ''
