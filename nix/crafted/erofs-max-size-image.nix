#
# nix/crafted/erofs-max-size-image.nix — SR-1-001 test fixture (fork-local).
#
# An OCI-layout tarball whose single manifest layer descriptor carries
#
#   annotations: {"containerd.io/snapshot/max-size": "999999999"}
#
# The annotation is the SR-1-001 vector: FilterInheritedLabels keeps
# containerd.io/snapshot/* layer-descriptor annotations, so on the unpatched
# tree layerSnapshotLabels() hands it into the erofs snapshotter's Prepare,
# where it lands on the committed layer snapshot as a label — and from there
# into writableSize() -> "X-containerd.mkfs.size" for any label-bearing
# active snapshot (block mode).
#
# The layer itself is a harmless marker file, so the import/unpack succeeds
# either way: what differs between the review HEAD and the fix branch is the
# LABEL on the committed snapshot, not the extraction.
#
# OCI layout (not docker-archive) is deliberate: the docker-save importer
# rebuilds the manifest and would drop layer annotations; the OCI importer
# stores the manifest blob verbatim, preserving them.
#
# Deterministic: fixed tar entries, fixed mtimes, canonical JSON, no network.
# A disclosure-of-behavior marker, not a weaponizable artifact (the chosen
# size is inert in-tree during unpack; the value is deliberately absurd).
#
{
  pkgs,
  lib,
}:
pkgs.runCommand "sr-1-001-erofs-max-size-oci.tar" { }
  ''
    ${lib.getExe pkgs.python3} - <<'EOF'
    import hashlib, io, json, tarfile

    def sha(b: bytes) -> str:
        return hashlib.sha256(b).hexdigest()

    def canon(obj) -> bytes:
        return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()

    payload = b"SR-1-001 erofs block-mode max-size label marker\n"

    # --- layer tar: one regular marker file ---
    layer_buf = io.BytesIO()
    with tarfile.open(fileobj=layer_buf, mode="w", format=tarfile.GNU_FORMAT) as tf:
        info = tarfile.TarInfo("SR_1_001_POC")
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
    }
    config_b = canon(config)
    config_d = sha(config_b)

    # --- manifest: the SR-1-001 vector is here, on the layer descriptor ---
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
                "annotations": {
                    "containerd.io/snapshot/max-size": "999999999",
                },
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
                "annotations": {
                    "io.containerd.image.name": "docker.io/library/sr-1-001:latest"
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
