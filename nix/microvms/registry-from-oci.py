# Copyright The containerd Authors.
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

"""Serve one OCI-layout tarball as a loopback registry for VM tests."""

import http.server
import hashlib
import json
import sys
import tarfile

with tarfile.open(sys.argv[1]) as archive:
    index = json.load(archive.extractfile("index.json"))
    manifest_digest = index["manifests"][0]["digest"]
    blobs = {
        "sha256:" + member.name.rsplit("/", 1)[-1]: archive.extractfile(member).read()
        for member in archive.getmembers()
        if member.name.startswith("blobs/sha256/")
    }

repository = sys.argv[2] if len(sys.argv) > 2 else "sr1001"
port = int(sys.argv[3]) if len(sys.argv) > 3 else 5000
variant_count = int(sys.argv[4]) if len(sys.argv) > 4 else 0
manifest_path = "/v2/" + repository + "/manifests/"
blob_path = "/v2/" + repository + "/blobs/"
manifests = {"latest": manifest_digest, manifest_digest: manifest_digest}

if variant_count:
    original = json.loads(blobs[manifest_digest])
    layer_desc = original["layers"][0]
    base_layer = blobs[layer_desc["digest"]]
    base_config = json.loads(blobs[original["config"]["digest"]])

    def add_blob(body):
        digest = "sha256:" + hashlib.sha256(body).hexdigest()
        blobs[digest] = body
        return digest

    for index in range(1, variant_count + 1):
        # Change only bytes inside the regular-file payload, not its tar header.
        layer = bytearray(base_layer)
        layer[1024:1028] = index.to_bytes(4, "big")
        layer = bytes(layer)
        layer_digest = add_blob(layer)
        config = json.loads(json.dumps(base_config))
        config["rootfs"]["diff_ids"] = [layer_digest]
        config_bytes = json.dumps(config, sort_keys=True, separators=(",", ":")).encode()
        config_digest = add_blob(config_bytes)
        manifest = json.loads(json.dumps(original))
        manifest["config"]["digest"] = config_digest
        manifest["config"]["size"] = len(config_bytes)
        manifest["layers"][0]["digest"] = layer_digest
        manifest["layers"][0]["size"] = len(layer)
        manifest_bytes = json.dumps(manifest, sort_keys=True, separators=(",", ":")).encode()
        variant_digest = add_blob(manifest_bytes)
        manifests["variant-" + str(index)] = variant_digest
        manifests[variant_digest] = variant_digest


class Registry(http.server.BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        pass

    def route(self):
        path = self.path.split("?", 1)[0]
        if path.rstrip("/") == "/v2":
            body, media = b"{}", "application/json"
        elif path.startswith(manifest_path) and path[len(manifest_path):] in manifests:
            digest = manifests[path[len(manifest_path):]]
            body = blobs[digest]
            media = "application/vnd.oci.image.manifest.v1+json"
        elif path.startswith(manifest_path + "attempt-"):
            digest = manifest_digest
            body = blobs[digest]
            media = "application/vnd.oci.image.manifest.v1+json"
        elif path.startswith(blob_path):
            body = blobs.get(path.rsplit("/", 1)[-1])
            media = "application/octet-stream"
        else:
            body = None
            media = "application/json"
        self.send_response(200 if body is not None else 404)
        self.send_header("Content-Type", media)
        self.send_header("Content-Length", str(len(body or b"")))
        if body is not None and path.startswith(manifest_path):
            self.send_header("Docker-Content-Digest", digest)
        self.end_headers()
        if self.command != "HEAD" and body is not None:
            self.wfile.write(body)

    do_GET = route
    do_HEAD = route


http.server.ThreadingHTTPServer(("127.0.0.1", port), Registry).serve_forever()
