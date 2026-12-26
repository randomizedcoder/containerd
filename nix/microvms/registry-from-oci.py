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
manifest_path = "/v2/" + repository + "/manifests/"
blob_path = "/v2/" + repository + "/blobs/"


class Registry(http.server.BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        pass

    def route(self):
        path = self.path.split("?", 1)[0]
        if path.rstrip("/") == "/v2":
            body, media = b"{}", "application/json"
        elif path in (manifest_path + "latest", manifest_path + manifest_digest):
            body = blobs[manifest_digest]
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
            self.send_header("Docker-Content-Digest", manifest_digest)
        self.end_headers()
        if self.command != "HEAD" and body is not None:
            self.wfile.write(body)

    do_GET = route
    do_HEAD = route


http.server.ThreadingHTTPServer(("127.0.0.1", 5000), Registry).serve_forever()
