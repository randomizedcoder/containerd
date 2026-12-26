#
# A single-node Kubernetes microVM for fork-local image-pull triage.
# Kubernetes supplies the Pod, kubelet, and Event path; containerd is built
# from this checkout. The registry and test image exist only inside the VM.
#
{
  pkgs,
  lib,
  microvm,
  nixpkgs,
  containerdPackage,
  runcPackage,
  pauseImage,
  image,
  caseName,
  expectRedaction ? false,
  expectStripped ? false,
  boundedStore ? false,
  boundedDiskMiB ? 48,
  densePayload ? false,
}:
let
  isError = caseName == "unpack-error";
  hostname = "containerd-k8s-${caseName}";
  nodeIp = "10.33.34.10";
  repository = if isError then "sr1002" else "sr1001";
  imageRef = "127.0.0.1:5000/${repository}:latest";
  podName = "${repository}-probe";
  snapshotter = if isError then "overlayfs" else "erofs";
  configText = ''
    version = 3
    root = "/var/lib/containerd"
    state = "/run/containerd"

    [grpc]
      address = "/run/containerd/containerd.sock"

    [plugins."io.containerd.cri.v1.images"]
      snapshotter = "${snapshotter}"
      ${lib.optionalString (!isError) "use_local_image_pull = true"}

    [plugins."io.containerd.cri.v1.images".pinned_images]
      sandbox = "registry.k8s.io/pause:3.10.2"

    [plugins."io.containerd.cri.v1.runtime".cni]
      bin_dirs = ["${pkgs.cni-plugins}/bin"]
      conf_dir = "/etc/cni/net.d"

    ${lib.optionalString (!isError) ''
      [plugins."io.containerd.snapshotter.v1.erofs"]
        default_size = "16MiB"
    ''}
  '';

  selfTest = pkgs.writeShellApplication {
    name = "containerd-k8s-${caseName}-self-test";
    runtimeInputs = with pkgs; [
      coreutils
      curl
      findutils
      gnugrep
      jq
      kubectl
      python3
      systemd
      util-linux
      containerdPackage
    ];
    text = ''
      set +e
      failures=0
      export KUBECONFIG=/etc/kubernetes/cluster-admin.kubeconfig
      admin() { kubectl "$@"; }

      echo "=== single-node Kubernetes ${caseName} test ==="
      ready=0
      for _ in $(seq 1 60); do
        if admin get --raw=/readyz >/tmp/k8s-ready.log 2>&1; then
          ready=1
          break
        fi
        sleep 2
      done
      if [ "$ready" -eq 1 ]; then
        echo "CONTAINERD_VM_K8S_API_PASS: API server ready"
      else
        echo "CONTAINERD_VM_K8S_API_FAIL: API server did not become ready"
        cat /tmp/k8s-ready.log
        systemctl --no-pager status certmgr cfssl etcd kube-apiserver kubelet | tail -n 110 || true
        journalctl -u certmgr -u cfssl -u etcd -u kube-apiserver --no-pager -n 110 || true
        echo "OVERALL: FAIL (API server unavailable)"
        sleep 2
        systemctl poweroff
        exit 1
      fi

      node=0
      for _ in $(seq 1 120); do
        if admin get node ${hostname} >/tmp/k8s-node.log 2>&1; then
          node=1
          break
        fi
        sleep 2
      done
      if [ "$node" -eq 1 ]; then
        echo "CONTAINERD_VM_K8S_NODE_PASS: kubelet registered"
      else
        echo "CONTAINERD_VM_K8S_NODE_FAIL: kubelet did not register"
        cat /tmp/k8s-node.log
        systemctl --no-pager status kubelet containerd | tail -n 90 || true
        journalctl -u kubelet -u containerd --no-pager -n 90 || true
        echo "OVERALL: FAIL (kubelet unavailable)"
        sleep 2
        systemctl poweroff
        exit 1
      fi

      python3 ${../microvms/registry-from-oci.py} ${lib.escapeShellArg image} ${repository} &
      registry_pid=$!
      registry=0
      for _ in $(seq 1 30); do
        if curl -fsS http://127.0.0.1:5000/v2/ >/dev/null 2>&1; then
          registry=1
          break
        fi
        sleep 1
      done
      if [ "$registry" -eq 1 ]; then
        echo "CONTAINERD_VM_REGISTRY_PASS: loopback registry ready"
      else
        echo "CONTAINERD_VM_REGISTRY_FAIL: loopback registry unavailable"
        failures=$((failures+1))
      fi

      {
        admin create namespace sr-review
        admin -n sr-review create serviceaccount tenant
        admin -n sr-review create role tenant --verb=create,get,list,watch --resource=pods,events
        admin -n sr-review create rolebinding tenant --role=tenant --serviceaccount=sr-review:tenant
      } >/tmp/k8s-setup.log 2>&1
      token=$(admin -n sr-review create token tenant --duration=10m 2>>/tmp/k8s-setup.log)
      tenant() {
        kubectl --kubeconfig=/dev/null --server=https://${nodeIp}:6443 \
          --certificate-authority=/var/lib/kubernetes/secrets/ca.pem \
          --token="$token" -n sr-review "$@"
      }
      if [ -n "$token" ] && tenant auth can-i list events >/tmp/k8s-auth.log 2>&1 &&
         grep -qx yes /tmp/k8s-auth.log; then
        echo "CONTAINERD_VM_TENANT_AUTH_PASS: service-account token can list Events"
      else
        echo "CONTAINERD_VM_TENANT_AUTH_FAIL: service-account token unavailable or unauthorized"
        cat /tmp/k8s-setup.log /tmp/k8s-auth.log 2>/dev/null
        failures=$((failures+1))
      fi

      ${lib.optionalString boundedStore ''
        echo "--- bounded containerd filesystem before attack ---"
        df -B1 /var/lib/containerd
        if [ "$(findmnt -n -o TARGET -T /var/lib/containerd)" = /var/lib/containerd ]; then
          echo "CONTAINERD_VM_BOUNDED_MOUNT_PASS: containerd root is on a separate filesystem"
        else
          echo "CONTAINERD_VM_BOUNDED_MOUNT_FAIL: containerd root is not on its own filesystem"
          failures=$((failures+1))
        fi

        make_victim() {
          victim_name=$1
          cat >"/tmp/$victim_name.json" <<POD
        {
          "apiVersion": "v1",
          "kind": "Pod",
          "metadata": {"name": "$victim_name", "namespace": "sr-review"},
          "spec": {
            "nodeName": "${hostname}",
            "dnsPolicy": "Default",
            "automountServiceAccountToken": false,
            "serviceAccountName": "tenant",
            "restartPolicy": "Never",
            "containers": [{
              "name": "victim",
              "image": "registry.k8s.io/pause:3.10.2",
              "imagePullPolicy": "Never",
              "command": ["/bin/true"]
            }]
          }
        }
        POD
          tenant create -f "/tmp/$victim_name.json"
        }
        victim_phase() {
          victim_name=$1
          victim_state=unknown
          for _ in $(seq 1 60); do
            victim_state=$(tenant get pod "$victim_name" -o json 2>/dev/null | jq -r '.status.phase // "unknown"')
            if [ "$victim_state" = Succeeded ] || [ "$victim_state" = Failed ]; then
              break
            fi
            sleep 2
          done
          echo "$victim_state"
        }
        if make_victim victim-before >/tmp/victim-before-create.log 2>&1 &&
           [ "$(victim_phase victim-before)" = Succeeded ]; then
          echo "CONTAINERD_VM_VICTIM_BEFORE_PASS: unrelated Pod succeeded before attack"
        else
          echo "CONTAINERD_VM_VICTIM_BEFORE_FAIL: unrelated Pod did not succeed before attack"
          cat /tmp/victim-before-create.log
          tenant describe pod victim-before 2>/dev/null | tail -n 40 || true
          failures=$((failures+1))
        fi
      ''}

      ${lib.optionalString (!isError) ''
        find /var/lib/containerd/io.containerd.snapshotter.v1.erofs/snapshots \
          -name rwlayer.img -type f -print | sort >/tmp/rwlayer-before.txt
      ''}

      cat >/tmp/probe-pod.json <<'POD'
      {
        "apiVersion": "v1",
        "kind": "Pod",
        "metadata": {"name": "${podName}", "namespace": "sr-review"},
        "spec": {
          "nodeName": "${hostname}",
          "dnsPolicy": "Default",
          "automountServiceAccountToken": false,
          "serviceAccountName": "tenant",
          "restartPolicy": "Never",
          "containers": [{
            "name": "probe",
            "image": "${imageRef}",
            "imagePullPolicy": "Always",
            "command": ["/bin/true"]
          }]
        }
      }
      POD
      if tenant create -f /tmp/probe-pod.json >/tmp/k8s-pod-create.log 2>&1; then
        echo "CONTAINERD_VM_TENANT_POD_PASS: tenant created the Pod"
      else
        echo "CONTAINERD_VM_TENANT_POD_FAIL: tenant could not create the Pod"
        cat /tmp/k8s-pod-create.log
        failures=$((failures+1))
      fi

      observed=0
      for _ in $(seq 1 90); do
        tenant get events -o json >/tmp/k8s-events.json 2>/tmp/k8s-events.err
        ${if isError then ''
          if jq -e --arg pod ${lib.escapeShellArg podName} \
            '.items[] | select(.involvedObject.name == $pod and .reason == "Failed" and (.message | contains("SR_1_002_POC")))' \
            /tmp/k8s-events.json >/tmp/k8s-matched-event.json 2>/dev/null; then
            observed=1
            break
          fi
        '' else if densePayload then ''
          if jq -e --arg pod ${lib.escapeShellArg podName} \
            '.items[] | select(.involvedObject.name == $pod and (.reason == "Pulled" or (.reason == "Failed" and (.message | contains("sr1001")))))' \
            /tmp/k8s-events.json >/tmp/k8s-matched-event.json 2>/dev/null; then
            observed=1
            break
          fi
        '' else ''
          if jq -e --arg pod ${lib.escapeShellArg podName} \
            '.items[] | select(.involvedObject.name == $pod and .reason == "Pulled")' \
            /tmp/k8s-events.json >/tmp/k8s-matched-event.json 2>/dev/null; then
            observed=1
            break
          fi
        ''}
        sleep 2
      done
      if [ "$observed" -eq 1 ]; then
        echo "CONTAINERD_VM_TENANT_EVENT_PASS: tenant read the kubelet image event"
        jq -r '.message' /tmp/k8s-matched-event.json
      else
        echo "CONTAINERD_VM_TENANT_EVENT_FAIL: expected image event absent"
        cat /tmp/k8s-events.err 2>/dev/null
        jq -r '.items[] | [.reason, .message] | @tsv' /tmp/k8s-events.json 2>/dev/null | tail -n 12
        failures=$((failures+1))
      fi

      ${if isError then ''
        if [ "$observed" -eq 1 ]; then
          message=$(jq -r '.message' /tmp/k8s-matched-event.json)
          ${if expectRedaction then ''
            if [[ "$message" == *"/var/lib/containerd"* ]]; then
              echo "CONTAINERD_VM_POD_EVENT_REDACTED_FAIL: host path present"
              failures=$((failures+1))
            else
              echo "CONTAINERD_VM_POD_EVENT_REDACTED_PASS: host path absent"
            fi
          '' else ''
            if [[ "$message" == *"/var/lib/containerd"* ]]; then
              echo "CONTAINERD_VM_POD_EVENT_PATH_PASS: host path reached tenant Event"
            else
              echo "CONTAINERD_VM_POD_EVENT_PATH_FAIL: host path absent"
              failures=$((failures+1))
            fi
          ''}
        fi
      '' else if densePayload then ''
        find /var/lib/containerd/io.containerd.snapshotter.v1.erofs/snapshots \
          -name rwlayer.img -type f -print | sort >/tmp/rwlayer-after.txt
        comm -13 /tmp/rwlayer-before.txt /tmp/rwlayer-after.txt >/tmp/rwlayer-new.txt
        echo "--- writable images created after dense-image Pod ---"
        while IFS= read -r image_path; do
          stat -c 'logical_bytes=%s path=%n' "$image_path"
          du -B1 "$image_path"
        done </tmp/rwlayer-new.txt
        if [ "$observed" -eq 1 ]; then
          echo "CONTAINERD_VM_DENSE_STATE_PASS: image event and disk state recorded"
          message=$(jq -r '.message' /tmp/k8s-matched-event.json)
          dmesg >/tmp/dense-kernel.log
          ${if expectStripped then ''
            if [[ "$message" == *"no space left on device"* ]] &&
               ! grep -qF 'critical space allocation error' /tmp/dense-kernel.log; then
              echo "CONTAINERD_VM_DENSE_INNER_LIMIT_PASS: extraction stopped inside default-size image"
            else
              echo "CONTAINERD_VM_DENSE_INNER_LIMIT_FAIL: missing inner limit or outer disk pressure appeared"
              failures=$((failures+1))
            fi
          '' else ''
            if [[ "$message" == *"Failed to pull image"* ]] &&
               grep -qF 'critical space allocation error' /tmp/dense-kernel.log; then
              echo "CONTAINERD_VM_DENSE_OUTER_PRESSURE_PASS: outer filesystem allocation failed during unpack"
            else
              echo "CONTAINERD_VM_DENSE_OUTER_PRESSURE_FAIL: no outer filesystem allocation error"
              failures=$((failures+1))
            fi
          ''}
        else
          echo "CONTAINERD_VM_DENSE_STATE_FAIL: image outcome not observed"
          failures=$((failures+1))
        fi
      '' else ''
        find /var/lib/containerd/io.containerd.snapshotter.v1.erofs/snapshots \
          -name rwlayer.img -type f -print | sort >/tmp/rwlayer-after.txt
        comm -13 /tmp/rwlayer-before.txt /tmp/rwlayer-after.txt >/tmp/rwlayer-new.txt
        expected=${if expectStripped then "16777216" else if boundedStore then "1073741824" else "67108864"}
        created=0
        matching=0
        wrong=0
        echo "--- writable images created after probe Pod ---"
        while IFS= read -r image_path; do
          created=$((created+1))
          size=$(stat -c %s "$image_path")
          stat -c 'logical_bytes=%s path=%n' "$image_path"
          du -B1 "$image_path"
          if [ "$size" -eq "$expected" ]; then
            matching=$((matching+1))
          elif [ "$size" -ne 16777216 ]; then
            wrong=$((wrong+1))
          fi
        done </tmp/rwlayer-new.txt
        if [ "$created" -ge 1 ] && [ "$wrong" -eq 0 ] &&
           [ "$matching" -eq ${if expectStripped then ''"$created"'' else "1"} ]; then
          echo "CONTAINERD_VM_POD_SIZE_PASS: Pod pull created the expected writable image"
        else
          echo "CONTAINERD_VM_POD_SIZE_FAIL: created=$created matching=$matching wrong=$wrong"
          failures=$((failures+1))
        fi
      ''}

      ${lib.optionalString boundedStore ''
        echo "--- bounded containerd filesystem after attack ---"
        df -B1 /var/lib/containerd
        if make_victim victim-after >/tmp/victim-after-create.log 2>&1; then
          after_phase=$(victim_phase victim-after)
        else
          after_phase=create-failed
        fi
        echo "victim-after phase=$after_phase"
        tenant get events -o json 2>/dev/null | jq -r \
          '.items[] | select(.involvedObject.name == "victim-after") | .message' \
          >/tmp/victim-after-events.txt || true
        cat /tmp/victim-after-events.txt
        if [ "$after_phase" = Succeeded ]; then
          echo "CONTAINERD_VM_VICTIM_AFTER_OBSERVED_PASS: unrelated Pod succeeded"
        elif grep -qi 'no space left on device' /tmp/victim-after-events.txt; then
          echo "CONTAINERD_VM_VICTIM_AFTER_OBSERVED_PASS: unrelated Pod blocked by ENOSPC"
        else
          echo "CONTAINERD_VM_VICTIM_AFTER_OBSERVED_FAIL: unrelated Pod neither succeeded nor reported ENOSPC"
          failures=$((failures+1))
        fi
      ''}

      kill "$registry_pid" 2>/dev/null || true
      if [ "$failures" -eq 0 ]; then
        echo "OVERALL: PASS"
      else
        echo "OVERALL: FAIL ($failures checks)"
        systemctl --no-pager status kubelet kube-apiserver etcd containerd | tail -n 90 || true
        journalctl -u kubelet -u containerd --no-pager -n 100 || true
      fi
      sleep 2
      systemctl poweroff
    '';
  };
in
assert lib.assertMsg (caseName == "unpack-error" || caseName == "erofs-size" || caseName == "erofs-bounded" || caseName == "erofs-dense") "unknown Kubernetes test case ${caseName}";
(nixpkgs.lib.nixosSystem {
  inherit pkgs;
  modules = [
    microvm.nixosModules.microvm
    ../modules/containerd-service.nix
    {
      networking.hostName = hostname;
      networking.interfaces.lo.ipv4.addresses = [ {
        address = nodeIp;
        prefixLength = 32;
      } ];
      microvm = {
        hypervisor = "qemu";
        mem = 8191;
        vcpu = 4;
        volumes = lib.optionals boundedStore [ {
          image = "containerd-data.img";
          mountPoint = "/var/lib/containerd";
          size = boundedDiskMiB;
        } ];
      };
      system.stateVersion = "26.05";
      documentation.enable = false;
      documentation.man.enable = false;
      documentation.doc.enable = false;
      documentation.info.enable = false;
      documentation.nixos.enable = false;
      security.polkit.enable = false;
      programs.command-not-found.enable = false;
      fonts.fontconfig.enable = false;
      boot.supportedFilesystems = lib.mkForce [ "ext4" ];

      virtualisation.containerd.enable = lib.mkForce false;
      services.containerd-review = {
        enable = true;
        package = containerdPackage;
        runc = runcPackage;
        configText = configText;
        extraPath = lib.optionals (!isError) (with pkgs; [ e2fsprogs ]);
      };
      boot.kernelModules = [ "bridge" "veth" ] ++ lib.optionals (!isError) [ "loop" "erofs" ];

      services.kubernetes = {
        roles = [ "master" "node" ];
        masterAddress = nodeIp;
        apiserverAddress = "https://${nodeIp}:6443";
        apiserver.advertiseAddress = nodeIp;
        flannel.enable = lib.mkForce false;
        proxy.enable = lib.mkForce false;
        addonManager.enable = lib.mkForce false;
        addons.dns.enable = lib.mkForce false;
        kubelet = {
          nodeIp = nodeIp;
          seedDockerImages = lib.mkForce [ ];
          cni.config = [ {
            cniVersion = "1.0.0";
            name = "review";
            type = "bridge";
            bridge = "cni0";
            isGateway = true;
            ipMasq = false;
            ipam = {
              type = "host-local";
              ranges = [ [ { subnet = "10.88.0.0/24"; } ] ];
              routes = [ { dst = "0.0.0.0/0"; } ];
            };
          } ];
          extraConfig = {
            evictionHard = {
              "imagefs.available" = "1%";
              "nodefs.available" = "1%";
            };
          };
        };
      };
      systemd.services.kube-apiserver.serviceConfig.TimeoutStopSec = "10s";
      systemd.services.etcd.serviceConfig.TimeoutStopSec = "10s";

      systemd.services.containerd-pause-import = {
        description = "Import local sandbox image before kubelet starts";
        wantedBy = [ "multi-user.target" ];
        after = [ "containerd.service" ];
        requires = [ "containerd.service" ];
        before = [ "kubelet.service" ];
        path = [ containerdPackage ];
        script = ''
          ctr -n k8s.io images import --no-unpack ${pauseImage}
        '';
        serviceConfig.Type = "oneshot";
      };
      systemd.services.kubelet = {
        requires = [ "containerd-pause-import.service" ];
        after = [ "containerd-pause-import.service" ];
      };
      systemd.services.containerd-k8s-self-test = {
        description = "Kubernetes image-pull review test (${caseName})";
        wantedBy = [ "multi-user.target" ];
        after = [ "kubelet.service" ];
        serviceConfig = {
          Type = "oneshot";
          ExecStart = lib.getExe selfTest;
          StandardOutput = "journal+console";
          StandardError = "journal+console";
        };
      };
    }
  ];
}).config.microvm.declaredRunner
