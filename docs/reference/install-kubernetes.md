---
title: Installing on Kubernetes
sidebar_position: 100
description: Getting Started on Kubernetes
---

Inspektor Gadget is composed of a `kubectl` plugin executed in the user's
system and a DaemonSet deployed in the cluster.

## Installing the `kubectl gadget` client

Choose one way to install the Inspektor Gadget `kubectl` plugin:
* [Using krew](#using-krew)
* [Install a specific release](#install-a-specific-release)
* [Install from distribution package](#install-from-distribution-package)
* [Compilation from source](#compilation-from-source)

### Using krew

[krew](https://sigs.k8s.io/krew) is the recommended way to install
`kubectl gadget`. You can follow the
[krew's quickstart](https://krew.sigs.k8s.io/docs/user-guide/quickstart/)
to install it and then install `kubectl gadget` by executing the following
commands.

```bash
$ kubectl krew install gadget
$ kubectl gadget --help
```

### Install a specific release

Download the asset for a given release and platform from the
[releases page](https://github.com/inspektor-gadget/inspektor-gadget/releases/),
uncompress and move the `kubectl-gadget` executable to your `PATH`.

```bash
$ IG_VERSION=$(curl -s https://api.github.com/repos/inspektor-gadget/inspektor-gadget/releases/latest | jq -r .tag_name)
$ IG_ARCH=amd64
$ curl -sL https://github.com/inspektor-gadget/inspektor-gadget/releases/download/${IG_VERSION}/kubectl-gadget-linux-${IG_ARCH}-${IG_VERSION}.tar.gz  | sudo tar -C /usr/local/bin -xzf - kubectl-gadget
$ kubectl gadget version
```

### Install from distribution package

`kubectl-gadget` is packaged for the following distributions:

[![`kubectl-gadget`](https://repology.org/badge/vertical-allrepos/kubectl-gadget.svg)](https://repology.org/project/kubectl-gadget/versions)

### Compilation from source

To build Inspektor Gadget from source, you'll need to have a Golang version
1.25 or higher installed

```bash
$ git clone https://github.com/inspektor-gadget/inspektor-gadget.git
$ cd inspektor-gadget
$ make kubectl-gadget-linux-amd64
$ sudo cp kubectl-gadget-linux-amd64 /usr/local/bin/kubectl-gadget
$ kubectl gadget version
```

## Installing the DaemonSet in the cluster

Before you begin, ensure that your Kubernetes cluster is up and running and that you can access it with `kubectl`.

To install Inspektor Gadget on Kubernetes, choose one of the following methods:
* [Quick installation with the deploy command](#quick-installation-with-the-deploy-command)
* [Installation with the Helm chart](#installation-with-the-helm-chart)
* [Installation on Minikube with the Inspektor Gadget Addon](#installation-on-minikube-with-the-inspektor-gadget-addon)

### Quick installation with the deploy command

```bash
$ kubectl gadget deploy
```

This will deploy the gadget DaemonSet along with its RBAC rules.

#### Customizing the deployment

The customization is divided into **two** main sections: one for configuring **Kubernetes resources** and another for **configuring Inspektor Gadget** itself.

Kubernetes resources are configured using flags e.g `--image`, `--node-selector`, etc. and Inspektor Gadget configuration is done by passing the path of YAML file using the `--daemon-config` flag.

#### Customizing Kubernetes Resources

##### Choosing the gadget image

If you wish to install an alternative gadget image, you could use the following commands:

```bash
$ kubectl gadget deploy --image=ghcr.io/myfork/inspektor-gadget:tag
```

##### Deploy to specific nodes

The `--node-selector` flag accepts a [label
selector](https://kubernetes.io/docs/concepts/overview/working-with-objects/labels/#label-selectors)
that defines the nodes where Inspektor Gadget will be deloyed to:

```bash
# Deploy only to the minikube-m02 node
$ kubectl gadget deploy --node-selector kubernetes.io/hostname=minikube-m02

# Deploy to all nodes but minikube
$ kubectl gadget deploy --node-selector kubernetes.io/hostname!=minikube

# Deploy to minikube and minikube-m03 nodes only
$ kubectl gadget deploy --node-selector 'kubernetes.io/hostname in (minikube, minikube-m03)'
```

##### Deploying into a custom namespace

By default Inspektor Gadget is deployed to the namespace `gadget`.
This can be changed with the `--gadget-namespace` flag.
When using gadgets (e.g. `kubectl gadget run trace_exec`) the deployed namespace is discovered automatically and no additional flags are needed during the usage.
For `undeploy` the `--gadget-namespace` flag is mandatory.

##### Deploying with an AppArmor profile

By default, Inspektor Gadget runs as unconfined because it needs to write to different files under `/sys`.
It is nonetheless possible to deploy Inspektor Gadget using a custom AppArmor profile with the `--apparmor-profile` flag:

```bash
$ kubectl gadget deploy --apparmor-profile 'localhost/inspektor-gadget-profile'
```

Note that, the AppArmor profile should already exists in the cluster to be used.

##### Deploying with a seccomp profile

By default, Inspektor Gadget syscalls are not restricted.
If the seccomp profile operator is [installed](https://github.com/kubernetes-sigs/security-profiles-operator/blob/main/installation-usage.md#install-operator), you can use the `--seccomp-profile` flag to deploy Inspektor Gadget with a custom seccomp profile.
Note that, the profile should follow the [`SeccompProfile` format](https://github.com/kubernetes-sigs/security-profiles-operator/blob/main/installation-usage.md#create-a-seccomp-profile):

```bash
$ cat 'gadget-profile.yaml'
apiVersion: security-profiles-operator.x-k8s.io/v1beta1
kind: SeccompProfile
metadata:
  namespace: gadget
  name: profile
spec:
  defaultAction: SCMP_ACT_ERRNO
  syscalls:
    - action: SCMP_ACT_ALLOW
      names:
        - accept4
        - access
        - arch_prctl
        - bind
...
$ kubectl gadget deploy --seccomp-profile 'gadget-profile.yaml'
```

##### Deploying without `CAP_SYS_ADMIN`

By default, the gadget pod runs with `CAP_SYS_ADMIN`, which is a very broad
capability. On modern kernels (5.8 and later), loading and attaching eBPF
programs only requires `CAP_BPF` and `CAP_PERFMON`. The `--drop-cap-sys-admin`
flag replaces `CAP_SYS_ADMIN` with these two finer-grained capabilities:

```bash
$ kubectl gadget deploy --drop-cap-sys-admin
...
WARN[0007] CAP_SYS_ADMIN dropped: new-container detection via fanotify is disabled
Creating DaemonSet/gadget...
...
Inspektor Gadget successfully deployed
```

Be aware of the following limitations when using this flag:

- The [`fanotify+ebpf` hook mode](#hook-mode) requires `CAP_SYS_ADMIN` and will
  not work. Inspektor Gadget falls back to another hook mode (`podinformer`,
  `nri` or `crio`) to detect new containers, which is fine in a Kubernetes
  context. You can still select one explicitly with `--hook-mode`:

  ```bash
  $ kubectl gadget deploy --drop-cap-sys-admin --hook-mode=podinformer
  ```

- Kernels older than 5.8 do not have `CAP_BPF`/`CAP_PERFMON`, so the gadget pod
  will fail to load eBPF programs on such nodes.

You can verify the capabilities actually granted to the gadget container with:

```bash
$ kubectl get daemonset -n gadget gadget \
    -o jsonpath='{.spec.template.spec.containers[0].securityContext.capabilities}'
```

##### Verifying the Inspektor Gadget Image

When deploying Inspektor Gadget using `kubectl gadget deploy`, the image will be automatically verified if the `policy-controller` is deployed on your Kubernetes cluster.
To do so, you first need to [install](https://docs.sigstore.dev/policy-controller/installation/) this component.
Now, let's deploy Inspektor Gadget in a cluster where the `policy-controller` is present:

```bash
$ kubectl get pod -n cosign-system
NAME                                         READY   STATUS    RESTARTS   AGE
policy-controller-webhook-7c7f55dfcf-qkpw4   1/1     Running   0          10s
$ kubectl gadget deploy
...
1/1 gadget pod(s) ready
...
Inspektor Gadget successfully deployed
```

As you can see, everything was successfully deployed.
Now, let's undeploy Inspektor Gadget and try to deploy an old release which was not signed:

```bash
$ kubectl gadget undeploy
...
Inspektor Gadget successfully removed
$ kubectl gadget deploy --image 'ghcr.io/inspektor-gadget/inspektor-gadget:v0.22.0'
...
Creating DaemonSet/gadget...
Error: problem while creating resource: creating "DaemonSet": admission webhook "policy.sigstore.dev" denied the request: validation failed: failed policy: gadget-image-policy: spec.template.spec.containers[0].image
ghcr.io/inspektor-gadget/inspektor-gadget@sha256:9272c2be979a9857971fc8b6f7226e609cadec8352f97e9769081930121ef27f signature key validation failed for authority authority-0 for ghcr.io/inspektor-gadget/inspektor-gadget@sha256:9272c2be979a9857971fc8b6f7226e609cadec8352f97e9769081930121ef27f: no matching signatures
```

As this image is not signed, the verification failed and the container was not deployed to the cluster.

In case the `policy-controller` is not present, a warning message will be printed to inform you the verification will not take place:

```bash
$ kubectl get pod -n cosign-system
No resources found in cosign-system namespace.
$ kubectl gadget deploy
WARN[0000] No policy controller found, the container image will not be verified
...
Inspektor Gadget successfully deployed
```

##### Skipping verification

You can also decide to not verify the image, using `--verify-image=false`.
However, we definitely recommend enabling this security feature.

```bash
$ kubectl gadget deploy --verify-image=false
WARN[0000] You used --verify-image=false, the container image will not be verified
...
Inspektor Gadget successfully deployed
```

##### Using custom public key for verification

To verify the image with a specific key, you can use the `--public-key` flag:

```bash
$ kubectl gadget deploy --public-key="$(cat pkg/resources/inspektor-gadget.pub)"
```

##### Experimental features

Inspektor Gadget has some experimental features disabled by default. Users can enable those
features, however they don't provide any stability and could be removed at any time.

`kubectl gadget deploy` provides an `--experimental` flag to enabled them.

```bash
$ kubectl gadget deploy --experimental
$ kubectl logs -n gadget $PODNAME -f | grep -i experimental
...
time="2023-06-15T15:20:03Z" level=info msg="Experimental features enabled"
...

$ kubectl gadget run trace_exec
INFO[0000] Experimental features enabled
...
```

#### Customizing Inspektor Gadget

##### Hook Mode

Inspektor Gadget needs to detect when containers are started and stopped. The
different supported modes can be set by using the
`operator.kubemanager.hook-mode` parameter:

- `auto`(default): Inspektor Gadget first tries NRI, then the runtime-specific
  CRI-O hooks or `fanotify+ebpf`, and finally `podinformer`.
- `crio`: Use the [CRIO
  hooks](https://github.com/containers/podman/blob/v3.4.4/pkg/hooks/docs/oci-hooks.5.md)
  support. Inspektor Gadget installs the required hooks in
  `/etc/containers/oci/hooks.d`, be sure that path is part of the `hooks_dir`
  option on
  [crio.conf](https://github.com/cri-o/cri-o/blob/v1.20.0/docs/crio.conf.5.md#crioruntime-table).
  If `hooks_dir` is not declared at all, that path is considered by default.
- `podinformer`: Use a Kubernetes controller to get information about new pods.
  This option is racy and the first events produced by a container could be
  lost. This mode is selected when `auto` is used and the above modes are not
  available.
- `nri`: Use the [Node Resource Interface](https://github.com/containerd/nri).
  Inspektor Gadget registers with the runtime over
  `/run/nri/nri.sock` and receives existing containers as well as
  lifecycle events. NRI is available in containerd 1.7 and CRI-O 1.26 and is
  enabled by default in containerd 2.0 and CRI-O 1.30. Unlike `auto`, this
  mode does not fall back to another mode: Inspektor Gadget fails to start if
  NRI is unavailable. Set `fallback-podinformer` to `false` to detect
  containers with NRI only.

  NRI is only used if the runtime serving the NRI socket is the one used by
  the kubelet. For example, with `cri-dockerd` (e.g. minikube's docker
  driver), containerd serves the NRI socket, but the pods are created through
  dockerd, which does not go through containerd's CRI plugin, so NRI would not
  report them. In this case, `auto` falls back to another mode and `nri` fails
  to start.

  As of November 2026, the default node images of AKS, EKS (Amazon Linux 2023
  and Bottlerocket) and GKE use containerd 2.x for current Kubernetes versions,
  so NRI is enabled. NRI was tested on AKS. Older node images with containerd
  1.7 (e.g. AKS with `--os-sku Ubuntu2204`, or older EKS and GKE Kubernetes
  versions) do not enable NRI by default, and GKE Autopilot does not allow
  access to the NRI socket. To check a node, look for the NRI socket on the
  host, e.g. `/var/run/nri/nri.sock`.
- `fanotify+ebpf`:  Uses the Linux
  [fanotify](https://man7.org/linux/man-pages/man7/fanotify.7.html) API and an
  eBPF module. It works with both runc and crun. It works regardless of the
  pid namespace configuration.

In order to set the hook mode start by creating daemon configuration file, for example `daemon-config.yaml`:

```bash
cat <<EOF > daemon-config.yaml
operator:
  kubemanager:
    hook-mode: fanotify+ebpf
EOF
```

Then, deploy Inspektor Gadget with the following command:

```bash
$ kubectl gadget deploy --daemon-config=daemon-config.yaml
```

Following is a sample `daemon-config.yaml` file to showcase the different options:

```yaml
containerd-socketpath: /run/containerd/containerd.sock
crio-socketpath: /run/crio/crio.sock
daemon-log-level: info
docker-socketpath: /run/docker.sock
events-buffer-length: 16384
gadget-namespace: gadget
operator:
  kubemanager:
    fallback-podinformer: true
    hook-mode: auto
    nri-socket-path: /run/nri/nri.sock
  oci:
    allowed-gadgets: []
    disallow-pulling: false
    insecure-registries: []
    public-keys: []
    verify-image: true
  otel-metrics:
    otel-metrics-listen: false
    otel-metrics-listen-address: 0.0.0.0:2224
podman-socketpath: /run/podman/podman.sock
```

##### Container Runtime Socket Path Detection

Inspektor Gadget automatically detects the container runtime socket path by
querying the kubelet's `/configz` endpoint on each node. This requires the
`nodes/configz` RBAC permission, which is granted automatically on clusters
running Kubernetes v1.33 or later (where fine-grained kubelet API authorization
is enabled by default, see
[KEP-2862](https://github.com/kubernetes/enhancements/issues/2862)).

On older clusters (before v1.33), or on distributions where the kubelet API
authorization feature gate has been explicitly disabled, socket path
auto-detection is not available. Inspektor Gadget will log a warning and fall
back to the configured socket path:

```
time="2026-08-10T14:36:21Z" level=warning msg="Failed to retrieve socket path for runtime client from kubelet: getting /configz: fetching /configz from \"minikube-docker\": kubelet /configz status is 403, expected: 200. Falling back to default container runtime"
time="2026-08-10T14:36:21Z" level=warning msg="Failed to retrieve socket path for runtime client from kubelet: getting /configz: fetching /configz from \"minikube-docker\": kubelet /configz status is 403, expected: 200. Falling back to default container runtime"
```

If the default path does not match your setup, you can set it explicitly in a
daemon configuration file:

```yaml
# daemon-config.yaml
containerd-socketpath: /run/containerd/containerd.sock
crio-socketpath:       /run/crio/crio.sock
docker-socketpath:     /run/docker.sock
podman-socketpath:     /run/podman/podman.sock
```

Then deploy with:

```bash
$ kubectl gadget deploy --daemon-config=daemon-config.yaml
```

##### Other Deploy Options

Please check the following documents to learn more about different options:
- [Restricting the Gadgets that can be run](./restricting-gadgets.mdx)
- [Using Insecure Registries](./insecure-registries.mdx)
- [Verifying Gadget Images](./verify-gadgets.mdx)

### Installation with the Helm chart

Inspektor Gadget can also be installed using our [official Helm chart](https://github.com/inspektor-gadget/inspektor-gadget/tree/main/charts). To install using Helm, you can use the following approaches:

#### From OCI registry

```bash
helm install gadget --namespace=gadget --create-namespace oci://ghcr.io/inspektor-gadget/inspektor-gadget/charts/gadget --version=%IG_CHART%
```

> **Note:** Image verification is enabled by default using the public key bundled with the chart. To verify against a different key, override it with `--set-file`:
> ```bash
> helm install gadget --namespace=gadget --create-namespace \
>   --set-file config.operator.oci.public-keys[0]=path/to/your-key.pub \
>   oci://ghcr.io/inspektor-gadget/inspektor-gadget/charts/gadget --version=%IG_CHART%
> ```

#### From HTTP(s) repository

```bash
helm repo add gadget https://inspektor-gadget.github.io/charts
helm install gadget gadget/gadget --namespace=gadget --create-namespace
```

For more information on the Helm chart, please refer to the [Helm Chart documentation](https://artifacthub.io/packages/helm/gadget/gadget).

#### Configuration options

Inspektor Gadget Helm chart provides a set of configuration options that can be used to customize the installation. You can pass these options using the `--set` flag or by creating a `values.yaml` file.
These options are divided into a couple of sections:

- Kubernetes Resources (`values`): The root section contains the configuration options for the Kubernetes resources, such as `image`, `nodeSelector`, `tolerations`, `mountPullSecret`, etc.
- Inspektor Gadget Configuration (`values.config`): This section contains the configuration options for the Inspektor Gadget, such as `hookMode`, `containerdSocketPath`, `operator`, etc.

Let's go through an example of how to configure the Helm chart using a `values.yaml` file. Suppose we want to configure the following options:

- Change the `eventsBufferLength` to `32768`.
- Change the `operator.otel-metrics.otel-metrics-listen` to `true`.
- Include `otel-logs` exporter in `operator` configuration.
- Using a custom  `image.tag` for the Inspektor Gadget DaemonSet.

You can create a `values.yaml` file with the following content:

```yaml
config:
  eventsBufferLength: 32768
  operator:
    otel-logs:
      exporters:
        my-log-exporter:
          exporter: otlp-grpc
          compression: gzip
          endpoint: '127.0.0.1:4317'
          insecure: true
    otel-metrics:
      otel-metrics-listen: true
image:
  tag: my-custom-tag
```

Then, you can install the Helm chart using the following command:

```bash
helm install gadget --namespace=gadget --create-namespace oci://ghcr.io/inspektor-gadget/inspektor-gadget/charts/gadget --version=%IG_CHART% -f values.yaml
```

For more information you can check the [values.yaml](https://github.com/inspektor-gadget/inspektor-gadget/blob/%IG_BRANCH%/charts/gadget/values.yaml) file for full list of options available in the Helm chart.

#### Pre-configuring Gadget Instances

You can pre-configure [Gadget Instances](./headless.mdx) that will be created as ConfigMaps and automatically
started by the gadget daemon. This is useful for deploying a standard set of gadgets as part of your cluster setup.

Add entries to the `config.gadgetConfigMaps` list in your `values.yaml`:

```yaml
config:
  gadgetConfigMaps:
    - name: my-trace-open
      imageName: ghcr.io/inspektor-gadget/gadget/trace_open:latest

    - name: my-trace-exec
      imageName: ghcr.io/inspektor-gadget/gadget/trace_exec:latest
      tags:
        - security
        - audit
      timeout: 300
      logLevel: 2
      paramValues:
        operator.filter.filter: "fname~/proc.*"
```

Each entry supports the following fields:

| Field | Required | Description |
|---|---|---|
| `name` | Yes | Human-readable name for the gadget instance |
| `imageName` | Yes | OCI image reference for the gadget |
| `tags` | No | List of tags for the gadget instance |
| `timeout` | No | Timeout in nanoseconds (0 means no timeout, e.g. 300000000000 for 5 minutes) |
| `logLevel` | No | Log level (0 = default) |
| `nodes` | No | Restrict the gadget to specific nodes |
| `paramValues` | No | Key-value pairs for gadget parameters |

After deploying, you can verify the instances with:

```bash
$ kubectl gadget list
```

### Installation on Minikube with the Inspektor Gadget Addon

In addition to the deploy command and the Helm chart, Inspektor Gadget offers another alternative to install on Minikube using the [Inspektor Gadget Addon](https://minikube.sigs.k8s.io/docs/handbook/addons/inspektor-gadget/) available
  since [minikube v1.31.0](https://github.com/kubernetes/minikube/releases).

We recommend to use the `docker` driver:

```bash
$ minikube start --driver=docker
$ minikube addons enable inspektor-gadget
```

But can also use the `kvm2` one:

```bash
$ minikube start --driver=kvm2
$ minikube addons enable inspektor-gadget
```

### Private registries

In order to use private registries, you will need a [Kubernetes secret](https://kubernetes.io/docs/tasks/configure-pod-container/pull-image-private-registry/) having credentials to access the registry.

There are two different ways to use this support:

#### Defining a default secret when deploying Inspektor Gadget

This approach creates a secret that will be used by default when pulling the gadget images. It requires to have a `docker-registry` secret named `gadget-pull-secret` in the `gadget` namespace:

Let's create the `gadget` namespace if it doesn't exist:

```bash
$ kubectl create namespace gadget
```

then create the secret:

```bash
$ kubectl create secret docker-registry gadget-pull-secret -n gadget --docker-server=MYSERVER --docker-username=MYUSERNAME --docker-password=MYPASSWORD
```

or you can create the secret from a file:

```bash
$ kubectl create secret docker-registry gadget-pull-secret -n gadget --from-file=.dockerconfigjson=$HOME/.docker/config.json
```

then, deploy Inspektor Gadget:

```bash
$ kubectl gadget deploy ...
```

this secret will be used by default when running a gadget:


```bash
$ kubectl gadget run myprivateregistry.io/trace_tcpconnect:latest
```

#### Specifying the secret when running a gadget

It's possible to pass a secret each time a gadget is run, you'd need to follow a similar approach as above to create the secret:

```bash
# from credentials
$ kubectl create secret docker-registry my-pull-secret -n gadget --docker-server=MYSERVER --docker-username=MYUSERNAME --docker-password=MYPASSWORD

# from a file
$ kubectl create secret docker-registry my-pull-secret -n gadget --from-file=.dockerconfigjson=$HOME/.docker/config.json
```

Then, it can be used each time a gadget is run:

```bash
$ kubectl gadget run myprivateregistry.io/trace_tcpconnect:latest --pull-secret my-pull-secret
```

You can specify the pull secret as part of configuration file to avoid specifying it each time you run a gadget:

```yaml
# ~/.ig/config.yaml
operator:
  oci:
    pull-secret: "my-pull-secret"
```

For more information about the configuration file, check the [configuration guide](./configuration.md).

### Permissions required to deploy

Deploying Inspektor Gadget creates cluster-scoped RBAC objects (a [ClusterRole](https://github.com/inspektor-gadget/inspektor-gadget/blob/main/charts/gadget/templates/clusterrole.yaml) and a ['ClusterRoleBinding'](https://github.com/inspektor-gadget/inspektor-gadget/blob/main/charts/gadget/templates/clusterrolebinding.yaml)) as well as a namespaced [Role](https://github.com/inspektor-gadget/inspektor-gadget/blob/main/charts/gadget/templates/role.yaml) and [RoleBinding](https://github.com/inspektor-gadget/inspektor-gadget/blob/main/charts/gadget/templates/rolebinding.yaml).
Kubernetes [privilege escalation prevention](https://kubernetes.io/docs/reference/access-authn-authz/rbac/#privilege-escalation-prevention) requires that whoever creates these objects already holds every permission being granted, or holds the `escalate`/`bind` verbs on them.
In practice, this usually means deploying as `cluster-admin`.

It is possible to deploy with a narrower, explicitly enumerated set of permissions instead.
Such a role must hold the union of everything granted by Inspektor Gadget's own ClusterRole and Role, plus create/delete rights on the objects the deployment creates.
Note that this is not meaningfully less privileged than `cluster-admin` but it merely makes the permission set auditable.

### Permissions required to use

Deploying Inspektor Gadget and *using* it require different permissions.
Reaching the gadget instances requires:

- `list` on `pods` in the gadget namespace, to locate the gadget pod to talk to;
- `create` on `pods/portforward` in the gadget namespace, as the gRPC connection to the gadget service is tunnelled through the API server.

Optionally, `kubectl gadget` also uses `list` on `daemonsets` cluster-wide to
discover the namespace Inspektor Gadget is deployed in. This permission is only
needed for that auto-discovery, and you can skip it:

- when users always pass `--gadget-namespace`;
- when Inspektor Gadget is deployed in the default `gadget` namespace: without
  this permission, `kubectl gadget` prints a warning and falls back to `gadget`.

`gadgetctl` never uses this permission.

:::warning
Unless [multi-tenancy](../devel/multitenancy.md) is enabled, being able to reach
Inspektor Gadget means being able to observe the whole cluster and every node.
Granting the permissions above is therefore close to granting node-level access,
even though the permission set itself looks small.
:::

Both objects can be created for you:

```bash
# With Helm:
helm upgrade --install gadget oci://ghcr.io/inspektor-gadget/inspektor-gadget/charts/gadget \
  --version=%IG_CHART% \
  --namespace gadget --create-namespace \
  --set clientRole.create=true

# With kubectl gadget:
kubectl gadget deploy --create-client-role
```

No binding is created on purpose: deciding who may use Inspektor Gadget is a
cluster policy decision.

#### Assigning the role to a user

Bind the Role, and optionally the ClusterRole, to the subject of your choice, a
user, a group or a ServiceAccount. Skip the `clusterrolebinding` commands below
if you don't need namespace auto-discovery:

```bash
# For a user:
kubectl create clusterrolebinding gadget-client \
  --clusterrole=gadget-client-cluster-role \
  --user=alice
kubectl create rolebinding gadget-client --namespace gadget \
  --role=gadget-client-role \
  --user=alice

# For a group, e.g. the one carried by your OIDC provider:
kubectl create clusterrolebinding gadget-client \
  --clusterrole=gadget-client-cluster-role --group=sre
kubectl create rolebinding gadget-client --namespace gadget \
  --role=gadget-client-role --group=sre

# For a ServiceAccount, e.g. for a CI job:
kubectl create clusterrolebinding gadget-client \
  --clusterrole=gadget-client-cluster-role \
  --serviceaccount=ci:gadget-runner
kubectl create rolebinding gadget-client --namespace gadget \
  --role=gadget-client-role \
  --serviceaccount=ci:gadget-runner
```

Verify the result with:

```bash
kubectl auth can-i create pods --subresource=portforward --namespace gadget --as alice
# Only if you bound the ClusterRole:
kubectl auth can-i list daemonsets --all-namespaces --as alice
```

Note that whoever creates these bindings must themselves hold the granted
permissions, or hold the `bind` verb on the role, because of Kubernetes
[privilege escalation prevention](https://kubernetes.io/docs/reference/access-authn-authz/rbac/#privilege-escalation-prevention).

#### Scoping what a client can actually see

The role above only grants the right to *connect*. It grants no visibility by
itself when [multi-tenancy](../devel/multitenancy.md) is enabled: the gadget
daemon then resolves each client's accessible namespaces with a
`SubjectAccessReview`, and rejects any selector that would reach beyond them. If
you want to hand out Inspektor Gadget access to teams without handing out the
whole cluster, enable multi-tenancy and grant the client role together with a
per-namespace permission:

```bash
helm upgrade --install gadget oci://ghcr.io/inspektor-gadget/inspektor-gadget/charts/gadget \
  --version=%IG_CHART% \
  --namespace gadget --create-namespace \
  --set config.experimental=true \
  --set config.multiTenancy.enabled=true \
  --set clientRole.create=true \
  --set 'clientRole.tokenServiceAccounts={gadget-client}'
```

Then follow the [tenant setup steps](../devel/multitenancy.md#tenant-setup) to
create the ServiceAccount and grant it access to the tenant's namespace.

## Uninstalling from the cluster

Depending on your installation method, use one of the following command to
remove all the resources created by Inspektor Gadget on the cluster:

### Using kubectl gadget undeploy

```bash
$ kubectl gadget undeploy
```

This command removes all Inspektor Gadget resources while preserving the namespace and any user-deployed resources within it. The following resources are removed:

- DaemonSet (gadget)
- ServiceAccount (gadget)
- ConfigMap (gadget)
- Role (gadget-role)
- RoleBinding (gadget-role-binding)
- ClusterRole (gadget-cluster-role)
- ClusterRoleBinding (gadget-cluster-role-binding)
- ClusterImagePolicy (if image verification was enabled)
- CRD (for backward compatibility with older versions)

**Note**: SeccompProfile resources are not automatically removed as they are user-provided content. If you deployed Inspektor Gadget with a custom seccomp profile using the `--seccomp-profile` flag, you will need to manually remove the SeccompProfile resource after undeploying.

To also remove the namespace and all resources within it, use:

```bash
$ kubectl gadget undeploy --delete-namespace
```

**Warning**: The `--delete-namespace` flag will remove ALL resources in the namespace, not just those created by Inspektor Gadget.

### Using Helm

```bash
$ helm uninstall -n gadget gadget
```

### Using Minikube addon

```bash
$ minikube addons disable inspektor-gadget
```

## Version skew policy

Inspektor Gadget requires the kubectl-gadget plugin and the DaemonSet
deployed on the cluster to be the exact same version. Even if this is
possible that different versions work well together, we don't provide
any guarantee in those cases. We'll visit this policy again once we
approach to the v1.0 release.
