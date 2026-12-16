# 🛡️ edgeguard-operator

> A Kubernetes operator that guards LoadBalancer Services at the edge — discovering their ports and ingress IPs, protecting them with finalizers, and reporting them to an upstream IPAM / edge API.

<p>
  <img alt="Go" src="https://img.shields.io/badge/Go-1.27.5+-00ADD8?logo=go&logoColor=white">
  <img alt="Kubernetes" src="https://img.shields.io/badge/Kubernetes-1.31+-326CE5?logo=kubernetes&logoColor=white">
  <img alt="Kubebuilder" src="https://img.shields.io/badge/built%20with-Kubebuilder-326CE5?logo=kubernetes&logoColor=white">
  <img alt="API" src="https://img.shields.io/badge/API-security.vitistack.io%2Fv1alpha1-blue">
  <img alt="License" src="https://img.shields.io/badge/License-Apache%202.0-green.svg">
</p>

---

## 📖 Overview

`edgeguard-operator` introduces a single Custom Resource — **`EdgePolicy`** — that attaches a security and discovery policy to a Kubernetes `Service` of type `LoadBalancer` in the same namespace.

Its purpose is to **stop unwanted traffic at the very tip of the edge — as it enters the datacenter** — rather than after it has already reached the workloads inside. By discovering each guarded Service's ports and ingress IPs and reporting them upstream, the operator lets the edge enforce what should be allowed in before traffic crosses the datacenter boundary.

For each `EdgePolicy` the operator:

- 🔗 **Protects the target Service** with a finalizer, so the policy can react before the Service is deleted.
- 🔎 **Discovers** the Service's ports and load balancer ingress IPs (split into IPv4 / IPv6).
- 📡 **Reports** the discovered state to an external upstream API (whenever `spec.filter` or `spec.ddos` is set — `filter.enabled` is carried in the payload to signal whether discovery is on), enriched with the datacenter, any user-declared additional ports, an IPAM zone, and a credential resolved from a Kubernetes `Secret`. When a policy or its Service is removed, the operator **withdraws** the report with an HTTP `DELETE`.
- 🌍 **Declares a DDoS region policy** (`norway`) plus optional extra CIDR allowances, reported upstream.
- 🤖 **Can be created automatically** for every Service annotated with `ipam.vitistack.io/zone: inet` (see [Automatic EdgePolicy creation](#-automatic-edgepolicy-creation)).
- 🧭 **Surfaces everything on `.status`** as standard `metav1.Condition`s, visible with `kubectl get edgepolicies`.

Reconciliation is **idempotent** and tolerant: missing Secrets, missing upstream configuration, and transient upstream outages are surfaced on the status rather than crashing the reconcile loop.

> 🔗 **Dependency:** `edgeguard-operator` is designed to work alongside the [**vitistack/ipam-operator**](https://github.com/vitistack/ipam-operator). The IPAM operator provisions the LoadBalancer addressing and backs the upstream IPAM API that receives the port reports; the `ipam.vitistack.io/zone` and `ipam.vitistack.io/secret` Service annotations map to its zone and credential model.

---

## ⚙️ How it works

```mermaid
flowchart LR
    EP[EdgePolicy CR] -- targetRef --> SVC[LoadBalancer Service]
    SVC -- annotations --> SEC[(Secret: ipam cred)]
    OP{{edgeguard-operator}}
    EP --> OP
    SVC --> OP
    SEC --> OP
    OP -- finalizer + status --> EP
    OP -- "POST/DELETE  (if spec.filter or spec.ddos is set)" --> UP[(Upstream IPAM API<br/>vitistack/ipam-operator)]
```

1. An `EdgePolicy` references a `Service` by name via `spec.targetRef`.
2. The operator adds a finalizer to the Service and reads its ports and ingress IPs.
3. If `spec.filter` or `spec.ddos` is set, it resolves the IPAM credential + zone and **POSTs a port report** upstream (carrying `filter.enabled` to reflect whether discovery is on); when the policy or its Service goes away it sends a **`DELETE`** to withdraw it.
4. The policy `.status` reflects the outcome through the `Ready`, `IpamSecretReady`, and `UpstreamReady` conditions.

---

## 🧩 The `EdgePolicy` API

**Group / Version / Kind:** `security.vitistack.io/v1alpha1`, `Kind: EdgePolicy` (short name: `epol`)

### Spec fields

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `targetRef.apiVersion` | string (`v1`) | ✅ | API version of the target. Only `v1` is supported. |
| `targetRef.kind` | string (`Service`) | ✅ | Target kind. Only `Service` is supported. |
| `targetRef.name` | string | ✅ | Name of the target Service, in the **same namespace** as the policy. |
| `filter.enabled` | bool | ⬜ | Whether service port discovery is on. Reflected in the upstream report's `filter.enabled`. Defaults to `false` when omitted. Note: it is the presence of the `filter` block (not this flag) that drives upstream reporting — a report is still sent with `enabled: false` so the upstream tracks the current state. |
| `filter.additionalPortList` | []AdditionalPort | ⬜ | Extra user-declared ports reported upstream alongside the discovered Service ports (max 256). |
| `datacenter` | enum | ✅ | Availability zone the policy belongs to, reported upstream. One of `no-east-az1`, `no-east-az2`, `no-central-az1`, `no-central-az2`, `no-west-az1`, `no-north-az1`. |
| `ddos.enabled` | bool | ⬜ | Whether the DDoS geographic region policy is on. Reflected in the upstream report's `ddos.enabled`. Defaults to `false` when omitted. |
| `ddos.region` | enum | ⬜ | One of `norway`. |
| `ddos.additionalCidrList` | []CIDR | ⬜ | Extra IPv4/IPv6 CIDRs allowed regardless of region (max 256). Each entry must be a valid CIDR no wider than `/24` for IPv4 or `/56` for IPv6 (e.g. `192.0.2.0/23` or `2001:db8::/48` is rejected). |

**`AdditionalPort`** (each entry in `filter.additionalPortList`):

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `name` | string | ⬜ | Optional label for the port (max 63 chars). |
| `port` | int32 | ✅ | Port number, `0`–`65535`. |
| `protocol` | enum | ✅ | One of `TCP`, `UDP`, `ICMP`, `ESP`, `AH`, `SCTP`, `GRE`, `OSPF`, `IGMP`. |

> ℹ️ Validation rule: **at least one** of `filter` or `ddos` must be set.

### Example

```yaml
apiVersion: security.vitistack.io/v1alpha1
kind: EdgePolicy
metadata:
  name: my-edge-policy
  namespace: default
spec:
  targetRef:
    apiVersion: v1
    kind: Service
    name: my-service
  datacenter: no-east-az1
  filter:
    enabled: true
    additionalPortList:
      - name: ping
        port: 0
        protocol: ICMP
      - name: custom-app
        port: 8100
        protocol: TCP
  ddos:
    enabled: true
    region: norway
    additionalCidrList:
      - 192.0.2.0/24
      - 2001:db8::/56
```

### Target Service annotations

When `spec.filter` or `spec.ddos` is set, the operator reads these annotations from the **target Service**:

| Annotation | Purpose |
|------------|---------|
| `ipam.vitistack.io/zone` | Reported upstream as `ipamZone`. |
| `ipam.vitistack.io/secret` | Name of the `Secret` holding the IPAM credential. The special value `default` resolves to `ipam-system/default`; any other value resolves to a Secret of that name in the Service's own namespace. The credential is read from the Secret's **`secret`** data key. |

### 🤖 Automatic EdgePolicy creation

> **Note:** The controller respects the annotation `edgeguard.vitistack.io/auto-create: false`. When this annotation is present on a Service, the operator will **not** auto‑create an `EdgePolicy`, even if the Service has the `ipam.vitistack.io/zone: inet` annotation.

When `AUTO_CREATE_EDGEPOLICY` is enabled (the Helm chart enables it by default via `manager.autoCreateEdgePolicy: "true"`), the operator watches Services and, for every Service annotated with `ipam.vitistack.io/zone: inet`, creates an `EdgePolicy`:

- with the **same name** as the Service, in the **same namespace**;
- targeting that Service, with `filter.enabled: true`;
- with `spec.datacenter` built as `<country>-<region>-<az>` from the annotations of the **Node that actually runs the Service** — the Node of a backing Pod, taken from the Service's `EndpointSlice`s (ready endpoints preferred):

  ```yaml
  # Node
  metadata:
    annotations:
      vitistack.io/az: az1
      vitistack.io/country: "no"
      vitistack.io/region: central
  # => spec.datacenter: no-central-az1
  ```

The auto-created policy is labelled `edgeguard.vitistack.io/auto-created: "true"` and **owned by the Service** (controller owner reference):

- It is garbage collected when the Service is deleted (after the usual upstream withdrawal).
- It is deleted when the annotation is removed or changed from `inet`, and recreated if it is deleted while the Service still opts in.
- It is created once and not overwritten afterwards, so you can tune it (e.g. add `ddos` or `additionalPortList`).
- An existing `EdgePolicy` with the same name that is **not** owned by the Service is never modified or deleted.

If the Service has no endpoint running on a Node yet, or that Node is missing any of the three annotations, **nothing is created** and an `INFO` message is logged. Because the operator watches `EndpointSlice`s, creation is attempted again automatically when the Service's endpoints change (e.g. once its Pods are scheduled). A resulting datacenter that is not one of the allowed `spec.datacenter` values is rejected by the API server and logged.

> ℹ️ Reading the Node requires `get` on the cluster-scoped `nodes` resource, so this feature needs the default cluster-scoped RBAC (`rbac.namespaced: false`).

---

## 📊 Status & conditions

Check a policy at a glance:

```sh
kubectl get edgepolicies           # Target, Ready, Age
kubectl get epol -o wide           # + Reason, Secret, Upstream
```

The operator maintains three conditions on `.status.conditions`:

| Condition | Reason | Meaning |
|-----------|--------|---------|
| **Ready** | `ServiceProtected` | Finalizer present; Service is managed and (if `spec.filter` or `spec.ddos` is set) the last report was accepted upstream. |
| | `ServiceNotFound` | Target Service does not exist (yet). |
| | `ServiceTerminating` | Target Service is being deleted. |
| | `ServiceNotLoadBalancer` | Target Service is not of type `LoadBalancer`. |
| | `UpstreamReportIncomplete` | A required report field (the IPAM credential and/or a load balancer address) is missing, so the report was not sent — not ready until it resolves. |
| | `UpstreamReportPending` | With the status queue enabled, the report was accepted as a queued job and is still being polled for completion — not ready until it is confirmed. |
| | `UpstreamReportFailed` | The last upstream report failed transiently (connectivity, or a 5xx); a retry is pending. |
| | `UpstreamReportRejected` | The upstream refused the report with a 4xx; treated as terminal — not retried on the timer, and the identical payload is suppressed until the report content changes. |
| **IpamSecretReady** | `SecretResolved` | Credential resolved successfully. |
| | `SecretNotFound` | Referenced Secret does not exist (tolerated — empty credential). |
| | `SecretInvalid` | Secret exists but has no `secret` key (tolerated). |
| | `SecretNotConfigured` | Service has no `ipam.vitistack.io/secret` annotation. |
| **UpstreamReady** | *(absent)* | Healthy — reporting succeeded, or is intentionally disabled. |
| | `UpstreamNotConfigured` | `spec.filter` or `spec.ddos` is set but no `UPSTREAM_API_URL` is configured. |
| | `UpstreamReportIncomplete` | The report is missing a field the upstream requires — the IPAM credential (`ipamSecret`) and/or a load balancer address — so it was **not** sent. Clears once the credential resolves and the Service has an ingress IP. |
| | `UpstreamReportPending` | With the status queue enabled, the report was accepted as a **queued job** and the operator is polling its status URL for completion (one poll per reconcile — non-blocking). A transient in-progress state recorded alongside `.status.pendingReport`. |
| | `UpstreamReportFailed` | Configured, but the last report failed **transiently** (connectivity, or a `5xx`); a retry is pending. |
| | `UpstreamReportRejected` | The upstream refused the report with a **`4xx`** client error (or, with the status queue enabled, the queued job **failed**). Treated as **terminal**: the operator stops retrying on the timer and suppresses the identical payload (remembered via `.status.rejectedReportKey`), re-attempting only when the report content changes. The upstream's detail is surfaced on `.status.rejectedReportMessage` and in this condition's message. |

---

## 🔧 Configuration (environment variables)

The manager is configured with environment variables (each also has an equivalent CLI flag):

| Env var | Flag | Default | Description |
|---------|------|---------|-------------|
| `UPSTREAM_API_URL` | `--upstream-url` | *(empty)* | Base URL of the upstream API that receives port reports, e.g. `https://ipam-api.vitistack.io/v2`. When empty, policies with a `spec.filter` or `spec.ddos` block report `UpstreamReady=False/UpstreamNotConfigured`. |
| `UPSTREAM_REPORTING_DISABLED` | `--disable-upstream-reporting` | `false` | When truthy (`1`, `t`, `true`, …), upstream reporting is **disabled**: every report is treated as successfully delivered without any outbound call, and no failure condition is raised. **Takes precedence over `UPSTREAM_API_URL`.** |
| `UPSTREAM_INSECURE_SKIP_VERIFY` | `--upstream-insecure-skip-verify` | `false` | When truthy, **skips upstream TLS certificate verification**. For trusted dev/test mirrors with self-signed certificates only — **do not enable in production**. Prefer mounting a CA bundle (see the Helm chart's `manager.caBundle`). |
| `UPSTREAM_REPORTING_STATUS_QUEUE` | `--upstream-reporting-status-queue` | `false` | When truthy, enables the **asynchronous status queue**: an accepted report (or withdrawal) is not treated as final — the upstream returns a status URL that the operator polls **non-blocking** (one poll per reconcile) until the queued job reports completion (success) or failure. Ignored when reporting is disabled. See [Reporting status queue](#-reporting-status-queue-async). |
| `UPSTREAM_REPORTING_STATUS_QUEUE_POLL_INTERVAL` | `--upstream-reporting-status-queue-poll-interval` | `2s` | Delay before the controller polls a queued job's status URL again while it is still pending (Go duration, e.g. `2s`, `500ms`). Each reconcile performs a single poll and requeues after this interval, so a worker is never held waiting. An unset/invalid value falls back to the default. Only used when the status queue is enabled. |
| `AUTO_CREATE_EDGEPOLICY` | `--auto-create-edgepolicy` | `false` (chart: `true`) | When truthy, an `EdgePolicy` is created automatically for every Service annotated with `ipam.vitistack.io/zone: inet`. See [Automatic EdgePolicy creation](#-automatic-edgepolicy-creation). Set via the chart's `manager.autoCreateEdgePolicy`. |
| `UPSTREAM_REPORTING_STATUS_QUEUE_POLL_TIMEOUT` | `--upstream-reporting-status-queue-poll-timeout` | `30s` | **Deprecated / no-op.** Queued jobs are now polled non-blocking by the controller (one poll per reconcile, requeued at the poll interval until terminal), so there is no per-attempt timeout budget. Retained only so existing manifests and flags keep parsing; it has no effect. |

### Reporting modes at a glance

| Configuration | Behavior | `UpstreamReady` |
|---------------|----------|-----------------|
| `UPSTREAM_REPORTING_DISABLED=true` | No-op; reports treated as delivered | *(absent — healthy)* |
| `UPSTREAM_API_URL` set | Real HTTP `POST` / `DELETE` | *(absent — healthy)* |
| Neither set (with `spec.filter` or `spec.ddos` set) | Report skipped | `UpstreamNotConfigured` |

> **Transient** failures (DNS, connectivity, `5xx`) are **soft**: they are logged at `INFO`, surfaced as `UpstreamReportFailed` (which also drives `Ready=False`), and requeued for retry on a timer — not raised as a hard reconcile error. Observed ports are not persisted on failure, so the retry re-sends the same payload.
>
> A **`4xx`** response is treated as **terminal** (`UpstreamReportRejected`, also `Ready=False`): retrying the same payload will not help, so the operator does **not** requeue on the timer. It also **remembers the rejected report** (by its `Idempotency-Key`) on `.status.rejectedReportKey` and **suppresses re-sending that identical payload** on subsequent reconciles and Service events — it re-attempts only once the report content actually changes (which yields a different key), or clears the memory when a report is accepted. The upstream's rejection detail is persisted on `.status.rejectedReportMessage` and echoed in the `UpstreamReady` condition message, so the reason is visible directly on the CR. During deletion, a `4xx` on the withdrawal is skipped rather than retried, so a rejected withdrawal never blocks the object from deleting.
>
> With the **status queue** enabled (`UPSTREAM_REPORTING_STATUS_QUEUE=true`), an accepted submission only means the job was *queued*: the operator records the returned status URL on `.status.pendingReport` and polls it **non-blocking** — one poll per reconcile, requeued at the poll interval — until it reports success or failure, so a reconcile worker is never held waiting. A **failed job** is mapped to the same terminal `UpstreamReportRejected` path (its message surfaced on `.status.rejectedReportMessage`); a transient poll error (`5xx` on the status `GET`) is requeued and the stored status URL is re-polled on the next reconcile. See [Reporting status queue](#-reporting-status-queue-async).

---

## 📡 Upstream reporting contract

When `spec.filter` or `spec.ddos` is set and the report content changes (ports/IPs, the `filter.enabled` flag, or the DDoS region policy), the operator sends a report; when the policy or its target Service is removed, it withdraws it:

```
POST   <UPSTREAM_API_URL>     # add / update
DELETE <UPSTREAM_API_URL>     # withdraw on removal
Content-Type: application/json
Idempotency-Key: <sha256 hash>
```

### Payload

```json
{
  "clusterId": "<UID of the kube-system namespace>",
  "edgePolicyNamespaceId": "<UID of the policy's namespace>",
  "edgePolicyId": "<UID of the EdgePolicy object>",
  "serviceName": "my-service",
  "datacenter": "no-east-az1",
  "ipamZone": "inet",
  "ipamSecret": "<resolved credential>",
  "ipv4Addresses": ["203.0.113.10"],
  "ipv6Addresses": ["2001:db8::10"],
  "filter": {
    "enabled": true,
    "observedPorts": [{ "name": "https", "port": 443, "protocol": "TCP" }],
    "additionalPorts": [{ "name": "ping", "port": 0, "protocol": "ICMP" }]
  },
  "ddos": {
    "enabled": true,
    "region": "norway",
    "additionalCidrList": ["192.0.2.0/24", "2001:db8::/56"]
  }
}
```

- `filter` is **always present**: a policy with no `filter` block reports it disabled (`enabled: false`), mirroring how `ddos` is always sent. `filter.enabled` reflects `spec.filter.enabled` (whether discovery is on) and does **not** gate reporting — a report is sent whenever `spec.filter` or `spec.ddos` is present and its content changes, including with `filter.enabled: false`, so the upstream always tracks the current state. It is part of the `Idempotency-Key`, so toggling it produces a fresh report.
- `filter.observedPorts` are the ports discovered on the target Service (TCP/UDP/SCTP).
- `filter.additionalPorts` are the user-declared ports from `spec.filter.additionalPortList`, always present and serialized as `[]` when none are declared.
- `ddos` mirrors `spec.ddos` and is **always present**: a policy with no `ddos` block reports it disabled (`enabled: false`, `additionalCidrList: []`), mirroring how `filter` is always sent. `ddos.enabled` reflects `spec.ddos.enabled`, `ddos.region` the permitted region (**omitted** from the payload when unset), and `ddos.additionalCidrList` the extra allowed CIDRs — always serialized as `[]` when none are declared. The whole `ddos` block is part of the `Idempotency-Key`, so any change to it produces a fresh report.
- The `DELETE` payload is reconstructed from the policy's last observed status plus the datacenter and additional ports, and **carries the IPAM credential** (`ipamSecret`) — the upstream requires it to authorize the withdrawal. It is resolved best-effort from the target Service's annotations; if the Service is already gone, `ipamSecret` and `ipamZone` are omitted.

> ⚠️ **Required fields.** Every `POST` and `DELETE` must carry the IPAM credential (`ipamSecret`) **and** at least one load balancer address (`ipv4Addresses` or `ipv6Addresses`). If either is missing the operator does **not** send the request:
> - For a `POST`, the policy is marked `UpstreamReady=False/UpstreamReportIncomplete` (and `Ready=False` for the same reason) and the report is retried (observed ports are not persisted) until the credential resolves and the Service has an ingress IP.
> - For a `DELETE`, an incomplete withdrawal is skipped rather than sent — so a policy whose credential can no longer be resolved is never blocked from deleting.

### 🔑 The `Idempotency-Key` header

Every report carries an **`Idempotency-Key`** HTTP header so the upstream can safely deduplicate retries and duplicates:

- The key is a **SHA-256 hash** derived only from the **dedupe-relevant content**: the service name, the datacenter, the discovered ports, the additional ports, the DDoS region policy, and the load balancer IPs.
- Fields that don't change the *meaning* of the report — `clusterId`, `edgePolicyNamespaceId`, `edgePolicyId`, `ipamZone`, and `ipamSecret` — are **deliberately excluded**. Rotating a credential alone will not defeat deduplication.
- Two reports describing the same content produce the **same key**, so an upstream that honors the header can treat a retried or duplicate request (e.g. one re-sent after a reconcile conflict or a transient failure) as the **same request** and ignore it.

> The operator uses report-before-persist ordering: it sends upstream *before* writing `.status.observedPorts`. In the rare crash window between a successful POST and the status write, the same report may be sent again on restart — the `Idempotency-Key` is what makes that safe. **The upstream must honor the header for exactly-once semantics.**

> 🔒 Security note: the resolved IPAM credential is serialized into the `ipamSecret` field of the outbound payload but is **never logged** — the controller's report log line records only counts, not the credential.

### 🔁 Reporting status queue (async)

By default an accepted (`2xx`) report is final. When `UPSTREAM_REPORTING_STATUS_QUEUE=true`, reporting becomes **two-phase**: the upstream enqueues the report as a job and the operator polls for its outcome **non-blocking** — it records the job on the CR status and does a single poll per reconcile, so a worker is never held waiting on the upstream. Withdrawals (`DELETE`) are handled the same way, with the finalizer held until the withdrawal job completes.

1. **Submit** — the `POST`/`DELETE` returns `2xx` with a status URL in the body:

   ```json
   { "statusUrl": "https://ipam-api.vitistack.io/jobs/9f3c1a2e", "jobId": "9f3c1a2e" }
   ```

   An empty/absent `statusUrl` means the upstream completed the report synchronously — it is treated as immediate success. Otherwise the job is recorded on `.status.pendingReport` (or `.status.pendingWithdrawal` for a `DELETE`).

2. **Poll** — once per reconcile the operator `GET`s the stored status URL and then requeues after `UPSTREAM_REPORTING_STATUS_QUEUE_POLL_INTERVAL` (default `2s`) while the job is still pending — there is no per-attempt timeout budget, so polling continues across reconciles until the job reaches a terminal state:

   ```json
   { "status": "completed", "message": "Ports reported successfully" }
   ```

   The `status` is matched case-insensitively. Recognized terminal values:
   - **success** → `completed`, `complete`, `succeeded`, `success`, `done`
   - **failure** → `failed`, `failure`, `error`, `rejected`, `cancelled`, `canceled`
   - anything else (`pending`, `running`, `queued`, …) requeues and is polled again on the next reconcile.

Outcome mapping (reuses the existing status machinery):

| Poll result | Treated as | Status |
|-------------|-----------|--------|
| terminal **success** | report accepted | `UpstreamReady` cleared (healthy); `.status.pendingReport` cleared |
| terminal **failure** | **terminal rejection** | `UpstreamReportRejected`; `message` persisted on `.status.rejectedReportMessage` |
| transient poll error (`5xx`) | transient | requeued; the stored status URL is re-polled on the next reconcile |
| status URL returns `4xx` | terminal rejection | `UpstreamReportRejected` |

> **Note:** the field names (`statusUrl`/`jobId`/`status`/`message`) and the recognized status values are the operator's assumed contract (marked `TODO(user)` in `internal/upstream/http_reporter.go`). Align them with your real upstream API. A failed job is mapped to a **terminal** rejection by default; if your job failures are usually transient, change that mapping in `PollReport` (`internal/upstream/http_reporter.go`).

---

## 🚀 Getting Started

### Prerequisites
- Go **v1.27.5+**
- Docker **17.03+**
- kubectl **v1.31+**
- Access to a Kubernetes **v1.31+** cluster — required because the API contract uses **CEL validation rules** (`x-kubernetes-validations`), which need CRD validation expressions that are GA from Kubernetes 1.31.
- The [**vitistack/ipam-operator**](https://github.com/vitistack/ipam-operator) deployed in the cluster (provides the upstream IPAM API and LoadBalancer addressing this operator reports to).

### Deploy to a cluster

```sh
# 1. Build and push the manager image
make docker-build docker-push IMG=<some-registry>/edgeguard-operator:tag

# 2. Install the CRDs
make install

# 3. Deploy the controller (configure upstream reporting as needed)
make deploy IMG=<some-registry>/edgeguard-operator:tag
```

Configure upstream reporting on the Deployment by setting the environment variables above on the `manager` container, e.g. `UPSTREAM_API_URL` or `UPSTREAM_REPORTING_DISABLED=true`.

### Try it out

```sh
kubectl apply -k config/samples/
kubectl get epol -o wide
```

### Uninstall

```sh
kubectl delete -k config/samples/   # remove sample CRs
make uninstall                       # remove CRDs
make undeploy                        # remove the controller
```

---

## 🛠️ Development

```sh
make manifests   # regenerate CRDs/RBAC from markers (after editing *_types.go)
make generate    # regenerate DeepCopy methods
make lint        # run golangci-lint
make test        # run unit tests (envtest: real K8s API + etcd)
make run         # run locally against your current kubeconfig context
```

Tests use **Ginkgo + Gomega**; see `internal/controller/suite_test.go` for the envtest setup.

### Project layout

```
cmd/main.go                        Manager entry point & flag/env wiring
api/v1alpha1/edgepolicy_types.go   EdgePolicy CRD schema (+kubebuilder markers)
internal/controller/               Reconciliation logic
internal/upstream/                 Upstream Reporter (HTTP + no-op) & port report
config/                            Kustomize manifests (CRDs, RBAC, samples)
```

---

## 📦 Distribution

**YAML bundle:**

```sh
make build-installer IMG=<some-registry>/edgeguard-operator:tag
kubectl apply -f https://raw.githubusercontent.com/<org>/edgeguard-operator/<tag>/dist/install.yaml
```

**Helm chart:**

The chart lives at `chart/edgeguard-operator`:

```sh
helm install edgeguard ./chart/edgeguard-operator \
  --namespace edgeguard-system --create-namespace \
  --set manager.image.repository=<some-registry>/edgeguard-operator \
  --set manager.image.tag=<tag>
```

Notable values (see `chart/edgeguard-operator/values.yaml`):

- **`manager.upstream`** — upstream reporting configuration, rendered into the `UPSTREAM_*` environment variables: `apiUrl`, `reportingDisabled`, `insecureSkipVerify`, and the status queue (`reportingStatusQueue`, `reportingStatusQueuePollInterval`, and the deprecated no-op `reportingStatusQueuePollTimeout`). Use `manager.env` for any additional variables.
- **`manager.caBundle`** — mount a CA certificate bundle from a ConfigMap so the manager can verify TLS against an upstream signed by an internal/corporate CA (preferred over `UPSTREAM_INSECURE_SKIP_VERIFY`):

  ```sh
  --set manager.caBundle.enabled=true \
  --set manager.caBundle.configMapName=nhn-certbundle   # your ConfigMap
  ```

  You create the ConfigMap (with key/file `caBundle.fileName`, default `nhn-certbundle.crt`) in the release namespace; the chart mounts it at `caBundle.mountPath` (default `/etc/ssl/certs/nhn-certbundle.crt`).
- **`crd.enabled` / `crd.keep`** — install the `EdgePolicy` CRD with the chart and keep it on uninstall.

**Argo CD:**

The chart is also published as an OCI artifact and can be deployed with an Argo CD `Application`:

```yaml
apiVersion: argoproj.io/v1alpha1
kind: Application
metadata:
  name: edgeguard-operator
  namespace: argocd
spec:
  destination:
    namespace: edgeguard-operator
    server: https://kubernetes.default.svc
  project: default
  source:
    helm:
      parameters:
      - name: manager.caBundle.enabled
        value: "true"
      valueFiles:
      - values.yaml
    path: .
    repoURL: oci://ncr.sky.nhn.no/ghcr/vitistack/helm/edgeguard-operator
    targetRevision: 1.*
  syncPolicy:
    automated:
      prune: true
      selfHeal: true
    syncOptions:
    - CreateNamespace=true
```

Run `make help` for the full list of targets. More context is in the [Kubebuilder Documentation](https://book.kubebuilder.io/introduction.html).

---

## 📄 License

Copyright 2026.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
