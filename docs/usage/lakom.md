# Introduction

Lakom is kubernetes admission controller which purpose is to implement
[cosign](https://github.com/sigstore/cosign) image signature verification with
public cosign key. It also takes care to resolve image tags to sha256 digests. A
built-in cache mechanism can be enabled to reduce the load toward the OCI
registry.

## Flags

Lakom admission controller is configurable via command line flags. The trusted
cosign public keys and the associated algorithms associated with them are set
viq configuration file provided with the flag `--lakom-config-path`.

| Flag Name | Description | Default Value |
| ---------- | ----------- | ------------- |
| `--bind-address` | Address to bind to | "0.0.0.0" |
| `--cache-refresh-interval` | Refresh interval for the cached objects | 30s |
| `--cache-ttl` | TTL for the cached objects. Set to 0, if cache has to be disabled | 10m0s |
| `--contention-profiling` | Enable lock contention profiling, if profiling is enabled | false |
| `--health-bind-address` | Bind address for the health server | ":8081" |
| `-h`, `--help` | help for lakom | |
| `--insecure-allow-insecure-registries` | If set, communication via HTTP with registries will be allowed. | false |
| `--insecure-allow-untrusted-images` | If set, the webhook will just return warning for the images without trusted signatures. | false |
| `--kubeconfig` | Paths to a kubeconfig. Only required if out-of-cluster. | |
| `--lakom-config-path` | Path to file with lakom configuration containing cosign public keys used to verify the image signatures | |
| `--metrics-bind-address` | Bind address for the metrics server | ":8080" |
| `--port` | Webhook server port | 9443 |
| `--profiling` | Enable profiling via web interface host:port/debug/pprof/ | false |
| `--tls-cert-dir` | Directory with server TLS certificate and key (must contain a tls.crt and tls.key file | |
| `--use-only-image-pull-secrets` | If set, only the credentials from the image pull secrets of the pod are used to access the OCI registry. Otherwise, the node identity and docker config are also used. | false |
| `--version` | prints version information and quits; --version=vX.Y.Z... sets the reported version | |

## Lakom Cosign Public Keys Configuration File

Lakom cosign public keys configuration file should be YAML or JSON formatted. It
can set multiple trusted keys, as each key must be given a name. The supported
types of public keys are `RSA`, `ECDSA` and `Ed25519`. The `RSA` keys can be
additionally configured with a signature verification algorithm specifying the
scheme and hash function used during signature verification. As of now `ECDSA`
and `Ed25519` keys cannot be configured with specific algorithm.

```yaml
publicKeys:
- name: example-public-key
  algorithm: RSASSA-PSS-SHA256
  key: |-
    -----BEGIN PUBLIC KEY-----
    MFwwDQYJKoZIhvcNAQEBBQADSwAwSAJBAPeQXbIWMMXYV+9+j9b4jXTflnpfwn4E
    GMrmqYVhm0sclXb2FPP5aV/NFH6SZdHDZcT8LCNsNgxzxV4N+UE/JIsCAwEAAQ==
    -----END PUBLIC KEY-----
```

Here:

- `name` is logical human friendly name of the key.
- `algorithm` is the algorithm that has to be used to verify the signature, see [Supported RSA Signature Verification Algorithms](#supported-rsa-signature-verification-algorithms) for the list of supported algorithms.
- `key` is the cryptographic public key that will be used for image signature validation.

### Supported RSA Signature Verification Algorithms

- `RSASSA-PKCS1-v1_5-SHA256`: uses `RSASSA-PKCS1-v1_5` scheme with `SHA256` hash func
- `RSASSA-PKCS1-v1_5-SHA384`: uses `RSASSA-PKCS1-v1_5` scheme with `SHA384` hash func
- `RSASSA-PKCS1-v1_5-SHA512`: uses `RSASSA-PKCS1-v1_5` scheme with `SHA512` hash func
- `RSASSA-PSS-SHA256`: uses `RSASSA-PSS` scheme with `SHA256` hash func
- `RSASSA-PSS-SHA384`: uses `RSASSA-PSS` scheme with `SHA384` hash func
- `RSASSA-PSS-SHA512`: uses `RSASSA-PSS` scheme with `SHA512` hash func

### Supported Resources for Verification

By default, Lakom validates only `Pod` resources in the clusters that it covers.
However, it also has the capabilities to validate the following Gardener specific resources:

- `core.gardener.cloud/v1.ControllerDeployments`
- `seedmanagement.gardener.cloud/v1alpha1.Gardenlets`
- `operator.gardener.cloud/v1alpha1.Extensions`

> [!IMPORTANT]
> When deploying Lakom via the helm chart in `/charts/lakom`, the `admissionConfig.rules` key
> can be fully customized to include any of the listed resources above.
> Make sure that they are registered with the same group & versions as the ones listed above.
> Any difference will cause Lakom to skip validation and approve the request,
> making it a security risk.

## Monitoring

Lakom exposes Prometheus metrics on the `--metrics-bind-address` port (`:8080` by default). Each lakom
deployment flavour is integrated with the Gardener monitoring stack
([logging-and-monitoring](https://github.com/gardener/gardener/blob/master/docs/extensions/logging-and-monitoring.md)):
a `ServiceMonitor` registers the metrics endpoint with the appropriate Prometheus (`shoot`, `seed` or
`garden`), and a `PrometheusRule` plus a Plutono dashboard (`ConfigMap` labelled
`dashboard.monitoring.gardener.cloud/<type>`) are deployed next to it.

The seed-class lakom runs in the seed's `kube-system` namespace. That namespace is not reconciled by the
gardener-resource-manager NetworkPolicy controllers, so the extension additionally deploys a dedicated
egress `NetworkPolicy` (in the `garden` namespace) that lets the seed Prometheus scrape the lakom metrics
endpoint - the `from-all-seed-scrape-targets` Service annotation alone is inert for `kube-system`.

> [!NOTE]
> Seed monitoring is only provided when lakom is deployed to the seed as a seed-class extension, i.e.
> `shoot-lakom-service` is listed in the Seed's `spec.extensions`. The legacy seed bootstrap controller
> (used when it is not listed) does not deploy any monitoring resources.

Two classes of metrics are relevant:

- **Lakom's own metrics** (`lakom_admission_controller_*`): what lakom did internally - tag resolutions,
  signature checks, cache hit/miss and their error counts. These are collected and dashboarded/alerted for
  **all** flavours (shoot, seed, garden).
- **kube-apiserver dynamic-admission metrics** (`apiserver_admission_webhook_*`): how the kube-apiserver
  experienced the lakom webhook - rejection counts (including `error_type="calling_webhook_error"`, i.e.
  the `Fail`-policy webhook could not be reached and admission was blocked), apiserver&rarr;webhook
  round-trip duration, and request volume. These are emitted by the kube-apiserver, not by lakom.

> [!NOTE]
> The apiserver dynamic-admission panels and alert are included **only on the shoot and garden
> dashboards**, and they only cover webhooks called by an apiserver that Gardener's monitoring scrapes.
>
> Gardener does not scrape the kube-apiserver of the runtime and seed clusters themselves (on managed
> clusters it is often not even reachable), so for the **seed** and **garden-runtime** flavours only lakom's
> own metrics are available. Their `LakomDown` and error-rate alerts still detect an unavailable or failing
> lakom, but a webhook that is healthy yet unreachable *from the apiserver* (e.g. due to a NetworkPolicy
> regression on the webhook port) is not detected. Closing this gap would require an upstream Gardener
> change (scraping the runtime/seed kube-apiserver's admission metrics).
