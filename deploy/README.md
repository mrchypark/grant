# `deploy/` — Kubernetes & Container Deployment Manifests

`deploy/` contains base Kubernetes manifests and environment overlays for `grant` and its companion services.

- **Base Manifests**: [k8s](k8s) (StatefulSets, ConfigMaps, Services for `grant` and `rauthy`)
- **Overlays**: [overlays](overlays) (`production`, `ephemeral`, `standalone`, `standalone-nopvc`, `private-runtime`, `ied`)
- **Chaos Testing**: [chaos-mesh](chaos-mesh/README.md)
- **IdP Launchers**: [rauthy](rauthy), [rauthy-launcher](rauthy-launcher)

Run `sh scripts/verify-rhiza-deployment.sh` after editing deployment manifests.
This checks direct-ha, ephemeral, production and IED. For Rhiza `v0.49.2` Operator NoPVC deployments with VersityGW S3 and scheduled logical backups, see [rhiza-operator-nopvc](overlays/rhiza-operator-nopvc/README.md).

### New direct HA only

Render with `kubectl kustomize deploy/overlays/direct-ha`. This opt-in three-voter
example uses a separate grant-direct-ha namespace and omits the shared ingress.
[archive.env.example](overlays/direct-ha/archive.env.example) feeds the voter
ConfigMap. Keep both settings on every voter and consensus learner for the
cluster lifetime. Do not apply to an existing cluster, single node or legacy restore.

Before bootstrap, choose a unique RHIZA_CLUSTER_ID and provision fresh identities,
empty data directories and a never-used RHIZA_OBJSTORE_PREFIX on storage supporting
conditional writes. Supply RHIZA_CLUSTER_MEMBERS (three grant-voter-0 through -2
identities with matching public keys and grant-headless peer DNS), RHIZA_PEER_TOKENS
and a distinct RHIZA_ADMIN_TOKEN in grant-rhiza-storage alongside the object store
settings. Provision the base application and IdP secrets separately. Do not mix
GRANT_* topology aliases into the Secrets. This is a render example, not an
in-place upgrade or automatic empty-WAL voter replacement procedure.
