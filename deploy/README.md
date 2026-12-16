# `deploy/` — Kubernetes & Container Deployment Manifests

`deploy/` contains base Kubernetes manifests and environment overlays for `grant` and its companion services.

- **Base Manifests**: [k8s](k8s) (StatefulSets, ConfigMaps, Services for `grant` and `rauthy`)
- **Overlays**: [overlays](overlays) (`production`, `ephemeral`, `standalone`, `standalone-nopvc`, `private-runtime`, `ied`)
- **Chaos Testing**: [chaos-mesh](chaos-mesh/README.md)
- **IdP Launchers**: [rauthy](rauthy), [rauthy-launcher](rauthy-launcher)

Run `sh scripts/verify-rhiza-deployment.sh` after editing deployment manifests.
This checks ephemeral, production and IED only. The [legacy Operator overlay](../docs/rhiza-operator.md) remains at its original path for existing consumers; do not deploy it with the current SDK.
