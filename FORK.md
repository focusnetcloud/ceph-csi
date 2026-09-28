# FocusNet Ceph-CSI fork

This repository is FocusNet's Ceph-CSI source fork on GitHub. Fork image
releases use the existing GitLab pipeline, not GitHub Releases.

## Fork differences

- OpenBao Transit envelope encryption via the `openbao-transit` KMS provider,
  with projected service-account JWT authentication and verified TLS.
- Security updates to the Go toolchain, runtime dependencies and container
  setuptools package.
- RBD snapshot restore preserves the snapshot's KMS lifetime; hashed encrypted
  device mapper names avoid truncated cryptsetup DM-UUIDs.
- GitLab release builds with SBOM generation, vulnerability scanning and
  signed Harbor images, as described below.

## Upstream base

- Upstream: <https://github.com/ceph/ceph-csi>
- Release: `v3.17.1`
- Commit: `e18ce8c76a24871d9abe905540d40bb80d0c40e1`
- Maintenance branch: `focusnet/v3.17.1-openbao-transit`

Production changes must remain a small, reviewable patch series over the pinned
upstream release. Do not merge the upstream `devel` branch into the maintenance
branch. Future upgrades should create a new branch from a reviewed upstream
release tag and reapply the FocusNet patches.

## Build and release

[GitLab CI](.gitlab-ci.yml) runs the focused KMS race tests and vet checks,
then builds the `cephcsi` binary from vendored dependencies and verifies its
embedded version and commit. GitLab SAST and dependency scanning run in the
test stage. Tags matching `v3.17.1-focusnet.N` or `v3.17.1-focusnet.N-rc.N`
(numeric `N`) also run the complete upstream `make test` set; only final tags
publish images.

Before creating a release tag, configure these protected CI/CD variables:

- `HARBOR_USERNAME` and `HARBOR_PASSWORD` for the release repository;
- `COSIGN_PRIVATE_KEY` and `COSIGN_PUBLIC_KEY` as file-type variables; and
- `COSIGN_PASSWORD` as a masked variable for the encrypted private key.

Protect release tags matching `v3.17.1-focusnet.*` in GitLab. In Harbor, grant
the CI identity push access to `harbor.cloud.focusnet.de/ceph-csi/ceph-csi`,
enable tag immutability for that pattern, and deny artifact deletion to the CI
identity.

A final release tag builds `deploy/cephcsi/image/Dockerfile` for `linux/amd64`
and pushes a commit-addressed candidate. The pipeline retains a CycloneDX SBOM,
blocks on HIGH or CRITICAL Trivy findings, signs and verifies the digest with
Cosign, and only then promotes it to the immutable release tag. The repository,
tag, commit, digest, scan, SBOM, and signature verification are retained as CI
artifacts.

Deployments must reference the published image by digest, not by a mutable tag.
Publishing source on GitHub does not publish fork images there or change
access requirements for the GitLab pipeline or Harbor registry.

## OpenBao Transit configuration contract

The fork uses the stable provider name `openbao-transit`. Configure
the KMS entry with all of the following fields:

```yaml
encryptionKMSType: "openbao-transit"
vaultAddress: "https://openbao.example.com:8200"
vaultAuthPath: "/v1/auth/<cluster-auth-mount>/login"
vaultRole: "ceph-csi-transit"
vaultNamespace: "customers/<tenant>"
vaultTransitPath: "rbd-kek"
vaultTransitKey: "cluster-<cluster_id>-volume-kek"
vaultTokenPath: "/run/secrets/tokens/oidc-token"
vaultCAVerify: "true"
vaultCAFromSecret: "vault-ca"
```

Every field is mandatory and must be a non-empty string of at most 4 KiB
without surrounding whitespace. Unknown fields fail provider initialization.
`vaultAddress` must be an HTTPS origin, `vaultCAVerify` must be `"true"`, and
the Secret data passed to the KMS must contain no more than 1 MiB of CA
certificates under the key named by `vaultCAFromSecret`.

`vaultTokenPath` must point to the projected service-account JWT. Its configured
audience must be `ceph-csi-kms`. The provider reads this file for each
login and never falls back to the default Kubernetes service-account token.
Volume IDs are limited to 4 KiB, plaintext DEKs and decoded plaintext responses
to 64 KiB, and Transit ciphertexts to 128 KiB; all must be non-empty.

## Security

Never commit Harbor credentials, OpenBao tokens, projected JWTs, plaintext
DEKs, Transit ciphertexts, or customer key material. Security fixes from
upstream must be assessed and backported promptly.
