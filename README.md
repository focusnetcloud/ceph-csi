# Focusnet Ceph-CSI

Focusnet's fork of [Ceph-CSI](https://github.com/ceph/ceph-csi), based on
upstream **v3.17.1**, adds OpenBao Transit envelope encryption and targeted
maintenance fixes. Ceph-CSI provides Kubernetes storage integration with Ceph.

## What's different

- **OpenBao Transit:** envelope encryption with projected service-account JWT
  authentication, verified TLS, strict configuration and bounded inputs.
- **RBD fixes:** preserve KMS lifetime during snapshot restore and avoid
  cryptsetup DM-UUID truncation with hashed mapper names.
- **Security updates:** refreshed Go toolchain, runtime dependencies and
  container packages.
- **Release tooling:** GitLab builds with vulnerability scanning, SBOMs and
  signed container images.

## Configuration and releases

See [FORK.md](FORK.md) for the OpenBao configuration contract, upstream base,
maintenance policy and release process.

Fork images are published through GitLab CI to the Harbor registry documented
there; registry access requirements still apply. Publishing this source on
GitHub does not publish images to GitHub. Deploy fork images by digest.
Upstream Ceph-CSI images do **not** include these fork-specific changes.

## Upstream documentation

These links are pinned to the upstream v3.17.1 baseline. Its compatibility and
support statements describe upstream Ceph-CSI, not independent validation or
support of this fork.

- [RBD deployment](https://github.com/ceph/ceph-csi/blob/v3.17.1/docs/rbd/deploy.md)
- [CephFS deployment](https://github.com/ceph/ceph-csi/blob/v3.17.1/docs/cephfs/deploy.md)
- [Compatibility and support matrix](https://github.com/ceph/ceph-csi/blob/v3.17.1/README.md#support-matrix)
- [Development guide](https://github.com/ceph/ceph-csi/blob/v3.17.1/docs/development-guide.md)
- [Coding guidelines](https://github.com/ceph/ceph-csi/blob/v3.17.1/docs/coding.md)
- [Upstream community](https://github.com/ceph/ceph-csi/blob/v3.17.1/README.md#contact)

Local [documentation](docs/) and [examples](examples/) are also available.

## Attribution and license

This fork builds on the work of the Ceph-CSI contributors and retains the
upstream copyright notices. Licensed under the [Apache License 2.0](LICENSE).
