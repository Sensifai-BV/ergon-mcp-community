# Licensing (ADR-017)

| Part of the repository | Licence | SPDX |
|---|---|---|
| Everything outside `ee/` (Community edition: Rust crates, Go OPC UA connector, scripts, docs) | Business Source License 1.1 (see `LICENSE`) | `BUSL-1.1` |
| `ee/` (Enterprise edition) | Sensifai commercial licence | `LicenseRef-Sensifai-Commercial` |
| `connectors/modbus/maps/*.yaml` (device register maps) | Kept permissive (as declared in each file) so maps can be shared and contributed freely | `Apache-2.0` (per file) |
| `sil/` lab fixtures and simulator (never shipped) | Apache-2.0 | `Apache-2.0` |

## In plain terms

- **Free:** evaluation, development, testing, education, research, and production use by non-commercial organisations.
- **Paid:** any production use by or for a commercial organisation needs a commercial licence from Sensifai.
- **Later:** each version becomes Apache-2.0 four years after its first public release.
- Describe the product as **source-available**. It is not "open source" in the OSI sense.

## Rules for contributors and dependencies

- External contributions require a signed Contributor License Agreement.
- Third-party dependencies must stay permissive (MIT/Apache/BSD/ISC/Zlib/Unicode). GPL/AGPL/SSPL/BUSL/EPL/MPL dependencies are rejected by `scripts/ci/check-architecture-and-licenses.py` and `deny.toml`.
