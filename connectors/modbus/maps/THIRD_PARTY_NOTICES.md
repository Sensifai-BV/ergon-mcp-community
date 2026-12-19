# Third-Party Notices — Modbus Register Maps

This directory stores declarative, statically validated read-only Modbus device register maps (`sensifai.modbus.map.v1`).

## Provenance and Trust Tiers (`x_status`)

- `sil-fixture`: Deterministic Software-in-the-Loop fixture validated against `sil/sim-ot`.
- `bench-verified`: Verified against a physical PLC/meter/drive on an authorized bench.
- `vendor-doc`: Transcribed from official manufacturer Modbus register tables; pending bench verification.
- `community-unverified`: Uncalibrated starter template or community-submitted map; verify scaling, word/byte order (`ABCD`/`DCBA`/`BADC`/`CDAB`), and register offsets before field deployment.

## License & Attribution Rules

1. Maps curated directly by Sensifai Engineering in this repository are distributed under `Apache-2.0`.
2. Any imported third-party register maps adapted from `nobrega8/mbmap-library` (`CC0-1.0`) or `proxus-io/modbus-register-maps` (`Apache-2.0` tooling / `CC-BY-4.0` register definitions) MUST preserve their exact upstream `license`, `profile_origin`, and non-empty `source_attribution` fields in YAML and add a notice entry below.
3. The schema validator (`sensifai-modbus-map`) rejects `CC-BY*` profiles lacking non-empty `source_attribution` metadata.
