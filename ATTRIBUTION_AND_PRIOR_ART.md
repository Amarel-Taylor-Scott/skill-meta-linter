# Attribution, Prior Art, and Originality Notice

This repository contains **original, clean-room Python standard library implementations** released under the MIT License (`LICENSE`). No third-party source code is copied or vendored into `src/` or `config/`.

| Concept Used | Foundational Author(s) / Standard | Reference | Our Implementation |
| :--- | :--- | :--- | :--- |
| Immutable SHA Pinning (Supply-Chain Hardening) | OpenSSF Scorecard; SLSA framework | OpenSSF Action pinning & digest guidance | `SML-URL-001` and `SML-ACT-001` enforcing full commit SHA / `@sha256:` pinning. |
| SPDX & Open-Source License Identification | Linux Foundation SPDX project | Public license text signature patterns | `SML-LIC-001` and `SML-LIC-002` validating license file presence and README consistency. |
| Inline Suppression Justification Discipline | Static analyzer convention (`noqa` / `eslint-disable`) | Explicit rule + reason annotation pattern | `SML-BYP-001` requiring `=<RULE>:<reason>` justification. |
| Progressive Disclosure Context Budgeting | Agent-skill authoring guidance | Frontmatter/body/reference size budgeting | `SML-TOK-001` byte/token budget enforcement configured by regime. |
| Canonical Fingerprinting & Baselines | Baseline-file ratcheting pattern (static analysis) | Deterministic fingerprint comparison | Cross-manifest parity (`SML-MAN-001`) and baseline ratchet suppression support. |

Please report any missing attribution or license notice issue via the repository tracker.
