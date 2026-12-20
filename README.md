# Bitcoin Gold Core Lightning patch kit

This source-only snapshot contains experimental Bitcoin Gold patches and integration helpers for [Core Lightning v26.06.10](https://github.com/ElementsProject/lightning/releases/tag/v26.06.10), pinned at e8b1609e67575036bd80aec32605e830f8f651cc. It is not a full Core Lightning checkout, standalone build, published release, or production-ready node.

- [Candidate patch series](patches/candidate-guard-01.mbox). Other patch files are separate review artifacts; do not stack them by default.
- [Integration helpers](integration/) and input checksums. Original qualification records, bundles, caches, binaries, and runtime data are not included. Use disposable regtest with synthetic funds only.
- [Original lab procedure](OPERATIONS.md) is reference material, not a self-contained build guide; links to omitted lab evidence are marked.

## BTG contributor and upstream credit

Edward Iskra ([MentalNomad](https://github.com/MentalNomad)) is the contributor of this Bitcoin Gold adaptation and source snapshot. GPT Astra performed substantial coding work on the BTG changes. This is a patch kit against [Core Lightning](https://github.com/ElementsProject/lightning); the bulk of the resulting code comes from that upstream project. Upstream copyright and licensing notices are retained; see [LICENSE.upstream](LICENSE.upstream). This snapshot was prepared on 2026-12-19 and is not an official upstream or Bitcoin Gold release.
