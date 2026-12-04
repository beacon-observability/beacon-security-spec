# Runtime SBOM Contract

This document defines local CycloneDX output and retains the v1 OTLP snapshot contract.
The [v2 dependency inventory](events-v2.md#dependency-inventory) has its own publication rules.

## Local CycloneDX

When local diagnostic output is enabled, an implementation may write `application.cdx.json` using
CycloneDX 1.7. It must keep the standard top-level shape and use the standard `properties` array for
Beacon metadata.

Current Beacon property names use the `beacon:security:` namespace. The top-level source marker is
the property `{ "name": "source", "value": "beacon_security" }`. Component references use
`urn:beacon:security:component:<sha256>` where a content identity is available.

Runtime observation does not prove execution reachability, vulnerability, complete dependency
inventory, or build provenance. Completeness and reasons must be explicit. Imported build SBOM
metadata must not be presented as runtime-loaded evidence unless it was independently observed.

V2 producers that implement local output modes use the same collected snapshot and the same
CycloneDX version for both modes. Both write compact JSON to `application.cdx.json`.

| Mode | Output |
| --- | --- |
| `full` (default) | Retains existing component location evidence and diagnostic properties. |
| `package` | Omits per-component occurrence paths and may omit redundant diagnostic properties. |

Both modes MUST preserve the component set and dependency edges, including stable `bom-ref`
values and valid references. Preserve component name, type, available group and version, PURL,
real artifact hashes, and license information. Retain the metadata needed to identify the
application, observation and provenance semantics, and known completeness gaps. If removal of
occurrence paths leaves an empty `evidence` object, omit it. Distinct artifacts can share a PURL
and must remain distinguishable by their component references. Local output mode does not
affect collection scope or OTLP inventory publication.

## OTLP runtime snapshot

`beacon.security.sbom.snapshot` uses `source=beacon_security_sbom` and carries:

- `sbom_id`, `revision`, `release_id`, `status`, `completeness`, and `reasons`;
- `component_count` for the complete revision;
- `part_index` beginning at zero and `part_count` for bounded multipart delivery;
- `dependencies`, whose entries contain `name`, `version`, and an optional real artifact SHA-256
  `hash`.

Consumers replace an inventory only after receiving every part of the same
`application_id`/`sbom_id`/`revision`. An empty snapshot still has one part so it can clear a prior
inventory. Missing parts do not constitute an empty or complete inventory.

Artifact hashes are hashes of real observed artifacts. Lock-file integrity values, metadata
digests, or synthetic identifiers must not be labeled as artifact SHA-256 values.
