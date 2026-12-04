# Event contract v2

Schema v2 is an explicitly versioned, incompatible successor to the [v1 event contract](events.md).
The [v2 JSON Schema](../schemas/beacon-security-event-v2.schema.json) defines the full
logical event and historical complete v2 JSON. The current
[log binding](log-record-binding.md) moves event time and occurrence ID to native
metadata; its [Body schema](../schemas/beacon-security-log-body-v1.schema.json)
defines the transmitted JSON shape.
V1 schemas and examples remain available for existing consumers. Do not validate a v2 event with
the v1 schema or infer producer support from the existence of this specification.

## Event families and transport

| Event | Source | Trigger |
| --- | --- | --- |
| `beacon.security.finding` | `beacon_security` | A rule-matching source-to-sink observation, deduplicated by finding within one request. |
| `beacon.security.sbom.inventory` | `beacon_security_sbom` | First valid dependency collection, a changed dependency list, or a resend of an unchanged list when due. |

V2 does not export independent health, summary, diagnostic, loss, truncated-record replacement,
SBOM failure, or history events. Security does not add a diagnostic replay backlog; ordinary bounded
queues and configured OpenTelemetry transport behavior still apply. Delivery remains best effort;
receiving fewer events does not establish fewer detections.

The OpenTelemetry Logs mapping remains `io.beacon.security`, implementation scope version,
`INFO` severity, JSON string Body, and native event name / `event.name` / `source` matching the
body. Resource attributes carry service, runtime, host, and VCS metadata instead of duplicating
those maps in each finding. A collector may map its top-level source differently; implementations
must distinguish the body contract from collector-specific presentation.

## Identity and fingerprints

`instance_id` identifies the runtime process. V2 removes exported `application_id` and uses
`occurrence_id` as the logical occurrence identifier. At the log export boundary,
move it to LogRecord `attributes.event_id` and omit `occurrence_id` from Body;
these are the same identity, transmitted once. A repeated detection in a different request
has a different occurrence ID but may retain the same `finding_id`.

Fingerprint version 1 and its [conformance vectors](../test-vectors/fingerprint-v1.json) are
unchanged. The value called `application_id` in those historical algorithm inputs remains the
internal stable service scope derived from namespace and service name; it is not exported as a
second identity. Compute fingerprints before wire compaction. Missing optional empty sink fields
correspond to empty strings in the v1 fingerprint inputs. Evidence sampling does not change the
fingerprint. Consumers must not attempt to recompute a fingerprint from sampled-out evidence.

Persistent exception rules can use the stable finding ID without binding to a process UUID.

## Findings and attack evidence

Findings preserve rule, location, occurrence/finding IDs, collection time, process identity, and
available request and trace context. A modeled flow to a sensitive call is not a confirmed exploit.

`attack_evidence` contains only a machine-readable `reason` and one of these statuses:

| Status | Meaning |
| --- | --- |
| `unknown` | Analysis is unavailable, unsupported, imprecise, or requires missing policy. |
| `no_evidence` | Supported analysis did not find attack evidence; this is not a safety verdict. |
| `suspected` | Supported analysis found a possible attack feature, not proof of exploit success. |

By default, implementations do not export findings whose `attack_evidence.status` is
`no_evidence`. Set `beacon.security.export.no-evidence.enabled=true` (environment binding
`BEACON_SECURITY_EXPORT_NO_EVIDENCE_ENABLED=true`) to include them. `unknown` and `suspected`
remain eligible regardless of this setting. This policy applies before export queue admission to
both OpenTelemetry Logs and the diagnostic evidence JSONL stream; intentional filtering is not
export loss and must not consume delivery queue or rate budgets. SBOM inventories are unaffected.

Classification, request-level deduplication, and evidence upgrades continue even when export of
`no_evidence` is disabled. A later `unknown` or `suspected` invocation in the same request must
still be eligible for export. Optional process-local finding snapshots and span summaries may
retain these modeled observations; this switch controls event export, not detection or safety
assessment. Consumers must accept all three statuses because producers may enable the switch.
Existing producers pinned to the earlier contract may export all three by default; upgrading
changes the default export policy without changing the schema or fingerprint version.

V2 removes the constant outcome and fixed
assessment/validation/severity/confidence fields; `precision` describes retained flow precision.
No raw request values, SQL, or shell scripts may be introduced by compaction or classification.

Request context contains available method, route, HTTP status code, and non-empty error type.
Sink context contains function, role, location, and only applicable non-empty operation/path/input
fields. Source, propagation, range, and stack semantics remain as defined in v1. Non-empty evidence
must not be silently shortened merely to reduce field count. Export the current invocation span as `span_id`, including when it is the HTTP server span.
Neither the payload nor its optional downstream SIEM projection exports `server_span_id` or `current_span_id`.
The current schema has no aliases for these removed fields. Omit `span_id` when no valid
current span exists; do not substitute a different request-entry span. The OTel LogRecord
associates with the detected invocation span when available. Internal request/server context
tracking is implementation-owned and need not change. Trace IDs do not guarantee that a backend
retained the corresponding trace.

`component`, when resolved, directly contains name, version, and optional real artifact SHA-256;
it no longer references an SBOM ID, revision, or release ID. Optional local debug context may retain
run or triage information. Missing component metadata does not suppress a finding.

## Sampling and incomplete observations

Each occurrence always retains boolean `evidence_sampled` and `collection_complete`, including
false values. When full evidence is omitted, set `evidence_sampled=false`, retain its reason, and
omit empty evidence arrays. This alone does not mean collection or byte truncation.

Only real truncation sets `truncated=true`; an absent flag means false. Retain a non-empty
truncation reason and known coverage gaps when available. An absent gap list is not a claim of
complete runtime coverage. Every implementation must document its modeled coverage and budgets.
The internal ordering of suspected, unknown, and no-evidence observations, evidence upgrades, and
request-level deduplication remains unchanged from v1.

Large findings may omit optional evidence to fit their byte budget while retaining identifying
fields and declaring truncation. If the reduced finding still cannot fit, drop it rather than
exporting a replacement diagnostic event. Consumers aggregate received occurrence IDs themselves;
there is no v2 summary or cumulative count to reconstruct lost delivery.

## Dependency inventory

Each published inventory contains dependencies and event, schema, runtime-instance, and timing
fields. Its scope is the libraries observed loading in the runtime. A build inventory or an
execution reachability analysis requires separate evidence.
Entries contain `name`, `version`, and an optional real artifact `hash`; do not invent unknown
versions or label synthetic metadata digests as artifact hashes.

| Field | Meaning |
| --- | --- |
| `observed_at` | Logical collection time in RFC 3339 UTC; strictly increasing within one producer instance. Transmit only as native `time_unix_nano`, omitting this Body field. |
| `started_at` | Runtime-process start time in RFC 3339 UTC; fixed for that process, not framework readiness time. |
| `uptime_ms` | Non-negative runtime uptime in milliseconds at collection start. |

Java obtains process start time and uptime from RuntimeMXBean. Other implementations document
their equivalent runtime source. Do not calculate Java uptime by subtracting wall-clock timestamps.
Historical records retain collection-time uptime; they are not live counters or liveness signals.

### Collection and publication

Collection runs serially, with the delay measured after a collection finishes. The collection
delay defaults to 300 seconds. Caching may avoid reparsing unchanged artifacts. At each successful
collection, the producer MUST publish a complete snapshot if:

- this is the first valid collection for the runtime instance;
- the dependency entries differ from the last snapshot accepted by the local export path;
- the unchanged snapshot resend interval has elapsed; or
- local admission of any part of the preceding attempted snapshot failed.

Compare all emitted dependency entries before splitting the snapshot. Include the
fields of each entry, including any supported `hash`. The order of entries and the snapshot's
timestamps, uptime, and multipart metadata do not affect equality. Serialize the entries in a
deterministic order. Skip an unchanged list below the resend interval unless another publication
condition applies.

The resend interval defaults to 1,800 seconds. Measure elapsed time on a monotonic clock from
the collection that produced the most recent snapshot whose parts were all accepted by the
local export path. Evaluate the interval on successful collections. The first successful
collection at or after the interval is due to publish. A separate resend timer is unnecessary.
See [configuration and rollout](configuration.md#dependency-inventory-scheduling) and the
[publication conformance vectors](../test-vectors/sbom-publication-v2.json).

A valid empty list is a complete empty snapshot and clears the previous list on receipt.
Failed collection or scan/capacity errors that prevent a valid list emit no inventory and leave
the publication baseline intact. Consumers preserve their last complete list. V2 removes collection
status/error fields, SBOM IDs, revisions, release IDs, and history.

Only oversized lists contain zero-based `part_index` and `part_count >= 2`. Parts share
`instance_id`, logical `observed_at`, `started_at`, and `uptime_ms`. On the wire,
parts share native `time_unix_nano` instead of Body `observed_at`. Consumers assemble every part of the
same instance and native collection time before atomically replacing the previous list. Missing parts
must not clear or partly replace it; late older rounds must not overwrite a newer completed round.
A known local admission failure makes the next successful collection due to publish the current
list. Each attempt carries the new collection time and every part of that snapshot. Local queue
admission does not confirm backend receipt. Routine resend gives receivers another opportunity to
obtain a full snapshot after transport loss. Producers do not accumulate historical parts for
replay. Consumers that use collection time to assess freshness should account for the configured
resend interval and normal collection delay. An absence of records does not establish runtime
health or a change in dependencies.

See [local CycloneDX](runtime-sbom.md#local-cyclonedx) for the optional local output modes.
Existing v1 consumers must migrate explicitly before consuming v2.

## Log export binding

Current producers MUST follow the [Security log binding](log-record-binding.md).
Move logical `observed_at` to native `time_unix_nano` and finding `occurrence_id`
to LogRecord `attributes.event_id`; omit both moved fields from the compact,
single-line JSON Body. Preserve `schema_version`, `event_name`, `source`, and all
other fields and nesting at their existing paths. Keep the existing `source`
attribute. The dedicated [Body schema](../schemas/beacon-security-log-body-v1.schema.json)
validates this transport projection; the complete v2 schema remains unchanged.

Producers MUST NOT add a SIEM wrapper or move this event into `message`. The
[SIEM field mapping](siem-fields-v1.md) is an optional downstream transformation,
reading event time and ID from native metadata, not a producer wire format.
Receivers must explicitly adopt the two field moves. Historical stored records
are not rewritten, and this specification update does not itself fix a deployed
runtime. Pinned provenance distinguishes the binding from historical complete
v2 records; the retained `schema_version=2` alone does not distinguish them.
