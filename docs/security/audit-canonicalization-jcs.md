# Audit-event canonicalization: JCS specification

Status: **design baseline — not an implementation or release approval**  
Applies to: Core Security SDK Audit Event v1 and any future cross-language audit-chain verifier.

## 1. Problem

The current Python audit hash path uses `json.dumps(sort_keys=True)`. Sorting keys alone does not define a cross-language byte representation: serializers can differ in number formatting, escaping, key ordering and Unicode handling. Hashing those differing byte sequences can produce different digests for semantically equivalent JSON values.

## 2. Normative serialization choice

Adopt **RFC 8785, JSON Canonicalization Scheme (JCS)** as the sole canonical byte representation for audit-event hash inputs. The canonicalization implementation MUST conform to RFC 8785 and its underlying I-JSON constraints; it MUST NOT be described as “JCS-like” or replaced by language-native sorted JSON.

Normative reference: https://www.rfc-editor.org/rfc/rfc8785

Required behavior:

1. Parse strict JSON before canonicalization. Reject duplicate object member names at every nesting level, invalid UTF-8, non-JSON constants (`NaN`, `Infinity`, `-Infinity`), and malformed JSON. A parser that silently keeps the first or last duplicate is not acceptable.
2. Enforce I-JSON-compatible input. Reject invalid Unicode data, including lone surrogates. Do not perform Unicode normalization; distinct code-point sequences remain distinct strings.
3. Sort object property names using the UTF-16 code-unit ordering specified by JCS, not locale ordering, Unicode code-point ordering, or insertion order.
4. Preserve array element order.
5. Serialize strings and numbers exactly as RFC 8785 specifies, including ECMAScript-compatible IEEE-754 number serialization. Do not use a language's default JSON encoder unless its output has been proven conformant with the complete JCS test corpus.
6. Hash the UTF-8 bytes of the canonicalized JSON text. The digest algorithm and event-chain construction remain separately versioned protocol fields; this document does not silently change either.
7. Canonicalize the exact defined audit-event hash input, not an implementation-dependent object containing incidental fields. The hash-input field set and exclusion rules must be specified before replacing existing production code.

## 3. Compatibility and migration rules

- Introduce an explicit canonicalization identifier, `canonicalization: "RFC8785"`, in the versioned audit-chain protocol envelope or equivalent verifier metadata.
- Do not reinterpret historical hashes as JCS. Existing records must retain their original verification mode and be labelled with the legacy algorithm identifier.
- During migration, verify legacy records with the legacy verifier and new records with the JCS verifier. Never silently fall back from JCS to legacy serialization after a verification failure.
- A chain containing mixed canonicalization versions must declare the version per record or per independently verifiable segment.
- A JCS digest proves byte-level integrity relative to the supplied event data. It does not authenticate the event producer, establish trusted time, prevent truncation or prove immutable storage.

## 4. Implementation acceptance criteria

The implementation PR is blocked until all of the following are met:

- Python and Node.js use independently maintained RFC 8785-conformant implementations, with exact package versions pinned and dependency provenance reviewed.
- Both runtimes consume the same strict-parse and canonicalization corpus in CI.
- The corpus includes nested duplicate-key rejection, non-finite constant rejection, UTF-16 property ordering, escaped/control characters, non-ASCII text, no-normalization cases, array ordering, integer and floating-point boundary cases, and invalid Unicode.
- Positive vectors assert exact canonical UTF-8 text and SHA-256 digest. Negative vectors assert rejection before hashing.
- Include official RFC 8785 examples/vectors where licensing and format permit, plus project-owned regression vectors.
- Differential tests compare canonical bytes, not merely parsed object equality.
- Existing audit-event fixtures and historical chain verification are tested to ensure no silent format migration.
- Fuzz/property testing covers parser and canonicalizer boundaries; minimized failures become permanent regression vectors.
- CI runs on the supported Python and Node.js versions. A passing unit suite alone is not a security audit.

## 5. Explicitly out of scope for this change

This specification does not add digital signatures, trusted timestamps, external checkpoints, append-only storage, identity/approval authentication, key management, or authorization enforcement. Those require separate threat models and protocol designs. JCS alone does not solve them.

## 6. Rollout sequence

1. Accept this protocol design and test-vector corpus.
2. Select and pin conformant Python and Node.js libraries after reviewing maintenance, implementation language, security history and transitive dependencies.
3. Implement strict parsing and canonicalization behind a new versioned API; keep the legacy verifier intact.
4. Run cross-runtime differential tests and fuzzing.
5. Obtain review from a reviewer independent of the implementation author.
6. Only then consider migration of new audit events; do not mark the platform production-ready on this basis alone.
