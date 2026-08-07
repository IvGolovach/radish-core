# Grain boundary in Radish Core

Status: public decision record, June 2026.

## Decision

Radish Core keeps its sealed-object and authenticated sync-bundle
implementation behind `SecureSyncStore`. It does not depend on the Grain
runtime.

The Grain Swift SDK surface evaluated for this integration does not expose the
compatible object-level primitives needed to replace the current sealed-object
format. Forcing a conversion without those primitives would add a private
format migration without producing real interoperability.

Evaluation basis: `IvGolovach/grain-protocol` at commit `3e63fb00`, reviewed in
June 2026.

## Identity contract

For the current Radish object contract, canonical `PurchaseRecord` bytes are
UTF-8 JSON emitted by `JSONEncoder` with `.sortedKeys`,
`.withoutEscapingSlashes`, and `.convertToSnakeCase`. `RadishCID` hashes exactly
the bytes supplied to it with SHA-256 and formats the digest as 64 lowercase
hexadecimal characters: `cidv1-sha256-<hex>`.

The `cidv1` prefix is a Radish-specific version label. It is not a standard
CIDv1 and the resulting value is not a Grain DAG-CBOR multihash CID.

If compatible object-level primitives become available, any migration must use
a new explicit identity version, preserve existing records through a documented
compatibility path, and pass deterministic cross-version tests. Existing object
identities must never be silently reinterpreted.

## Swap boundary

`SecureSyncStore` keeps product code independent of CID, sealed-object, and
ledger details. `InMemorySecureSyncStore` is the current implementation of that
contract. These names describe behavior and deliberately make no claim of Grain
compatibility. Transport and product-specific receipt behavior are outside
Radish Core.

This decision record explains the current architecture. It is not a claim of
Grain protocol compatibility or proof that an App Store binary was built from
this repository.
