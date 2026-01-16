# Chainge Kernel (Kotlin/JVM)

Canonical Kotlin/JVM implementation of the Chainge Kernel - cryptographic receipts for building verifiable DAGs.

## Overview

The Chainge Kernel provides a minimal, cryptographically-secure primitive for creating signed, content-addressed receipts. These receipts form the foundation of verifiable data structures in the Chainge protocol.

## Features

- **Ed25519 Signatures**: Deterministic signatures (RFC 8032) via BouncyCastle
- **DAG-CBOR Encoding**: Canonical byte-perfect serialization
- **Content Addressing**: SHA-256 based receipt IDs with domain separation
- **CIDv1 Generation**: IPFS-compatible content identifiers
- **Cross-Platform**: Byte-compatible with Rust, Swift, TypeScript, Go, and Python implementations

## Installation

### Gradle (Kotlin DSL)

```kotlin
dependencies {
    implementation("io.chainge:kernel:0.1.0")
}
```

### Gradle (Groovy)

```groovy
dependencies {
    implementation 'io.chainge:kernel:0.1.0'
}
```

## Quick Start

```kotlin
import io.chainge.kernel.*

// Generate a new keypair
val keypair = Keypair.generate()

// Create a receipt
val receipt = Receipt.create(
    keypair,
    "example/v1",
    emptyList(),
    "Hello, Chainge!".toByteArray()
)

// Verify the receipt
receipt.verify()

// Get the content-addressed ID
val id = receipt.id()
println("Receipt ID: ${id.hex}")

// Get CIDv1 for IPFS
val cid = receipt.cid()
println("CID: $cid")

// Serialize to bytes
val bytes = receipt.toBytes()

// Deserialize (verifies signature automatically)
val decoded = Receipt.fromBytes(bytes)
```

## API Reference

### Keypair

```kotlin
// Generate random keypair
val keypair = Keypair.generate()

// Create from 32-byte seed (deterministic)
val seed = ByteArray(32) { 0x42 }
val keypair = Keypair.fromSeed(seed)

// Get public key
val author: Author = keypair.author
```

### Receipt

```kotlin
// Create and sign
val receipt = Receipt.create(
    keypair,      // Signing keypair
    "schema/v1",  // Schema URI (ASCII, max 256 bytes)
    refs,         // List<ReceiptId> (max 128, auto-sorted)
    payload       // ByteArray (max 64KB)
)

// Decode from bytes (verifies signature)
val receipt = Receipt.fromBytes(bytes)

// Properties
receipt.author     // Author (Ed25519 public key)
receipt.schema     // String (schema URI)
receipt.refs       // List<ReceiptId> (sorted)
receipt.payload    // ByteArray
receipt.signature  // Signature

// Methods
receipt.verify()   // Verify signature (throws InvalidSignatureException)
receipt.id()       // Get ReceiptId
receipt.cid()      // Get CIDv1 string
receipt.toBytes()  // Serialize to CBOR
```

### Type Wrappers

```kotlin
// 32-byte receipt identifier
val id = ReceiptId.fromBytes(bytes)
val id = ReceiptId.fromHex("abcd...")
id.hex       // Hex string
id.toBytes() // ByteArray
id.isZero()  // Check if zero ID

// 32-byte public key
val author = Author.fromBytes(bytes)
val author = Author.fromHex("abcd...")
author.hex       // Hex string
author.toBytes() // ByteArray
author.verify(message, signature) // Verify signature

// 64-byte signature
val sig = Signature.fromBytes(bytes)
val sig = Signature.fromHex("abcd...")
sig.hex       // Hex string
sig.toBytes() // ByteArray
```

## Constraints

| Field | Limit |
|-------|-------|
| Schema | 256 bytes, ASCII only |
| Refs | 128 max, sorted, no duplicates |
| Payload | 64 KB |

## Exceptions

```kotlin
// Schema validation
SchemaTooLongException    // Schema exceeds 256 bytes
SchemaNotAsciiException   // Schema contains non-ASCII

// Refs validation
TooManyRefsException      // More than 128 refs
RefsDuplicateException    // Duplicate refs
RefsNotSortedException    // Refs not in canonical order

// Payload validation
PayloadTooLargeException  // Payload exceeds 64KB

// Cryptographic errors
InvalidSignatureException // Signature verification failed
InvalidPublicKeyException // Invalid Ed25519 public key

// Decoding errors
DecodingException         // CBOR parsing failed
MalformedReceiptException // Invalid receipt structure
```

## Cryptographic Details

### Domain Separation

- **Signing**: `"chainge/receipt-sig/v1"` (22 bytes) prepended to content
- **ID Computation**: `"chainge/receipt-id/v1"` (21 bytes) prepended before hashing

### CBOR Key Order

Keys are sorted by their CBOR-encoded bytes (RFC 8949 canonical):
1. `refs` (4 bytes)
2. `author` (6 bytes)
3. `schema` (6 bytes, 's' > 'a')
4. `payload` (7 bytes)
5. `signature` (9 bytes)

### CIDv1 Format

```
"b" + base32lower(0x01 || 0x71 || 0x12 || 0x20 || sha256(receipt_bytes))
      CIDv1   dag-cbor sha2-256  32 bytes
```

## Testing

```bash
./gradlew test
```

The test suite includes:
- 12 unit tests for core functionality
- 10 golden vector tests ensuring cross-platform compatibility

## Requirements

- JDK 17+
- Kotlin 2.0+

## Dependencies

- BouncyCastle 1.77 (Ed25519)
- kotlinx-serialization-json 1.6.2 (test JSON parsing)

## License

MIT License - see [LICENSE](LICENSE)

## Related Implementations

- [Rust](https://github.com/ericyarmo/Kernel) (reference)
- [Swift](https://github.com/ericyarmo/Chainge-Kernel.swift)
- [TypeScript](https://github.com/ericyarmo/Chainge-Kernel.ts)
- [Go](https://github.com/ericyarmo/Chainge-Kernel.golang)
- [Python](https://github.com/ericyarmo/Chainge-Kernel.py)
