# Kernel (Kotlin)

Cryptographic receipts for portable, verifiable memory.

## What It Is

A receipt is a signed attestation:

```kotlin
data class Receipt(
    val author: ByteArray,    // Ed25519 public key (32 bytes)
    val schema: String,       // Payload type identifier (≤256 bytes)
    val refs: List<ByteArray>,// Links to other receipts (sorted, ≤128)
    val payload: ByteArray,   // Opaque content (≤64KB)
    val signature: ByteArray  // Ed25519 signature (64 bytes)
)
```

Properties:
- **Signed** - Cryptographic proof of authorship
- **Immutable** - Content-addressed, can't be changed
- **Linkable** - Refs create DAGs (chains, merges, witnesses)
- **Portable** - Verify anywhere, no network required

## Install

```kotlin
dependencies {
    implementation("io.chainge:kernel:0.1.0")
}
```

## Usage

```kotlin
import io.chainge.kernel.*

// Create keypair
val keypair = Keypair.generate()
// val keypair = Keypair.fromSeed(seed)  // deterministic

// Create receipt
val receipt = Receipt.create(
    keypair,
    "example/v1",
    emptyList(),  // refs
    "hello".toByteArray()
)

// Verify
receipt.verify()

// Serialize
val bytes = receipt.toBytes()
val decoded = Receipt.fromBytes(bytes)

// Get IDs
val receiptId = receipt.id()  // 32-byte hash
val cid = receipt.cid()       // IPFS CIDv1
```

## Encoding

DAG-CBOR with deterministic key ordering:
- Keys: `refs` < `author` < `schema` < `payload` < `signature`
- Refs sorted lexicographically, no duplicates

Domain separation:
- Signing: `sha256("chainge/receipt-sig/v1" || content_cbor)`
- Receipt ID: `sha256("chainge/receipt-id/v1" || receipt_cbor)`

## Test Vectors

`src/test/resources/golden_vectors.json` contains 10 vectors.

```bash
./gradlew test
```

## Other Implementations

| Language | Repository |
|----------|------------|
| Rust | [github.com/ericyarmo/Chainge-Kernel](https://github.com/ericyarmo/Chainge-Kernel) |
| TypeScript | [github.com/ericyarmo/ChaingeKernelTS](https://github.com/ericyarmo/ChaingeKernelTS) |
| Swift | [github.com/ericyarmo/ChaingeKernelSwift](https://github.com/ericyarmo/ChaingeKernelSwift) |
| Go | [github.com/ericyarmo/ChaingeKernelGo](https://github.com/ericyarmo/ChaingeKernelGo) |
| Java | [github.com/ericyarmo/ChaingeKernelJava](https://github.com/ericyarmo/ChaingeKernelJava) |
| Python | [github.com/ericyarmo/ChaingeKernelPy](https://github.com/ericyarmo/ChaingeKernelPy) |
| C# | [github.com/ericyarmo/ChaingeKernelCSharp](https://github.com/ericyarmo/ChaingeKernelCSharp) |
| JavaScript | [github.com/ericyarmo/ChaingeKernelJS](https://github.com/ericyarmo/ChaingeKernelJS) |
| R | [github.com/ericyarmo/ChaingeKernelR](https://github.com/ericyarmo/ChaingeKernelR) |

## License

MIT

## Contact

chaingestl@gmail.com
