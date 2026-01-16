package io.chainge.kernel

import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class KernelTest {

    @Test
    fun `should create and verify a receipt`() {
        val keypair = Keypair.generate()
        val receipt = Receipt.create(
            keypair,
            "test/v1",
            emptyList(),
            "hello".toByteArray()
        )

        // Should not throw
        receipt.verify()

        assertEquals(keypair.author, receipt.author)
        assertEquals("test/v1", receipt.schema)
        assertEquals(0, receipt.refs.size)
        assertEquals("hello", String(receipt.payload))
    }

    @Test
    fun `should produce deterministic IDs`() {
        val seed = ByteArray(32) { 0x42 }
        val keypair = Keypair.fromSeed(seed)
        val receipt = Receipt.create(
            keypair,
            "test/v1",
            emptyList(),
            "hello".toByteArray()
        )

        val id1 = receipt.id()
        val id2 = receipt.id()
        assertEquals(id1, id2)
    }

    @Test
    fun `should roundtrip encode decode`() {
        val keypair = Keypair.generate()
        val ref = ReceiptId.fromBytes(ByteArray(32) { 0xAB.toByte() })
        val original = Receipt.create(
            keypair,
            "test/v1",
            listOf(ref),
            "hello world".toByteArray()
        )

        val bytes = original.toBytes()
        val decoded = Receipt.fromBytes(bytes)

        assertEquals(original.id(), decoded.id())
        assertEquals(original.author, decoded.author)
        assertEquals(original.schema, decoded.schema)
        assertEquals(original.refs.size, decoded.refs.size)
        assertTrue(original.payload.contentEquals(decoded.payload))
    }

    @Test
    fun `should auto-sort refs`() {
        val keypair = Keypair.generate()
        val ref1 = ReceiptId.fromBytes(ByteArray(32) { 0xAA.toByte() })
        val ref2 = ReceiptId.fromBytes(ByteArray(32) { 0xBB.toByte() })

        // Wrong order - should be auto-sorted
        val receipt = Receipt.create(
            keypair,
            "test/v1",
            listOf(ref2, ref1),
            "payload".toByteArray()
        )

        // Verify refs are now sorted
        assertEquals(ref1, receipt.refs[0])
        assertEquals(ref2, receipt.refs[1])
    }

    @Test
    fun `should reject duplicate refs`() {
        val keypair = Keypair.generate()
        val ref1 = ReceiptId.fromBytes(ByteArray(32) { 0xAA.toByte() })

        assertThrows<RefsDuplicateException> {
            Receipt.create(
                keypair,
                "test/v1",
                listOf(ref1, ref1),
                "payload".toByteArray()
            )
        }
    }

    @Test
    fun `should reject non-ASCII schema`() {
        val keypair = Keypair.generate()

        // ASCII schema should work
        Receipt.create(keypair, "test/v1", emptyList(), "hello".toByteArray())

        // Non-ASCII schema must be rejected
        assertThrows<SchemaNotAsciiException> {
            Receipt.create(keypair, "test/v1/\uD83D\uDE00", emptyList(), "hello".toByteArray())
        }
    }

    @Test
    fun `should reject schema too long`() {
        val keypair = Keypair.generate()
        val longSchema = "x".repeat(Constants.MAX_SCHEMA_LEN + 1)

        assertThrows<SchemaTooLongException> {
            Receipt.create(keypair, longSchema, emptyList(), ByteArray(0))
        }
    }

    @Test
    fun `should reject too many refs`() {
        val keypair = Keypair.generate()
        val refs = (0 until Constants.MAX_REFS + 1).map { i ->
            ReceiptId.fromBytes(ByteArray(32) { j -> if (j < 2) ((i shr (j * 8)) and 0xFF).toByte() else 0 })
        }

        assertThrows<TooManyRefsException> {
            Receipt.create(keypair, "test/v1", refs, ByteArray(0))
        }
    }

    @Test
    fun `should reject payload too large`() {
        val keypair = Keypair.generate()
        val payload = ByteArray(Constants.MAX_PAYLOAD_LEN + 1)

        assertThrows<PayloadTooLargeException> {
            Receipt.create(keypair, "test/v1", emptyList(), payload)
        }
    }

    @Test
    fun `should generate valid CID format`() {
        val seed = ByteArray(32) { 0x42 }
        val keypair = Keypair.fromSeed(seed)
        val receipt = Receipt.create(
            keypair,
            "test/v1",
            emptyList(),
            "hello".toByteArray()
        )

        val cid = receipt.cid()

        // CID should start with 'b' (base32 multibase prefix)
        assertTrue(cid.startsWith("b"))
        // Should be lowercase
        assertEquals(cid, cid.lowercase())
    }

    @Test
    fun `should have correct domain prefixes`() {
        assertEquals("chainge/receipt-sig/v1", String(Constants.SIGN_DOMAIN, Charsets.US_ASCII))
        assertEquals(22, Constants.SIGN_DOMAIN.size)

        assertEquals("chainge/receipt-id/v1", String(Constants.ID_DOMAIN, Charsets.US_ASCII))
        assertEquals(21, Constants.ID_DOMAIN.size)
    }

    @Test
    fun `should roundtrip hex encoding`() {
        val original = byteArrayOf(0x00, 0x01, 0x0F, 0x10, 0xFF.toByte())
        val hex = original.toHex()
        assertEquals("00010f10ff", hex)

        val decoded = hex.hexToBytes()
        assertTrue(original.contentEquals(decoded))
    }
}

// Golden Vector Tests

@Serializable
data class GoldenVector(
    val name: String,
    val description: String,
    val author_seed: String,
    val author_pk: String,
    val schema: String,
    val refs: List<String>,
    val payload: String,
    val content_bytes: String,
    val signed_message: String,
    val signature: String,
    val receipt_bytes: String,
    val receipt_id: String,
    val cid: String
)

@Serializable
data class VectorFile(
    val version: String,
    val description: String,
    val domain_sign: String,
    val domain_id: String,
    val vectors: List<GoldenVector>
)

class GoldenVectorTest {

    private val vectors: List<GoldenVector> by lazy {
        val json = Json { ignoreUnknownKeys = true }
        val content = this::class.java.getResourceAsStream("/golden_vectors.json")!!
            .bufferedReader().readText()
        json.decodeFromString<VectorFile>(content).vectors
    }

    @Test
    fun `should have 10 vectors`() {
        assertEquals(10, vectors.size)
    }

    @Test
    fun `should pass all golden vectors`() {
        for (v in vectors) {
            // Parse seed and create keypair
            val seed = v.author_seed.hexToBytes()
            val keypair = Keypair.fromSeed(seed)

            // Verify author matches
            assertEquals(v.author_pk, keypair.author.hex, "Vector ${v.name}: author mismatch")

            // Parse refs
            val refs = v.refs.map { ReceiptId.fromHex(it) }

            // Parse payload
            val payload = v.payload.hexToBytes()

            // Test canonical content
            val contentBytes = Cbor.canonicalContent(
                keypair.author.toBytes(),
                v.schema,
                refs.map { it.toBytes() },
                payload
            )
            assertEquals(v.content_bytes, contentBytes.toHex(), "Vector ${v.name}: content_bytes mismatch")

            // Test signed message (pre-hash form)
            val fullMsg = Cbor.signMessage(contentBytes)
            assertEquals(v.signed_message, fullMsg.toHex(), "Vector ${v.name}: signed_message mismatch")

            // Create receipt
            val receipt = Receipt.create(keypair, v.schema, refs, payload)

            // Test signature
            assertEquals(v.signature, receipt.signature.hex, "Vector ${v.name}: signature mismatch")

            // Test receipt bytes
            assertEquals(v.receipt_bytes, receipt.toBytes().toHex(), "Vector ${v.name}: receipt_bytes mismatch")

            // Test receipt ID
            assertEquals(v.receipt_id, receipt.id().hex, "Vector ${v.name}: receipt_id mismatch")

            // Test CID
            assertEquals(v.cid, receipt.cid(), "Vector ${v.name}: cid mismatch")

            // Test verification - should not throw
            receipt.verify()

            // Test roundtrip
            val decoded = Receipt.fromBytes(receipt.toBytes())
            assertEquals(receipt.id(), decoded.id(), "Vector ${v.name}: roundtrip id mismatch")
        }
    }
}
