package io.chainge.kernel

import org.bouncycastle.crypto.params.Ed25519PrivateKeyParameters
import org.bouncycastle.crypto.params.Ed25519PublicKeyParameters
import org.bouncycastle.crypto.signers.Ed25519Signer
import java.security.MessageDigest
import java.security.SecureRandom

/**
 * Compute SHA-256 hash.
 */
fun sha256(data: ByteArray): ByteArray {
    val digest = MessageDigest.getInstance("SHA-256")
    return digest.digest(data)
}

/**
 * Convert bytes to hex string.
 */
fun ByteArray.toHex(): String = joinToString("") { "%02x".format(it) }

/**
 * Convert hex string to bytes.
 */
fun String.hexToBytes(): ByteArray {
    require(length % 2 == 0) { "Invalid hex string" }
    return chunked(2).map { it.toInt(16).toByte() }.toByteArray()
}

/**
 * 32-byte content-addressed receipt identifier.
 */
class ReceiptId private constructor(private val bytes: ByteArray) : Comparable<ReceiptId> {
    init {
        require(bytes.size == Constants.RECEIPT_ID_SIZE) {
            "ReceiptId must be ${Constants.RECEIPT_ID_SIZE} bytes, got ${bytes.size}"
        }
    }

    companion object {
        /**
         * Create from bytes.
         */
        fun fromBytes(bytes: ByteArray): ReceiptId {
            return ReceiptId(bytes.copyOf())
        }

        /**
         * Create from hex string.
         */
        fun fromHex(hex: String): ReceiptId {
            return ReceiptId(hex.hexToBytes())
        }

        /**
         * The zero ID.
         */
        fun zero(): ReceiptId = ReceiptId(ByteArray(Constants.RECEIPT_ID_SIZE))
    }

    /**
     * Get raw bytes (copy).
     */
    fun toBytes(): ByteArray = bytes.copyOf()

    /**
     * Get hex string.
     */
    val hex: String get() = bytes.toHex()

    /**
     * Check if this is the zero ID.
     */
    fun isZero(): Boolean = bytes.all { it == 0.toByte() }

    override fun compareTo(other: ReceiptId): Int {
        for (i in bytes.indices) {
            val cmp = (bytes[i].toInt() and 0xFF).compareTo(other.bytes[i].toInt() and 0xFF)
            if (cmp != 0) return cmp
        }
        return 0
    }

    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is ReceiptId) return false
        return bytes.contentEquals(other.bytes)
    }

    override fun hashCode(): Int = bytes.contentHashCode()

    override fun toString(): String = "ReceiptId(${hex.take(16)}...)"
}

/**
 * 32-byte Ed25519 public key.
 */
class Author private constructor(private val bytes: ByteArray) {
    private val publicKey: Ed25519PublicKeyParameters

    init {
        require(bytes.size == Constants.PUBLIC_KEY_SIZE) {
            "Author must be ${Constants.PUBLIC_KEY_SIZE} bytes, got ${bytes.size}"
        }
        try {
            publicKey = Ed25519PublicKeyParameters(bytes, 0)
        } catch (e: Exception) {
            throw InvalidPublicKeyException()
        }
    }

    companion object {
        /**
         * Create from bytes.
         */
        fun fromBytes(bytes: ByteArray): Author {
            return Author(bytes.copyOf())
        }

        /**
         * Create from hex string.
         */
        fun fromHex(hex: String): Author {
            return Author(hex.hexToBytes())
        }
    }

    /**
     * Get raw bytes (copy).
     */
    fun toBytes(): ByteArray = bytes.copyOf()

    /**
     * Get hex string.
     */
    val hex: String get() = bytes.toHex()

    /**
     * Verify a signature over a message.
     *
     * @throws InvalidSignatureException if verification fails
     */
    fun verify(message: ByteArray, signature: ByteArray) {
        if (signature.size != Constants.SIGNATURE_SIZE) {
            throw InvalidSignatureException()
        }

        val verifier = Ed25519Signer()
        verifier.init(false, publicKey)
        verifier.update(message, 0, message.size)

        if (!verifier.verifySignature(signature)) {
            throw InvalidSignatureException()
        }
    }

    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is Author) return false
        return bytes.contentEquals(other.bytes)
    }

    override fun hashCode(): Int = bytes.contentHashCode()

    override fun toString(): String = "Author(${hex.take(16)}...)"
}

/**
 * 64-byte Ed25519 signature.
 */
class Signature private constructor(private val bytes: ByteArray) {
    init {
        require(bytes.size == Constants.SIGNATURE_SIZE) {
            "Signature must be ${Constants.SIGNATURE_SIZE} bytes, got ${bytes.size}"
        }
    }

    companion object {
        /**
         * Create from bytes.
         */
        fun fromBytes(bytes: ByteArray): Signature {
            return Signature(bytes.copyOf())
        }

        /**
         * Create from hex string.
         */
        fun fromHex(hex: String): Signature {
            return Signature(hex.hexToBytes())
        }
    }

    /**
     * Get raw bytes (copy).
     */
    fun toBytes(): ByteArray = bytes.copyOf()

    /**
     * Get hex string.
     */
    val hex: String get() = bytes.toHex()

    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is Signature) return false
        return bytes.contentEquals(other.bytes)
    }

    override fun hashCode(): Int = bytes.contentHashCode()

    override fun toString(): String = "Signature(${hex.take(16)}...)"
}

/**
 * Ed25519 keypair for signing receipts.
 *
 * Uses BouncyCastle which produces deterministic signatures
 * compatible with ed25519-dalek (Rust) and other implementations.
 */
class Keypair private constructor(
    private val privateKey: Ed25519PrivateKeyParameters,
    private val _author: Author
) {
    companion object {
        /**
         * Generate a new random keypair.
         */
        fun generate(): Keypair {
            val random = SecureRandom()
            val seed = ByteArray(32)
            random.nextBytes(seed)
            return fromSeed(seed)
        }

        /**
         * Create from a 32-byte seed.
         *
         * This matches ed25519-dalek's SigningKey::from_bytes behavior.
         */
        fun fromSeed(seed: ByteArray): Keypair {
            require(seed.size == 32) { "Seed must be 32 bytes" }
            val privateKey = Ed25519PrivateKeyParameters(seed, 0)
            val publicKey = privateKey.generatePublicKey()
            val author = Author.fromBytes(publicKey.encoded)
            return Keypair(privateKey, author)
        }
    }

    /**
     * Get the public key (author).
     */
    val author: Author get() = _author

    /**
     * Sign a message using Ed25519.
     *
     * Produces deterministic signatures matching RFC 8032.
     */
    fun sign(message: ByteArray): Signature {
        val signer = Ed25519Signer()
        signer.init(true, privateKey)
        signer.update(message, 0, message.size)
        val signatureBytes = signer.generateSignature()
        return Signature.fromBytes(signatureBytes)
    }
}

/**
 * Compute receipt ID with domain separation.
 */
fun computeReceiptId(receiptBytes: ByteArray): ReceiptId {
    val toHash = Constants.ID_DOMAIN + receiptBytes
    return ReceiptId.fromBytes(sha256(toHash))
}

/**
 * Convert a SHA-256 hash to CIDv1 (dag-cbor, base32lower).
 *
 * Format: `b` + base32lower(0x01 || 0x71 || 0x12 || 0x20 || hash)
 */
fun hashToCid(hashBytes: ByteArray): String {
    val cidBytes = byteArrayOf(
        0x01, // CIDv1
        0x71, // dag-cbor codec
        0x12, // sha2-256 multihash
        0x20  // 32 bytes
    ) + hashBytes
    return "b" + base32Encode(cidBytes)
}

// Base32 encoding (RFC 4648, lowercase, no padding)
private const val BASE32_ALPHABET = "abcdefghijklmnopqrstuvwxyz234567"

private fun base32Encode(data: ByteArray): String {
    val result = StringBuilder()
    var buffer = 0
    var bitsInBuffer = 0

    for (byte in data) {
        buffer = (buffer shl 8) or (byte.toInt() and 0xFF)
        bitsInBuffer += 8

        while (bitsInBuffer >= 5) {
            bitsInBuffer -= 5
            val index = (buffer shr bitsInBuffer) and 0x1F
            result.append(BASE32_ALPHABET[index])
        }
    }

    if (bitsInBuffer > 0) {
        val index = (buffer shl (5 - bitsInBuffer)) and 0x1F
        result.append(BASE32_ALPHABET[index])
    }

    return result.toString()
}
