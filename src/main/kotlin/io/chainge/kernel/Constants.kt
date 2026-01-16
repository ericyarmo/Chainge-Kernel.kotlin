package io.chainge.kernel

/**
 * Constants for the Chainge Kernel.
 */
object Constants {
    /** Domain separation prefix for signing (22 bytes). */
    val SIGN_DOMAIN: ByteArray = "chainge/receipt-sig/v1".toByteArray(Charsets.US_ASCII)

    /** Domain separation prefix for receipt ID computation (21 bytes). */
    val ID_DOMAIN: ByteArray = "chainge/receipt-id/v1".toByteArray(Charsets.US_ASCII)

    /** Maximum schema string length in bytes. */
    const val MAX_SCHEMA_LEN: Int = 256

    /** Maximum number of refs allowed. */
    const val MAX_REFS: Int = 128

    /** Maximum payload size in bytes (64KB). */
    const val MAX_PAYLOAD_LEN: Int = 65536

    /** Ed25519 public key size. */
    const val PUBLIC_KEY_SIZE: Int = 32

    /** Ed25519 signature size. */
    const val SIGNATURE_SIZE: Int = 64

    /** SHA-256 hash size / Receipt ID size. */
    const val RECEIPT_ID_SIZE: Int = 32
}
