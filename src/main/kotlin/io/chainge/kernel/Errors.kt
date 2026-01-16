package io.chainge.kernel

/**
 * Base exception class for Chainge Kernel errors.
 */
open class KernelException(message: String) : Exception(message)

/**
 * Schema exceeds maximum length (256 bytes).
 */
class SchemaTooLongException(length: Int) :
    KernelException("Schema too long: $length bytes (max ${Constants.MAX_SCHEMA_LEN})")

/**
 * Schema contains non-ASCII characters.
 */
class SchemaNotAsciiException :
    KernelException("Schema must contain only ASCII characters")

/**
 * Too many refs (max 128).
 */
class TooManyRefsException(count: Int) :
    KernelException("Too many refs: $count (max ${Constants.MAX_REFS})")

/**
 * Duplicate ref IDs.
 */
class RefsDuplicateException :
    KernelException("Duplicate ref IDs")

/**
 * Refs not in canonical sorted order.
 */
class RefsNotSortedException :
    KernelException("Refs not in canonical sorted order")

/**
 * Payload exceeds maximum length (64KB).
 */
class PayloadTooLargeException(length: Int) :
    KernelException("Payload too large: $length bytes (max ${Constants.MAX_PAYLOAD_LEN})")

/**
 * Signature verification failed.
 */
class InvalidSignatureException :
    KernelException("Invalid signature")

/**
 * Malformed public key.
 */
class InvalidPublicKeyException :
    KernelException("Invalid public key")

/**
 * Invalid receipt structure.
 */
class MalformedReceiptException(message: String = "Malformed receipt") :
    KernelException(message)

/**
 * CBOR parsing failed.
 */
class DecodingException(message: String = "Decoding failed") :
    KernelException(message)
