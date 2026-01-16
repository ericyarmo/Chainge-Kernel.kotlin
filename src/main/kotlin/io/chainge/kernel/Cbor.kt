package io.chainge.kernel

import java.io.ByteArrayOutputStream
import java.nio.charset.StandardCharsets

/**
 * DAG-CBOR Canonical Encoder/Decoder
 *
 * Implements RFC 8949 canonical CBOR encoding with deterministic key ordering.
 * Keys are sorted by their CBOR-encoded byte representation.
 */
object Cbor {
    // CBOR major types
    private const val MAJOR_UNSIGNED: Int = 0
    private const val MAJOR_BYTES: Int = 2
    private const val MAJOR_TEXT: Int = 3
    private const val MAJOR_ARRAY: Int = 4
    private const val MAJOR_MAP: Int = 5

    private fun encodeUint(output: ByteArrayOutputStream, major: Int, n: Long) {
        val mt = major shl 5

        when {
            n < 24 -> output.write(mt or n.toInt())
            n <= 0xFF -> {
                output.write(mt or 24)
                output.write(n.toInt())
            }
            n <= 0xFFFF -> {
                output.write(mt or 25)
                output.write((n shr 8).toInt() and 0xFF)
                output.write(n.toInt() and 0xFF)
            }
            n <= 0xFFFFFFFFL -> {
                output.write(mt or 26)
                output.write((n shr 24).toInt() and 0xFF)
                output.write((n shr 16).toInt() and 0xFF)
                output.write((n shr 8).toInt() and 0xFF)
                output.write(n.toInt() and 0xFF)
            }
            else -> {
                output.write(mt or 27)
                output.write((n shr 56).toInt() and 0xFF)
                output.write((n shr 48).toInt() and 0xFF)
                output.write((n shr 40).toInt() and 0xFF)
                output.write((n shr 32).toInt() and 0xFF)
                output.write((n shr 24).toInt() and 0xFF)
                output.write((n shr 16).toInt() and 0xFF)
                output.write((n shr 8).toInt() and 0xFF)
                output.write(n.toInt() and 0xFF)
            }
        }
    }

    private fun encodeBytes(output: ByteArrayOutputStream, data: ByteArray) {
        encodeUint(output, MAJOR_BYTES, data.size.toLong())
        output.write(data)
    }

    private fun encodeText(output: ByteArrayOutputStream, text: String) {
        val utf8 = text.toByteArray(StandardCharsets.UTF_8)
        encodeUint(output, MAJOR_TEXT, utf8.size.toLong())
        output.write(utf8)
    }

    /**
     * Encode receipt content to canonical CBOR bytes (for signing).
     *
     * Keys are sorted by CBOR-encoded bytes (RFC 8949 canonical):
     * "refs" (4) < "author" (6) < "schema" (6, 's' > 'a') < "payload" (7)
     */
    fun canonicalContent(
        author: ByteArray,
        schema: String,
        refs: List<ByteArray>,
        payload: ByteArray
    ): ByteArray {
        val output = ByteArrayOutputStream()

        // Map with 4 entries
        encodeUint(output, MAJOR_MAP, 4)

        // Key order: refs, author, schema, payload (sorted by CBOR-encoded key bytes)

        // refs
        encodeText(output, "refs")
        encodeUint(output, MAJOR_ARRAY, refs.size.toLong())
        for (ref in refs) {
            encodeBytes(output, ref)
        }

        // author
        encodeText(output, "author")
        encodeBytes(output, author)

        // schema
        encodeText(output, "schema")
        encodeText(output, schema)

        // payload
        encodeText(output, "payload")
        encodeBytes(output, payload)

        return output.toByteArray()
    }

    /**
     * Build the message to sign (with domain separation).
     *
     * Returns domain || content (Ed25519 does its own internal hashing).
     */
    fun signMessage(contentBytes: ByteArray): ByteArray {
        return Constants.SIGN_DOMAIN + contentBytes
    }

    /**
     * Encode full receipt to canonical CBOR bytes.
     *
     * Keys are sorted by CBOR-encoded bytes:
     * "refs" (4) < "author" (6) < "schema" (6) < "payload" (7) < "signature" (9)
     */
    fun canonicalReceipt(
        author: ByteArray,
        schema: String,
        refs: List<ByteArray>,
        payload: ByteArray,
        signature: ByteArray
    ): ByteArray {
        val output = ByteArrayOutputStream()

        // Map with 5 entries
        encodeUint(output, MAJOR_MAP, 5)

        // Key order: refs, author, schema, payload, signature

        // refs
        encodeText(output, "refs")
        encodeUint(output, MAJOR_ARRAY, refs.size.toLong())
        for (ref in refs) {
            encodeBytes(output, ref)
        }

        // author
        encodeText(output, "author")
        encodeBytes(output, author)

        // schema
        encodeText(output, "schema")
        encodeText(output, schema)

        // payload
        encodeText(output, "payload")
        encodeBytes(output, payload)

        // signature
        encodeText(output, "signature")
        encodeBytes(output, signature)

        return output.toByteArray()
    }

    // Decoding

    private class DecodeState(val data: ByteArray) {
        var offset: Int = 0

        fun readByte(): Int {
            if (offset >= data.size) {
                throw DecodingException("Unexpected end of input")
            }
            return data[offset++].toInt() and 0xFF
        }

        fun readBytes(n: Int): ByteArray {
            if (offset + n > data.size) {
                throw DecodingException("Unexpected end of input")
            }
            val result = data.copyOfRange(offset, offset + n)
            offset += n
            return result
        }
    }

    private fun readLength(state: DecodeState, additionalInfo: Int): Long {
        return when {
            additionalInfo < 24 -> additionalInfo.toLong()
            additionalInfo == 24 -> state.readByte().toLong()
            additionalInfo == 25 -> {
                val b = state.readBytes(2)
                (((b[0].toInt() and 0xFF) shl 8) or (b[1].toInt() and 0xFF)).toLong()
            }
            additionalInfo == 26 -> {
                val b = state.readBytes(4)
                ((b[0].toInt() and 0xFF).toLong() shl 24) or
                    ((b[1].toInt() and 0xFF).toLong() shl 16) or
                    ((b[2].toInt() and 0xFF).toLong() shl 8) or
                    (b[3].toInt() and 0xFF).toLong()
            }
            additionalInfo == 27 -> {
                val b = state.readBytes(8)
                ((b[0].toInt() and 0xFF).toLong() shl 56) or
                    ((b[1].toInt() and 0xFF).toLong() shl 48) or
                    ((b[2].toInt() and 0xFF).toLong() shl 40) or
                    ((b[3].toInt() and 0xFF).toLong() shl 32) or
                    ((b[4].toInt() and 0xFF).toLong() shl 24) or
                    ((b[5].toInt() and 0xFF).toLong() shl 16) or
                    ((b[6].toInt() and 0xFF).toLong() shl 8) or
                    (b[7].toInt() and 0xFF).toLong()
            }
            else -> throw DecodingException("Unsupported length encoding: $additionalInfo")
        }
    }

    private fun readCborBytes(state: DecodeState): ByteArray {
        val initial = state.readByte()
        val majorType = initial shr 5
        val additionalInfo = initial and 0x1F

        if (majorType != MAJOR_BYTES) {
            throw DecodingException("Expected byte string, got major type $majorType")
        }

        val length = readLength(state, additionalInfo).toInt()
        return state.readBytes(length)
    }

    private fun readCborText(state: DecodeState): String {
        val initial = state.readByte()
        val majorType = initial shr 5
        val additionalInfo = initial and 0x1F

        if (majorType != MAJOR_TEXT) {
            throw DecodingException("Expected text string, got major type $majorType")
        }

        val length = readLength(state, additionalInfo).toInt()
        val textBytes = state.readBytes(length)
        return String(textBytes, StandardCharsets.UTF_8)
    }

    private fun readMapHeader(state: DecodeState): Int {
        val initial = state.readByte()
        val majorType = initial shr 5
        val additionalInfo = initial and 0x1F

        if (majorType != MAJOR_MAP) {
            throw MalformedReceiptException("Expected map, got major type $majorType")
        }

        return readLength(state, additionalInfo).toInt()
    }

    private fun readArrayHeader(state: DecodeState): Int {
        val initial = state.readByte()
        val majorType = initial shr 5
        val additionalInfo = initial and 0x1F

        if (majorType != MAJOR_ARRAY) {
            throw DecodingException("Expected array, got major type $majorType")
        }

        return readLength(state, additionalInfo).toInt()
    }

    /**
     * Decoded receipt data.
     */
    data class DecodedReceipt(
        val author: ByteArray,
        val schema: String,
        val refs: List<ByteArray>,
        val payload: ByteArray,
        val signature: ByteArray
    )

    /**
     * Decode a receipt from canonical CBOR bytes.
     */
    fun decodeReceipt(data: ByteArray): DecodedReceipt {
        val state = DecodeState(data)

        val mapLen = readMapHeader(state)
        if (mapLen != 5) {
            throw MalformedReceiptException("Expected 5 fields, got $mapLen")
        }

        var author: ByteArray? = null
        var schema: String? = null
        var refs: List<ByteArray>? = null
        var payload: ByteArray? = null
        var signature: ByteArray? = null

        for (i in 0 until 5) {
            val key = readCborText(state)

            when (key) {
                "author" -> author = readCborBytes(state)
                "schema" -> schema = readCborText(state)
                "refs" -> {
                    val refCount = readArrayHeader(state)
                    refs = (0 until refCount).map {
                        val refBytes = readCborBytes(state)
                        if (refBytes.size != Constants.RECEIPT_ID_SIZE) {
                            throw MalformedReceiptException("Ref must be ${Constants.RECEIPT_ID_SIZE} bytes")
                        }
                        refBytes
                    }
                }
                "payload" -> payload = readCborBytes(state)
                "signature" -> signature = readCborBytes(state)
                else -> throw MalformedReceiptException("Unknown key: $key")
            }
        }

        if (author == null || author.size != Constants.PUBLIC_KEY_SIZE) {
            throw MalformedReceiptException("Invalid author")
        }
        if (schema == null) {
            throw MalformedReceiptException("Missing schema")
        }
        if (refs == null) {
            throw MalformedReceiptException("Missing refs")
        }
        if (payload == null) {
            throw MalformedReceiptException("Missing payload")
        }
        if (signature == null || signature.size != Constants.SIGNATURE_SIZE) {
            throw MalformedReceiptException("Invalid signature")
        }

        return DecodedReceipt(author, schema, refs, payload, signature)
    }
}
