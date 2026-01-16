package io.chainge.kernel

/**
 * Receipt - Immutable, signed attestation
 *
 * A receipt is an immutable, signed attestation with 4 semantic fields:
 * - author: Who created this (Ed25519 public key)
 * - schema: How to interpret the payload (URI, ASCII only)
 * - refs: Causal references to other receipts (sorted, no duplicates)
 * - payload: The actual content (opaque bytes, <= 64KB)
 */
class Receipt private constructor(
    /** The author's public key (who signed this). */
    val author: Author,
    /** Schema URI (how to interpret the payload). ASCII only, max 256 bytes. */
    val schema: String,
    /** Causal references to other receipts (sorted, no duplicates). */
    val refs: List<ReceiptId>,
    /** The payload (opaque to the kernel). Max 64KB. */
    val payload: ByteArray,
    /** Ed25519 signature over canonical content with domain separation. */
    val signature: Signature
) {
    companion object {
        /**
         * Create and sign a new receipt.
         *
         * Refs are automatically sorted. Duplicate refs are rejected.
         *
         * @param keypair Ed25519 keypair for signing
         * @param schema Schema URI (ASCII only, max 256 bytes)
         * @param refs References to other receipts (will be sorted)
         * @param payload Payload bytes (max 64KB)
         * @return A signed Receipt
         * @throws SchemaTooLongException If schema exceeds 256 bytes
         * @throws SchemaNotAsciiException If schema contains non-ASCII characters
         * @throws TooManyRefsException If more than 128 refs
         * @throws RefsDuplicateException If duplicate refs
         * @throws PayloadTooLargeException If payload exceeds 64KB
         */
        fun create(
            keypair: Keypair,
            schema: String,
            refs: List<ReceiptId>,
            payload: ByteArray
        ): Receipt {
            // Validate schema
            val schemaBytes = schema.toByteArray(Charsets.UTF_8)
            if (schemaBytes.size > Constants.MAX_SCHEMA_LEN) {
                throw SchemaTooLongException(schemaBytes.size)
            }
            if (!isAscii(schema)) {
                throw SchemaNotAsciiException()
            }

            // Validate refs count
            if (refs.size > Constants.MAX_REFS) {
                throw TooManyRefsException(refs.size)
            }

            // Normalize refs: sort and reject duplicates
            val sortedRefs = normalizeRefs(refs)

            // Validate payload
            if (payload.size > Constants.MAX_PAYLOAD_LEN) {
                throw PayloadTooLargeException(payload.size)
            }

            val author = keypair.author

            // Build canonical content and sign
            val contentBytes = Cbor.canonicalContent(
                author.toBytes(),
                schema,
                sortedRefs.map { it.toBytes() },
                payload
            )

            val signMsg = Cbor.signMessage(contentBytes)
            val signature = keypair.sign(signMsg)

            return Receipt(author, schema, sortedRefs, payload.copyOf(), signature)
        }

        /**
         * Decode from canonical CBOR bytes.
         *
         * Validates signature and refs ordering.
         *
         * @param data CBOR-encoded receipt bytes
         * @return Decoded and verified Receipt
         * @throws DecodingException If CBOR parsing fails
         * @throws MalformedReceiptException If structure is invalid
         * @throws InvalidSignatureException If signature is invalid
         * @throws SchemaNotAsciiException If schema is non-ASCII
         * @throws RefsNotSortedException If refs are not sorted
         * @throws RefsDuplicateException If duplicate refs
         */
        fun fromBytes(data: ByteArray): Receipt {
            val decoded = Cbor.decodeReceipt(data)

            // Validate schema is ASCII
            if (!isAscii(decoded.schema)) {
                throw SchemaNotAsciiException()
            }

            // Convert refs
            val refs = decoded.refs.map { ReceiptId.fromBytes(it) }

            // Validate refs are sorted and unique
            validateRefsSorted(refs)

            val author = Author.fromBytes(decoded.author)
            val signature = Signature.fromBytes(decoded.signature)

            val receipt = Receipt(author, decoded.schema, refs, decoded.payload, signature)

            // Verify signature on decode
            receipt.verify()

            return receipt
        }

        private fun isAscii(s: String): Boolean = s.all { it.code < 128 }

        private fun normalizeRefs(refs: List<ReceiptId>): List<ReceiptId> {
            if (refs.size <= 1) return refs.toList()

            val sorted = refs.sorted()

            // Check for duplicates (adjacent after sort)
            for (i in 1 until sorted.size) {
                if (sorted[i] == sorted[i - 1]) {
                    throw RefsDuplicateException()
                }
            }

            return sorted
        }

        private fun validateRefsSorted(refs: List<ReceiptId>) {
            if (refs.size <= 1) return

            for (i in 1 until refs.size) {
                val cmp = refs[i].compareTo(refs[i - 1])
                when {
                    cmp < 0 -> throw RefsNotSortedException()
                    cmp == 0 -> throw RefsDuplicateException()
                }
            }
        }
    }

    /**
     * Compute the receipt ID (content-addressed SHA-256 hash with domain separation).
     */
    fun id(): ReceiptId = computeReceiptId(toBytes())

    /**
     * Compute the CIDv1 for IPFS interoperability.
     */
    fun cid(): String {
        val receiptBytes = toBytes()
        val hashBytes = sha256(receiptBytes)
        return hashToCid(hashBytes)
    }

    /**
     * Verify the signature with domain separation.
     *
     * @throws InvalidSignatureException If signature is invalid
     */
    fun verify() {
        val contentBytes = Cbor.canonicalContent(
            author.toBytes(),
            schema,
            refs.map { it.toBytes() },
            payload
        )
        val signMsg = Cbor.signMessage(contentBytes)
        author.verify(signMsg, signature.toBytes())
    }

    /**
     * Encode to canonical CBOR bytes.
     */
    fun toBytes(): ByteArray = Cbor.canonicalReceipt(
        author.toBytes(),
        schema,
        refs.map { it.toBytes() },
        payload,
        signature.toBytes()
    )

    /**
     * Check if this receipt references another.
     */
    fun references(receiptId: ReceiptId): Boolean = receiptId in refs

    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is Receipt) return false
        return id() == other.id()
    }

    override fun hashCode(): Int = id().hashCode()

    override fun toString(): String = "Receipt(id=${id().hex.take(16)}..., schema=$schema)"
}
