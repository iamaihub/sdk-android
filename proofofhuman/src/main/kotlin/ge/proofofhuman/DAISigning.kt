package ge.proofofhuman

import com.google.gson.JsonElement
import com.google.gson.JsonParser
import com.google.gson.JsonPrimitive
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.Signature
import java.security.spec.PKCS8EncodedKeySpec
import java.util.Base64
import kotlin.math.abs
import org.bouncycastle.crypto.digests.SHA256Digest
import org.bouncycastle.crypto.generators.HKDFBytesGenerator
import org.bouncycastle.crypto.params.HKDFParameters
import org.bouncycastle.crypto.params.MLDSAParameters
import org.bouncycastle.crypto.params.MLDSAPrivateKeyParameters
import org.bouncycastle.crypto.signers.MLDSASigner

/**
 * Ed25519 signing utilities for DAI transactions.
 *
 * Key format: PKCS8 PEM private key, SPKI PEM public key — matching the DAI node
 * and the JS/Python SDKs.
 */
/** Fields for a channel-open. Cap is μDAI. */
data class ChannelOpen(
    val channelId: String,
    val cap: Long,
    val provider: String,
    val requester: String,
    val subjectKind: String,
    val subjectId: String,
    val expires: Long,
)

object DAISigning {

    private val MLDSA_INFO = "dai-mldsa65-v1".toByteArray()

    /** Ed25519 signature plus ML-DSA-65 over the same message. */
    data class HybridSignature(
        val signature: String,
        val mldsaSignature: String,
        val mldsaPublicKey: String,
    )

    /** Signed job-fee payment, ready for the `paymentTx` field. */
    data class JobPayment(
        val txHash: String,
        val signature: String,
        val mldsaSignature: String,
        val mldsaPublicKey: String,
    )

    // ── PEM helpers ───────────────────────────────────────────────────────────

    private fun pemToBytes(pem: String): ByteArray {
        val stripped = pem
            .lines()
            .filter { !it.startsWith("-----") }
            .joinToString("")
        return Base64.getDecoder().decode(stripped)
    }

    private fun bytesToPem(bytes: ByteArray, type: String): String {
        val b64 = Base64.getMimeEncoder(64, "\n".toByteArray()).encodeToString(bytes)
        return "-----BEGIN $type-----\n$b64\n-----END $type-----\n"
    }

    // ── Key generation ────────────────────────────────────────────────────────

    /**
     * Generate a fresh Ed25519 keypair compatible with the DAI node.
     *
     * ```kotlin
     * val kp = DAISigning.generateKeyPair()
     * dai.registerSigningKey(myAddress, kp.signingPublicKey, DAISigning.createSigningProof(myAddress, kp.signingPrivateKey))
     * ```
     */
    fun deriveAddressFromSigningKey(signingPublicKey: String): String {
        val digest = MessageDigest.getInstance("SHA-256")
            .digest(signingPublicKey.toByteArray(Charsets.UTF_8))
        val hex = digest.joinToString("") { "%02x".format(it) }
        return "dai" + hex.take(40)
    }

    fun generateKeyPair(): KeyPair {
        val gen = KeyPairGenerator.getInstance("Ed25519")
        val kp  = gen.generateKeyPair()
        val pubPem = bytesToPem(kp.public.encoded, "PUBLIC KEY")
        return KeyPair(
            signingPrivateKey = bytesToPem(kp.private.encoded, "PRIVATE KEY"),
            signingPublicKey  = pubPem,
            address           = deriveAddressFromSigningKey(pubPem),
        )
    }

    // ── Signing ───────────────────────────────────────────────────────────────

    /**
     * Sign an arbitrary UTF-8 message with an Ed25519 private key (PKCS8 PEM).
     * Returns a base64-encoded signature, matching the DAI node's signature format.
     */
    fun signData(message: String, privateKeyPem: String): String {
        val kf   = KeyFactory.getInstance("Ed25519")
        val spec = PKCS8EncodedKeySpec(pemToBytes(privateKeyPem))
        val key  = kf.generatePrivate(spec)
        val sig  = Signature.getInstance("Ed25519")
        sig.initSign(key)
        sig.update(message.toByteArray(Charsets.UTF_8))
        return Base64.getEncoder().encodeToString(sig.sign())
    }

    private fun hkdf(ikm: ByteArray, salt: ByteArray, info: ByteArray, len: Int): ByteArray {
        val gen = HKDFBytesGenerator(SHA256Digest())
        gen.init(HKDFParameters(ikm, salt, info))
        val out = ByteArray(len)
        gen.generateBytes(out, 0, len)
        return out
    }

    /** Raw 32-byte Ed25519 seed: the last 32 bytes of the PKCS#8 DER, as on the node. */
    private fun ed25519Seed(privateKeyPem: String): ByteArray {
        val der = pemToBytes(privateKeyPem)
        require(der.size >= 32) { "ed25519 private key has no seed" }
        return der.copyOfRange(der.size - 32, der.size)
    }

    /**
     * Ed25519 signature plus ML-DSA-65 over the same UTF-8 message.
     *
     * The ML-DSA seed is HKDF-SHA256 of the Ed25519 seed (empty salt, info
     * `dai-mldsa65-v1`). `mldsaPublicKey` is the raw 1952-byte key, base64.
     * `mldsaSignature` is the raw 3309-byte signature, base64.
     */
    fun signHybrid(message: String, privateKeyPem: String): HybridSignature {
        val signature = signData(message, privateKeyPem)
        val seed = hkdf(ed25519Seed(privateKeyPem), ByteArray(0), MLDSA_INFO, 32)
        val priv = MLDSAPrivateKeyParameters(MLDSAParameters.ml_dsa_65, seed)
        val pk = priv.publicKey
        val signer = MLDSASigner()
        signer.init(true, priv)
        val msg = message.toByteArray(Charsets.UTF_8)
        signer.update(msg, 0, msg.size)
        val sig = signer.generateSignature()
        require(pk.size == 1952 && sig.size == 3309) { "unexpected ML-DSA-65 size" }
        return HybridSignature(
            signature = signature,
            mldsaSignature = Base64.getEncoder().encodeToString(sig),
            mldsaPublicKey = Base64.getEncoder().encodeToString(pk),
        )
    }

    /** sha256 of the empty string. A channel open uses this receipt hash. */
    const val EMPTY_RECEIPT_HASH = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

    private fun sha256Hex(text: String): String {
        val digest = MessageDigest.getInstance("SHA-256").digest(text.toByteArray(Charsets.UTF_8))
        return digest.joinToString("") { "%02x".format(it) }
    }

    private fun isDaiAddress(value: String): Boolean =
        value.length == 43 && value.startsWith("dai") && value.drop(3).all { it in '0'..'9' || it in 'a'..'f' }

    /**
     * UTF-8 JSON the requester signs. stepId is not in these bytes.
     * Stars 1 or 2 set penalty 5. Any other star sets penalty 0.
     */
    fun feedbackSignBytes(jobId: String, minerAddress: String, requesterAddress: String, stars: Int): Pair<String, Int> {
        val penalty = if (stars == 1 || stars == 2) 5 else 0
        val bytes = """{"jobId":"${jsonEscape(jobId)}","minerAddress":"${jsonEscape(minerAddress)}","requesterAddress":"${jsonEscape(requesterAddress)}","stars":$stars,"penalty":$penalty}"""
        return bytes to penalty
    }

    /**
     * Build a channel-open ledger transition.
     * There is no HTTP open route. The requester signs the SHA-256 hex of the
     * canonical state JSON, not the JSON. Open is seq 0, spent 0, and the empty receipt hash.
     */
    fun openChannel(input: ChannelOpen, keyPair: KeyPair): Map<String, Any> {
        require(input.channelId.length == 64 && input.channelId.all { it in '0'..'9' || it in 'a'..'f' }) {
            "channelId must be 64 hex characters"
        }
        require(input.cap >= 1) { "cap must be an integer" }
        require(input.expires >= 1) { "expires must be an integer" }
        require(isDaiAddress(input.provider)) { "provider is not a dai address" }
        require(isDaiAddress(input.requester)) { "requester is not a dai address" }
        require(input.provider != input.requester) { "provider and requester are the same" }
        require(input.subjectKind.isNotEmpty() && input.subjectId.isNotEmpty()) { "subject is required" }
        require(deriveAddressFromSigningKey(keyPair.signingPublicKey) == input.requester) {
            "requester does not match the signing key"
        }
        val canonical = """{"v":1,"channelId":"${input.channelId}","seq":0,"cap":${input.cap},"spent":0,"receiptHash":"$EMPTY_RECEIPT_HASH","provider":"${input.provider}","requester":"${input.requester}","subject":{"kind":"${jsonEscape(input.subjectKind)}","id":"${jsonEscape(input.subjectId)}"},"expires":${input.expires}}"""
        val signed = signHybrid(sha256Hex(canonical), keyPair.signingPrivateKey)
        return linkedMapOf(
            "type" to "channel-open",
            "v" to 1,
            "channelId" to input.channelId,
            "seq" to 0,
            "cap" to input.cap,
            "spent" to 0,
            "receiptHash" to EMPTY_RECEIPT_HASH,
            "provider" to input.provider,
            "requester" to input.requester,
            "subject" to mapOf("kind" to input.subjectKind, "id" to input.subjectId),
            "expires" to input.expires,
            "signingPublicKey" to keyPair.signingPublicKey,
            "signature" to signed.signature,
            "mldsaSignature" to signed.mldsaSignature,
            "mldsaPublicKey" to signed.mldsaPublicKey,
        )
    }

    /**
     * Build the proof needed by [DAIClient.registerSigningKey].
     *
     * The proof is a base64 signature of the wallet address, proving ownership
     * of the private key corresponding to the public key being registered.
     */
    fun createSigningProof(walletAddress: String, privateKeyPem: String): String =
        signData(walletAddress, privateKeyPem)

    /** Build the rotation proof required to replace an existing registered key. */
    fun createRotationProof(
        address: String,
        newSigningPublicKey: String,
        existingPrivateKeyPem: String,
    ): String {
        val payload = """{"action":"rotate-key","address":"${jsonEscape(address)}","newSigningPublicKey":"${jsonEscape(newSigningPublicKey)}"}"""
        return signData(payload, existingPrivateKeyPem)
    }

    // ── Transaction ───────────────────────────────────────────────────────────

    /**
     * Escape a string for embedding in the canonical JSON payload below, matching
     * JavaScript's `JSON.stringify` escaping exactly (`"`, `\`, and control characters).
     * Required for [computeTxHash] to byte-for-byte match the node's own hash — the node
     * recomputes this hash from the transaction's fields and rejects any transaction
     * whose `txHash` doesn't match, so any escaping divergence (e.g. an unescaped `"`
     * in a memo) would make the resulting transaction unsendable.
     */
    private fun jsonEscape(s: String): String {
        val sb = StringBuilder(s.length)
        for (c in s) {
            when (c) {
                '"' -> sb.append("\\\"")
                '\\' -> sb.append("\\\\")
                '\n' -> sb.append("\\n")
                '\r' -> sb.append("\\r")
                '\t' -> sb.append("\\t")
                '\b' -> sb.append("\\b")
                '\u000C' -> sb.append("\\f")
                else -> if (c.code < 0x20) sb.append("\\u%04x".format(c.code)) else sb.append(c)
            }
        }
        return sb.toString()
    }

    private val HTTP_METHODS = setOf("get", "put", "post", "delete", "options", "head", "patch", "trace")
    private val OPENAPI_VERSION = Regex("""3\.\d+\.\d+""")

    private fun rejectUnsafe(s: String, what: String) {
        var i = 0
        while (i < s.length) {
            val c = s[i].code
            if (c == 0x2028 || c == 0x2029) throw IllegalArgumentException("openapi $what contains U+2028 or U+2029")
            if (c in 0xD800..0xDBFF) {
                if (i + 1 < s.length && s[i + 1].code in 0xDC00..0xDFFF) { i += 2; continue }
                throw IllegalArgumentException("openapi $what has an unpaired surrogate")
            }
            if (c in 0xDC00..0xDFFF) throw IllegalArgumentException("openapi $what has an unpaired surrogate")
            i++
        }
    }

    private fun canonicalJson(el: JsonElement, depth: Int = 0): String {
        if (depth > 32) throw IllegalArgumentException("openapi document is too deep")
        if (el.isJsonNull) return "null"
        if (el.isJsonPrimitive) return canonicalPrimitive(el.asJsonPrimitive)
        if (el.isJsonArray) {
            return el.asJsonArray.joinToString(",", "[", "]") { canonicalJson(it, depth + 1) }
        }
        val obj = el.asJsonObject
        val keys = obj.keySet().sorted()
        return keys.joinToString(",", "{", "}") { k ->
            rejectUnsafe(k, "key")
            "\"${jsonEscape(k)}\":${canonicalJson(obj.get(k), depth + 1)}"
        }
    }

    private fun canonicalPrimitive(p: JsonPrimitive): String {
        if (p.isBoolean) return if (p.asBoolean) "true" else "false"
        if (p.isString) {
            rejectUnsafe(p.asString, "string")
            return "\"${jsonEscape(p.asString)}\""
        }
        val raw = p.asString
        val d = raw.toDouble()
        if (!d.isFinite()) throw IllegalArgumentException("openapi number must be finite")
        if (d % 1.0 == 0.0 && abs(d) <= 9007199254740991.0) return d.toLong().toString()
        return java.math.BigDecimal(raw).stripTrailingZeros().toPlainString()
    }

    /**
     * Validate an OpenAPI 3 instruction. Null means the transfer carries none.
     * A JSON string is parsed. Exactly one path and one operation, with operationId.
     * The returned element is the canonical document.
     */
    fun normalizeOpenapi(value: JsonElement?): JsonElement? {
        if (value == null || value.isJsonNull) return null
        val doc = if (value.isJsonPrimitive && value.asJsonPrimitive.isString) {
            val text = value.asString
            if (text.isEmpty()) return null
            try {
                JsonParser.parseString(text)
            } catch (e: Exception) {
                throw IllegalArgumentException("openapi must be a JSON object")
            }
        } else value
        if (!doc.isJsonObject) throw IllegalArgumentException("openapi must be a JSON object")
        val obj = doc.asJsonObject
        val version = obj.get("openapi")?.takeIf { it.isJsonPrimitive && it.asJsonPrimitive.isString }?.asString
        if (version == null || !OPENAPI_VERSION.matches(version)) {
            throw IllegalArgumentException("openapi version must be 3.x.y")
        }
        val info = obj.get("info")?.takeIf { it.isJsonObject }?.asJsonObject
            ?: throw IllegalArgumentException("openapi info is required")
        val title = info.get("title")?.takeIf { it.isJsonPrimitive && it.asJsonPrimitive.isString }?.asString
        val infoVersion = info.get("version")?.takeIf { it.isJsonPrimitive && it.asJsonPrimitive.isString }?.asString
        if (title == null || title.isBlank()) throw IllegalArgumentException("openapi info.title is required")
        if (infoVersion == null || infoVersion.isBlank()) throw IllegalArgumentException("openapi info.version is required")
        val pathsEl = obj.get("paths")
        if (pathsEl == null || !pathsEl.isJsonObject) throw IllegalArgumentException("openapi paths is required")
        val paths = pathsEl.asJsonObject
        if (paths.size() != 1) throw IllegalArgumentException("openapi instruction must have exactly one path")
        val itemEl = paths.entrySet().first().value
        if (!itemEl.isJsonObject) throw IllegalArgumentException("openapi path item must be an object")
        val item = itemEl.asJsonObject
        val ops = item.keySet().filter { it in HTTP_METHODS }
        if (ops.size != 1) throw IllegalArgumentException("openapi instruction must have exactly one operation")
        val opEl = item.get(ops[0])
        if (opEl == null || !opEl.isJsonObject) throw IllegalArgumentException("openapi operation must be an object")
        val operationId = opEl.asJsonObject.get("operationId")
            ?.takeIf { it.isJsonPrimitive && it.asJsonPrimitive.isString }?.asString
        if (operationId == null || operationId.isBlank()) throw IllegalArgumentException("openapi operationId is required")
        if (obj.has("servers") && !obj.get("servers").isJsonNull) {
            val servers = obj.get("servers")
            if (!servers.isJsonArray) throw IllegalArgumentException("openapi servers must be an array")
            for (server in servers.asJsonArray) {
                val url = server?.takeIf { it.isJsonObject }?.asJsonObject?.get("url")
                    ?.takeIf { it.isJsonPrimitive && it.asJsonPrimitive.isString }?.asString
                if (url.isNullOrEmpty()) throw IllegalArgumentException("openapi servers entries must include a url")
            }
        }
        val canonical = canonicalJson(doc)
        if (canonical.toByteArray(Charsets.UTF_8).size > 8192) {
            throw IllegalArgumentException("openapi instruction exceeds 8192 bytes")
        }
        return JsonParser.parseString(canonical)
    }

    /** Compute the SHA-256 transaction hash over canonical fields. Returns hex string. */
    fun computeTxHash(
        from: String,
        to: String,
        amount: Long,
        fee: Long,
        nonce: Long,
        timestamp: Long,
        memo: String,
        openapi: JsonElement? = null,
    ): String {
        val instruction = normalizeOpenapi(openapi)
        val openapiPart = if (instruction == null) "" else ""","openapi":${canonicalJson(instruction)}"""
        val canonical = """{"from":"${jsonEscape(from)}","to":"${jsonEscape(to)}","amount":$amount,"fee":$fee,"nonce":$nonce,"timestamp":$timestamp,"memo":"${jsonEscape(memo)}"$openapiPart}"""
        return MessageDigest.getInstance("SHA-256")
            .digest(canonical.toByteArray(Charsets.UTF_8))
            .joinToString("") { "%02x".format(it) }
    }

    // ── Job fee payment ──────────────────────────────────────────────────────

    /**
     * Compute the canonical payment hash for a job fee. Binds the fee to one specific
     * job + miner + amount + nonce, so a signature over it can't be replayed against a
     * different job or a higher budget. Must byte-for-byte match the node's own
     * `computeJobPaymentHash`.
     */
    fun computeJobPaymentHash(
        jobId: String,
        requesterAddress: String,
        minerAddress: String,
        amount: Long,
        nonce: Long,
    ): String {
        val canonical = """{"jobId":"${jsonEscape(jobId)}","requesterAddress":"${jsonEscape(requesterAddress)}","minerAddress":"${jsonEscape(minerAddress)}","amount":$amount,"nonce":$nonce}"""
        return MessageDigest.getInstance("SHA-256")
            .digest(canonical.toByteArray(Charsets.UTF_8))
            .joinToString("") { "%02x".format(it) }
    }

    /**
     * Sign a fee payment authorizing a fee-required job (skill execution, or a
     * model/dataset compute job). The result goes in the `paymentTx` field of a
     * `POST /job` request — the node verifies the signature and debits the
     * requester's balance before it will run the job at all.
     */
    fun signJobPayment(
        jobId: String,
        requesterAddress: String,
        minerAddress: String,
        amount: Long,
        nonce: Long,
        privateKeyPem: String,
    ): JobPayment {
        val txHash = computeJobPaymentHash(jobId, requesterAddress, minerAddress, amount, nonce)
        val signed = signHybrid(txHash, privateKeyPem)
        return JobPayment(txHash, signed.signature, signed.mldsaSignature, signed.mldsaPublicKey)
    }

    /**
     * Generate a client-side job id (`job-<millis>-<8 random hex chars>`), matching
     * the shape the node itself would generate if `id` were omitted from the request.
     * Fee-required jobs must fix the id before signing, since the payment proof is
     * bound to it.
     */
    fun generateJobId(): String {
        val millis = System.currentTimeMillis()
        val suffix = ByteArray(4).also { java.security.SecureRandom().nextBytes(it) }
            .joinToString("") { "%02x".format(it) }
        return "job-$millis-$suffix"
    }

    /**
     * Build an unsigned DAI transfer transaction.
     *
     * @param from       Sender address (`dai...`).
     * @param to         Recipient address.
     * @param amountDai  Amount in DAI (e.g. 1.5 → 1_500_000_000 μDAI).
     * @param nonce      Sender's current nonce + 1. Fetch via [DAIClient.getNonce].
     * @param fee        Miner fee in μDAI (default 0).
     * @param memo       Optional memo string.
     * @param openapi    OpenAPI 3 instruction. Omit for a plain transfer.
     */
    fun buildTransfer(
        from: String,
        to: String,
        amountDai: Double,
        nonce: Long,
        fee: Long = 0L,
        memo: String = "",
        openapi: JsonElement? = null,
    ): DAITx {
        val amount    = (amountDai * 1_000_000_000).toLong()
        val timestamp = System.currentTimeMillis()
        val instruction = normalizeOpenapi(openapi)
        val txHash    = computeTxHash(from, to, amount, fee, nonce, timestamp, memo, instruction)
        return DAITx(
            from      = from,
            to        = to,
            amount    = amount,
            fee       = fee,
            nonce     = nonce,
            timestamp = timestamp,
            memo      = memo,
            openapi   = instruction,
            txHash    = txHash,
        )
    }

    /**
     * Sign a transaction built with [buildTransfer].
     *
     * After signing, submit via [DAIClient.submitTransaction].
     *
     * @param tx      Unsigned transaction from [buildTransfer].
     * @param keyPair Ed25519 keypair from [generateKeyPair] (both keys required).
     */
    fun signTransaction(tx: DAITx, keyPair: KeyPair): DAITx {
        require(tx.txHash != null) { "tx.txHash is null — call buildTransfer() first" }
        val signed = signHybrid(tx.txHash, keyPair.signingPrivateKey)
        return tx.copy(
            signature        = signed.signature,
            signingPublicKey = keyPair.signingPublicKey,
            mldsaSignature   = signed.mldsaSignature,
            mldsaPublicKey   = signed.mldsaPublicKey,
        )
    }

    /**
     * Sign a transaction using explicit PEM keys.
     *
     * @param tx            Unsigned transaction from [buildTransfer].
     * @param privateKeyPem PKCS8 PEM private key.
     * @param publicKeyPem  SPKI PEM public key (must match the private key).
     */
    fun signTransaction(tx: DAITx, privateKeyPem: String, publicKeyPem: String): DAITx {
        require(tx.txHash != null) { "tx.txHash is null — call buildTransfer() first" }
        val signed = signHybrid(tx.txHash, privateKeyPem)
        return tx.copy(
            signature        = signed.signature,
            signingPublicKey = publicKeyPem,
            mldsaSignature   = signed.mldsaSignature,
            mldsaPublicKey   = signed.mldsaPublicKey,
        )
    }
}
