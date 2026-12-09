package ge.proofofhuman

import com.google.gson.JsonParser
import java.security.MessageDigest
import java.util.Base64
import kotlin.test.Test
import java.security.KeyFactory
import java.security.Signature
import java.security.spec.X509EncodedKeySpec
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotEquals
import kotlin.test.assertTrue

class DAISigningTest {

    // ── computeTxHash ────────────────────────────────────────────────────────

    @Test
    fun `computeTxHash returns 64-char hex`() {
        val h = DAISigning.computeTxHash("daiA", "daiB", 1_000_000_000L, 0L, 1L, 1_700_000_000_000L, "")
        assertEquals(64, h.length)
        assertTrue(h.all { it.isDigit() || it in 'a'..'f' })
    }

    @Test
    fun `computeTxHash is deterministic`() {
        val h1 = DAISigning.computeTxHash("daiA", "daiB", 1_000_000_000L, 0L, 1L, 1_700_000_000_000L, "")
        val h2 = DAISigning.computeTxHash("daiA", "daiB", 1_000_000_000L, 0L, 1L, 1_700_000_000_000L, "")
        assertEquals(h1, h2)
    }

    @Test
    fun `computeTxHash differs for different amounts`() {
        val h1 = DAISigning.computeTxHash("daiA", "daiB", 1_000_000_000L, 0L, 1L, 1_700_000_000_000L, "")
        val h2 = DAISigning.computeTxHash("daiA", "daiB", 2_000_000_000L, 0L, 1L, 1_700_000_000_000L, "")
        assertNotEquals(h1, h2)
    }

    /**
     * Fixed value computed by the node's own algorithm — `crypto.createHash('sha256')
     * .update(JSON.stringify({from,to,amount,fee,nonce,timestamp,memo})).digest('hex')` —
     * for these exact inputs. The node recomputes and verifies this hash server-side
     * (WalletManager.applyTransaction), so any mismatch here means real transactions
     * built by this library would be silently rejected. Same fixture used in the Rust
     * and iOS SDKs.
     */
    @Test
    fun `computeTxHash matches node reference value`() {
        val h = DAISigning.computeTxHash("daiA", "daiB", 1_000_000_000L, 5L, 3L, 1_700_000_000_000L, "hello")
        assertEquals("935a2c2bc7a3ed2419d2001b834dbfd7a54d3a3bbb0223664b6f87c15cbf0968", h)
    }

    @Test
    fun `openapi instruction hashes after memo with sorted keys`() {
        val messy = JsonParser.parseString(
            """{"servers":[{"url":"https://agent.example/v1"}],"openapi":"3.0.3","info":{"version":"1","title":"Bridge DAI"},"paths":{"/bridge":{"post":{"x-request":{"hops":2,"dryRun":false,"chain":"solana","amount":"1.5"},"operationId":"bridgeTransfer"}}}}"""
        )
        val h = DAISigning.computeTxHash("daiA", "daiB", 1_000_000_000L, 0L, 1L, 1_700_000_000_000L, "", messy)
        assertEquals("1756b59d80144cf624b07ab1f4b44361809bbdb44fa14a47a4043d1e0b194371", h)
        val plain = DAISigning.computeTxHash("daiA", "daiB", 1_000_000_000L, 0L, 1L, 1_700_000_000_000L, "")
        assertEquals(plain, DAISigning.computeTxHash("daiA", "daiB", 1_000_000_000L, 0L, 1L, 1_700_000_000_000L, "", null))
        assertNotEquals(plain, h)
    }

    /**
     * A memo containing JSON-special characters must be escaped the same way
     * JavaScript's `JSON.stringify` would escape it, or the hash silently diverges
     * from what the node (re)computes and the transaction is rejected.
     */
    @Test
    fun `computeTxHash escapes special characters in memo`() {
        val memo = "say \"hi\"\\new\nline"
        val h = DAISigning.computeTxHash("daiA", "daiB", 1L, 0L, 1L, 1L, memo)
        assertEquals(64, h.length)

        // The unescaped-interpolation bug this guards against would produce a *different*
        // hash than the properly-escaped one — assert it doesn't equal the hash of the
        // naively-interpolated (broken) payload.
        val naive = """{"from":"daiA","to":"daiB","amount":1,"fee":0,"nonce":1,"timestamp":1,"memo":"$memo"}"""
        val naiveHash = MessageDigest.getInstance("SHA-256")
            .digest(naive.toByteArray(Charsets.UTF_8))
            .joinToString("") { "%02x".format(it) }
        assertNotEquals(naiveHash, h, "expected properly-escaped JSON to differ from the naive/unescaped interpolation for a memo containing special characters")
    }

    // ── computeJobPaymentHash ────────────────────────────────────────────────

    @Test
    fun `computeJobPaymentHash returns 64-char hex`() {
        val h = DAISigning.computeJobPaymentHash("job-1", "daiA", "daiMiner", 500_000_000L, 0L)
        assertEquals(64, h.length)
        assertTrue(h.all { it.isDigit() || it in 'a'..'f' })
    }

    @Test
    fun `computeJobPaymentHash is deterministic`() {
        val h1 = DAISigning.computeJobPaymentHash("job-1", "daiA", "daiMiner", 500_000_000L, 0L)
        val h2 = DAISigning.computeJobPaymentHash("job-1", "daiA", "daiMiner", 500_000_000L, 0L)
        assertEquals(h1, h2)
    }

    /**
     * Fixed value computed by the node's own algorithm for these exact inputs — see
     * `computeJobPaymentHash` in miner-node.js. The node recomputes and verifies this
     * hash server-side before debiting the requester, so any mismatch here means real
     * jobs submitted by this library would be rejected outright. Same fixture used in
     * the JS, Python, Rust, and iOS SDKs.
     */
    @Test
    fun `computeJobPaymentHash matches node reference value`() {
        val h = DAISigning.computeJobPaymentHash("job-abc", "daiAlice", "daiMiner", 500_000_000L, 3L)
        assertEquals("801deeac9ce07b1931954d9e50569f8c4521c1f934fcecb00e831f172bcd46aa", h)
    }

    @Test
    fun `signJobPayment returns txHash and signature`() {
        val kp = DAISigning.generateKeyPair()
        val payment = DAISigning.signJobPayment("job-1", "daiA", "daiMiner", 500_000_000L, 0L, kp.signingPrivateKey)
        assertEquals(DAISigning.computeJobPaymentHash("job-1", "daiA", "daiMiner", 500_000_000L, 0L), payment.txHash)
        assertEquals(64, Base64.getDecoder().decode(payment.signature).size)
        assertEquals(1952, Base64.getDecoder().decode(payment.mldsaPublicKey).size)
        assertEquals(3309, Base64.getDecoder().decode(payment.mldsaSignature).size)
    }

    @Test
    fun `mldsa public key matches node and node signature verifies`() {
        val pem = """-----BEGIN PRIVATE KEY-----
MC4CAQAwBQYDK2VwBCIEIBERERERERERERERERERERERERERERERERERERERERER
-----END PRIVATE KEY-----
"""
        val signed = DAISigning.signHybrid("dai-mldsa65-v1-interop", pem)
        assertEquals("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", signed.mldsaPublicKey)
        val pk = Base64.getDecoder().decode(signed.mldsaPublicKey)
        val nodeSig = Base64.getDecoder().decode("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")
        val pub = org.bouncycastle.crypto.params.MLDSAPublicKeyParameters(
            org.bouncycastle.crypto.params.MLDSAParameters.ml_dsa_65, pk,
        )
        val verifier = org.bouncycastle.crypto.signers.MLDSASigner()
        verifier.init(false, pub)
        val msg = "dai-mldsa65-v1-interop".toByteArray(Charsets.UTF_8)
        verifier.update(msg, 0, msg.size)
        assertTrue(verifier.verifySignature(nodeSig))
    }

    @Test
    fun `openChannel signs the state hash and feedback leaves stepId out`() {
        val kp = DAISigning.generateKeyPair()
        val provider = "dai" + "ab".repeat(20)
        val channelId = "cd".repeat(32)
        val opened = DAISigning.openChannel(
            ChannelOpen(channelId, 1_000_000_000L, provider, kp.address, "program", "chess-1", 500L),
            kp,
        )
        assertEquals("channel-open", opened["type"])
        assertEquals(0, opened["seq"])
        assertEquals(0, opened["spent"])
        assertEquals(DAISigning.EMPTY_RECEIPT_HASH, opened["receiptHash"])
        assertEquals(kp.signingPublicKey, opened["signingPublicKey"])
        assertEquals(1952, Base64.getDecoder().decode(opened["mldsaPublicKey"] as String).size)
        assertEquals(3309, Base64.getDecoder().decode(opened["mldsaSignature"] as String).size)

        val canonical = """{"v":1,"channelId":"$channelId","seq":0,"cap":1000000000,"spent":0,"receiptHash":"${DAISigning.EMPTY_RECEIPT_HASH}","provider":"$provider","requester":"${kp.address}","subject":{"kind":"program","id":"chess-1"},"expires":500}"""
        val digest = MessageDigest.getInstance("SHA-256").digest(canonical.toByteArray(Charsets.UTF_8))
            .joinToString("") { "%02x".format(it) }
        val pubBytes = Base64.getDecoder().decode(
            kp.signingPublicKey.lines().filter { !it.startsWith("-----") }.joinToString(""),
        )
        val pub = KeyFactory.getInstance("Ed25519").generatePublic(X509EncodedKeySpec(pubBytes))
        fun verify(message: String): Boolean {
            val sig = Signature.getInstance("Ed25519")
            sig.initVerify(pub)
            sig.update(message.toByteArray(Charsets.UTF_8))
            return sig.verify(Base64.getDecoder().decode(opened["signature"] as String))
        }
        assertTrue(verify(digest))
        assertFalse(verify(canonical))

        val (low, penalty) = DAISigning.feedbackSignBytes("job-1", "daiMiner", "daiRequester", 2)
        assertEquals(5, penalty)
        assertFalse(low.contains("stepId"))
        assertEquals(
            """{"jobId":"job-1","minerAddress":"daiMiner","requesterAddress":"daiRequester","stars":2,"penalty":5}""",
            low,
        )
        val (_, neutral) = DAISigning.feedbackSignBytes("job-1", "daiMiner", "daiRequester", 3)
        assertEquals(0, neutral)
    }
}
