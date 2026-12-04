package ge.proofofhuman

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotEquals
import kotlin.test.assertFailsWith

class ChatCryptoTest {
    @Test
    fun deterministicKeypair() {
        val a = ChatCrypto.deriveEncryptionKeypair("same")
        val b = ChatCrypto.deriveEncryptionKeypair("same")
        assertEquals(a.publicKeyB64, b.publicKeyB64)
        assertNotEquals(ChatCrypto.deriveEncryptionKeypair("diff").publicKeyB64, a.publicKeyB64)
    }

    @Test
    fun roundTrip() {
        val kp = ChatCrypto.deriveEncryptionKeypair("kotlin-secret")
        val env = ChatCrypto.seal(kp.publicKeyB64, "hello kotlin")
        assertEquals("hello kotlin", ChatCrypto.open(env, kp.privateKeyB64))
    }

    // Byte-compat with the node reference: this envelope was produced by the node's
    // src/security/chat-crypto.js for deriveEncryptionKeypair("rust-interop").
    @Test
    fun opensNodeSealedEnvelope() {
        val kp = ChatCrypto.deriveEncryptionKeypair("rust-interop")
        assertEquals("KEuWmZUz5CWxn2QsMVq2ViPk6AQw5ZpFP7KYwiraiRs=", kp.publicKeyB64)
        val env = ChatCrypto.SealedEnvelope(
            1, "x25519-hkdf-sha256-aes256gcm",
            "iEPANh2KxCPlu4HC29mjejV2w9WWRZQMKLv/jaWWX2Q=",
            "ulySPK2YUEhQsL2X",
            "eUxra8/2d5RYGWoBwCCM6C7o5SjZPmtiVHislyZRzhMqRc73eERb",
        )
        assertEquals("hello from node to rust", ChatCrypto.open(env, kp.privateKeyB64))
    }

    @Test
    fun mlkemPublicKeyMatchesNode() {
        val kp = ChatCrypto.deriveEncryptionKeypair("rust-interop")
        assertEquals(RUST_INTEROP_MLKEM, kp.mlkemPublicKeyB64)
        val env = ChatCrypto.seal(kp.publicKeyB64, "hybrid", kp.mlkemPublicKeyB64)
        assertEquals(2, env.v)
        assertEquals("hybrid", ChatCrypto.open(env, kp.privateKeyB64, kp.mlkemSeedB64))
    }

    @Test
    fun wrongKeyFails() {
        val kp = ChatCrypto.deriveEncryptionKeypair("a")
        val other = ChatCrypto.deriveEncryptionKeypair("b")
        val env = ChatCrypto.seal(kp.publicKeyB64, "x")
        assertFailsWith<Exception> { ChatCrypto.open(env, other.privateKeyB64) }
    }
}

private const val RUST_INTEROP_MLKEM = "t1Z+1RN3WqRkXdZq/Qo5qsl4DBwpR6wDaEE8x5ckiqcdhtFl+HjG1NR0h1kaNSKimpplBceOy2NVfROxD+RUPliUlWc2SwRKwwpjH2hHdFyJZRJ26rwIS8KWaow/dIS+3xaVKgWrKOB97fYksqK+xqYZLMmnN+IqfYO3YGVGvoR5U3WUPayim5lerCi6eCx+/bTAFJTOyAxCHypYGUsckVGc5Ltuk2g5sniAF6sCPmVZx2Aftlqv5zeCC+BcXNaqclI8O/vPngB+kdxwnvfHSXbFoglzGTFd1kO1V5Z+6kZZbHSvxSUIIpy/6LMCf3eZJSqEdLFdf4qIBjSuXOu5laFdcQETSEV3o4UZ/RfDX9micGmOiiVa6EksPlqqxfjNnoYZ5BMP6WGXSopHL6ItEDoSO5VIq2ZVZceDN5Rhehxx3VC99LoFpulrNBC3BAZEUGBKh2Vpz5JQnawEV6qiTxS90soB/ABoiqMSDnMUB0rHkcE5xFRL9ADPQuk1T/yxyLZ/J8wHcCaN7yKpIUSHGtxXxLuBhqsl0UIlMBlUauKe56EIdiO82aVt/xGPTzuKeMqAJHKnIhISMMgcEpMWVcqg9wZ9MOSW7riugIWBzEMP/Mh5dcRQ9qdO2IdJLLAQwfZWFCBgFhAcoMmCMAamecQBqPdZCJw7K9MtckMKOOIrj1x7WEVwRHeGT7YiiLNyuzIBxbANG/NbEzUqttq5cdZjUbmRvTGP0igAA0S1n1ITeIdzSeZAAjfPHwvErLpjsQqqc7u0RZRoCJTN6ROXzvFoAqIOMQcxgsFTapd+gfo8NBpjKwCy3NCaySfGlaK1q6FCq9dZ2tc3kdBAtIu4Kja8ixBBB/JJrTeb+SIJ4maThGUZHvssx7QTFUEmcgGUMEAwTGUY9XtoRjytQXaatXIaDVqA8TfA7fvHL6J0pDJ8LiEEEjVN72mnpZaWk5mp9PITGhcV9+McsJLO+LA4TbSjNhMre0CgVYyPLEaOz6iQFql89IShotpGPWB/xKp9tTPI2Dy1smuOHCDE0pmzZ9MtWolf0SAmOIVKxQBDiNFKTTC5ZyaF4YR7XSN5SNc2TcwStZAgRTcGzfwUOnZbsXgp6ICPmOI2zLqeqMhl6pQqHDlIjlgXSzacpvM5dHyDdLq6ReeECNZmOyBnQovOpDs+GCVVdnOHwLwtzmO8Ibc0R4vO+2t0nzx4HUI1NhkfPaGKN9kgJ2EHY/wi+hxEnRK9uzU7hhaZPmx23HlDV5R7sFSoIIIPXvKak4ET6CMEEfWjwTIejgYymOgZ8WWZQatiGLM/wRw+1oqd6qBA1rpTn8IW4mmnXhMO+sJCAZvKuvNzGhBL0yMSvBd50vRztlK/7/F5Ide1VTSjjEqg8YF77QEnHxxPoLd3WSV2xFZzAeahk/I0nnRxZ8KN/bBpe7RxT0etehIki1lm+5qPsaw1DYWjiTwxaGdkr3JabyrGsnZUissOG1RLrwJ+CMSMESi4txcOyBMJpkUKz5cGnqyGo9JRMYuha4Q9UOUQIgCu2fOf3gXWb6kyidRUCQVm3s+oTG4AqR3btu5RrjIXwr8="
