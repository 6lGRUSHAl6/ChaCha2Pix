package zov.cha2pic

object XChaCha20Poly1305 {
    private val EMPTY = ByteArray(0)

    fun seal(
        key: ByteArray,
        nonce: ByteArray,
        plaintext: ByteArray,
        aad: ByteArray = EMPTY,
    ): Sealed {
        val (subkey, nonce12) = XChaCha20.subkeyAndNonce(key, nonce)
        val oneTimeKey = chacha20BlockBytes(subkey, nonce12, 0).copyOfRange(0, 32)
        val ciphertext = chacha20Crypt(subkey, nonce12, 1, plaintext)
        val tag = Poly1305.mac(oneTimeKey, aad, ciphertext)
        return Sealed(ciphertext, tag)
    }

    fun open(
        key: ByteArray,
        nonce: ByteArray,
        ciphertext: ByteArray,
        tag: ByteArray,
        aad: ByteArray = EMPTY,
    ): ByteArray {
        require(tag.size == 16) { "тег Poly1305 должен быть 16 байт" }
        val (subkey, nonce12) = XChaCha20.subkeyAndNonce(key, nonce)
        val oneTimeKey = chacha20BlockBytes(subkey, nonce12, 0).copyOfRange(0, 32)
        val expected = Poly1305.mac(oneTimeKey, aad, ciphertext)
        if (!expected.constantTimeEquals(tag)) {
            throw IllegalArgumentException("тег аутентификации не совпал: данные изменены или ключ неверный")
        }
        return chacha20Crypt(subkey, nonce12, 1, ciphertext)
    }

    data class Sealed(val ciphertext: ByteArray, val tag: ByteArray)
}
