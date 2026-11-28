package zov.cha2pic

import java.util.Arrays
import javax.crypto.Cipher
import javax.crypto.spec.ChaCha20ParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * потоковый шифр XChaCha20 (24-байтный nonce) поверх `Cipher("ChaCha20")` из JDK.
 *
 * без аутентификации: для защиты данных используйте [XChaCha20Poly1305].
 */
class XChaCha20(key: ByteArray) {
    private val key = key.copyOf()

    init {
        require(this.key.size == 32) { "ключ должен быть 32 байта" }
    }

    fun encrypt(nonce: ByteArray, plaintext: ByteArray, counter: Int = 0): ByteArray =
        crypt(nonce, plaintext, counter)

    fun decrypt(nonce: ByteArray, ciphertext: ByteArray, counter: Int = 0): ByteArray =
        crypt(nonce, ciphertext, counter)

    fun keystream(nonce: ByteArray, length: Int, counter: Int = 0): ByteArray {
        require(length >= 0) { "длина не может быть отрицательной" }
        return crypt(nonce, ByteArray(length), counter)
    }

    fun destroy() = Arrays.fill(key, 0.toByte())

    private fun crypt(nonce24: ByteArray, input: ByteArray, counter: Int): ByteArray {
        val (subkey, nonce12) = subkeyAndNonce(key, nonce24)
        try {
            val cipher = Cipher.getInstance("ChaCha20")
            cipher.init(
                Cipher.ENCRYPT_MODE,
                SecretKeySpec(subkey, "ChaCha20"),
                ChaCha20ParameterSpec(nonce12, counter),
            )
            return cipher.doFinal(input)
        } finally {
            Arrays.fill(subkey, 0.toByte())
        }
    }

    companion object {
        fun subkeyAndNonce(key: ByteArray, nonce24: ByteArray): Pair<ByteArray, ByteArray> {
            require(key.size == 32) { "ключ должен быть 32 байта" }
            require(nonce24.size == 24) { "nonce XChaCha20 должен быть 24 байта" }
            val subkey = hChaCha20(key, nonce24.copyOfRange(0, 16))
            val nonce12 = ByteArray(12)
            nonce24.copyInto(nonce12, destinationOffset = 4, startIndex = 16, endIndex = 24)
            return subkey to nonce12
        }
    }
}