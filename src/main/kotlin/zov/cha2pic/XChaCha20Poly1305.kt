package zov.cha2pic

import java.security.GeneralSecurityException
import java.util.Arrays
import javax.crypto.AEADBadTagException
import javax.crypto.Cipher
import javax.crypto.spec.IvParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * XChaCha20-Poly1305 AEAD.
 *
 * шифрование и аутентификация выполняются проверенной реализацией `ChaCha20-Poly1305`
 * (RFC 8439) из JDK; собственный код лишь выводит подключ через HChaCha20.
 */
object XChaCha20Poly1305 {
    private const val TAG_SIZE = 16
    private const val TRANSFORMATION = "ChaCha20-Poly1305"
    private val EMPTY = ByteArray(0)

    fun seal(
        key: ByteArray,
        nonce: ByteArray,
        plaintext: ByteArray,
        aad: ByteArray = EMPTY,
    ): Sealed {
        val (subkey, nonce12) = XChaCha20.subkeyAndNonce(key, nonce)
        try {
            val cipher = newCipher(Cipher.ENCRYPT_MODE, subkey, nonce12, aad)
            val output = cipher.doFinal(plaintext) // шифротекст || тег
            val split = output.size - TAG_SIZE
            return Sealed(output.copyOfRange(0, split), output.copyOfRange(split, output.size))
        } catch (e: GeneralSecurityException) {
            throw IllegalStateException("ошибка шифрования: ${e.message}", e)
        } finally {
            Arrays.fill(subkey, 0.toByte())
        }
    }

    fun open(
        key: ByteArray,
        nonce: ByteArray,
        ciphertext: ByteArray,
        tag: ByteArray,
        aad: ByteArray = EMPTY,
    ): ByteArray {
        require(tag.size == TAG_SIZE) { "тег Poly1305 должен быть 16 байт" }
        val (subkey, nonce12) = XChaCha20.subkeyAndNonce(key, nonce)
        try {
            val cipher = newCipher(Cipher.DECRYPT_MODE, subkey, nonce12, aad)
            val input = ByteArray(ciphertext.size + TAG_SIZE)
            ciphertext.copyInto(input)
            tag.copyInto(input, ciphertext.size)
            return cipher.doFinal(input)
        } catch (e: AEADBadTagException) {
            throw IllegalArgumentException("тег аутентификации не совпал: данные изменены или ключ неверный", e)
        } catch (e: GeneralSecurityException) {
            throw IllegalStateException("ошибка расшифрования: ${e.message}", e)
        } finally {
            Arrays.fill(subkey, 0.toByte())
        }
    }

    private fun newCipher(mode: Int, subkey: ByteArray, nonce12: ByteArray, aad: ByteArray): Cipher =
        Cipher.getInstance(TRANSFORMATION).apply {
            init(mode, SecretKeySpec(subkey, "ChaCha20"), IvParameterSpec(nonce12))
            if (aad.isNotEmpty()) updateAAD(aad)
        }

    class Sealed(val ciphertext: ByteArray, val tag: ByteArray)
}