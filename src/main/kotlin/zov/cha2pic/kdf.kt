package zov.cha2pic

import javax.crypto.SecretKeyFactory
import javax.crypto.spec.PBEKeySpec

internal object Kdf {
    fun keyFor(spec: KeySpec, salt: ByteArray, iterations: Int): ByteArray = when (spec) {
        is KeySpec.Raw -> spec.key.also {
            require(it.size == 32) { "ключ должен быть 32 байта (64 hex-символа)" }
        }
        is KeySpec.Password -> pbkdf2(spec.password, salt, iterations)
    }

    fun wipe(spec: KeySpec, key: ByteArray) {
        if (spec is KeySpec.Password) key.fill(0)
    }

    fun pbkdf2(password: CharArray, salt: ByteArray, iterations: Int): ByteArray {
        val spec = PBEKeySpec(password, salt, iterations, 256)
        return try {
            SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256").generateSecret(spec).encoded
        } finally {
            spec.clearPassword()
        }
    }
}