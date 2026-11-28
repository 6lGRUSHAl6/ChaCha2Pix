package zov.cha2pic

class XChaCha20(key: ByteArray) {
    private val key = key.copyOf()

    init {
        require(this.key.size == 32) { "ключ должен быть 32 байта" }
    }

    fun encrypt(nonce: ByteArray, plaintext: ByteArray, counter: Int = 0): ByteArray =
        xchachaCrypt(key, nonce, plaintext, counter)

    fun decrypt(nonce: ByteArray, ciphertext: ByteArray, counter: Int = 0): ByteArray =
        xchachaCrypt(key, nonce, ciphertext, counter)

    fun keystream(nonce: ByteArray, length: Int, counter: Int = 0): ByteArray {
        require(length >= 0) { "длина не может быть отрицательной" }
        return xchachaCrypt(key, nonce, ByteArray(length), counter)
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

internal fun xchachaCrypt(
    key: ByteArray,
    nonce24: ByteArray,
    input: ByteArray,
    counter: Int,
): ByteArray {
    val (subkey, nonce12) = XChaCha20.subkeyAndNonce(key, nonce24)
    return chacha20Crypt(subkey, nonce12, counter, input)
}

internal fun chacha20Crypt(
    key: ByteArray,
    nonce12: ByteArray,
    counter: Int,
    input: ByteArray,
): ByteArray {
    val cipher = ChaCha20(key)
    val out = ByteArray(input.size)
    val block = IntArray(16)
    var offset = 0
    var blockCounter = counter
    while (offset < input.size) {
        cipher.block(blockCounter, nonce12, block)
        val count = minOf(64, input.size - offset)
        var i = 0
        while (i < count) {
            val word = block[i ushr 2]
            val keyByte = (word ushr ((i and 3) shl 3)).toByte()
            out[offset + i] = (input[offset + i].toInt() xor keyByte.toInt()).toByte()
            i++
        }
        offset += count
        blockCounter++
    }
    return out
}

internal fun chacha20BlockBytes(key: ByteArray, nonce12: ByteArray, counter: Int): ByteArray {
    val block = IntArray(16)
    ChaCha20(key).block(counter, nonce12, block)
    val out = ByteArray(64)
    for (i in 0 until 16) out.store32Le(i * 4, block[i])
    return out
}
