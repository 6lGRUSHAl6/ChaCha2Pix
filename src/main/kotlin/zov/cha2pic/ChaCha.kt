package zov.cha2pic

internal class ChaCha20(key: ByteArray) {
    private val keyWords: IntArray

    private val state = IntArray(16)
    private val work = IntArray(16)

    init {
        require(key.size == 32) { "ключ должен быть 32 байта" }
        keyWords = IntArray(8) { i -> key.load32Le(i * 4) }
    }

    fun block(counter: Int, nonce12: ByteArray, out: IntArray) {
        init(counter, nonce12)
        System.arraycopy(state, 0, work, 0, 16)
        repeat(10) { rounds(work) }
        for (i in 0 until 16) out[i] = work[i] + state[i]
    }

    private fun init(counter: Int, nonce12: ByteArray) {
        state[0] = 0x61707865.toInt()
        state[1] = 0x3320646e.toInt()
        state[2] = 0x79622d32.toInt()
        state[3] = 0x6b206574.toInt()
        System.arraycopy(keyWords, 0, state, 4, 8)
        state[12] = counter
        state[13] = nonce12.load32Le(0)
        state[14] = nonce12.load32Le(4)
        state[15] = nonce12.load32Le(8)
    }
}

internal fun hChaCha20(key: ByteArray, nonce16: ByteArray): ByteArray {
    require(key.size == 32) { "ключ должен быть 32 байта" }
    require(nonce16.size == 16) { "nonce HChaCha20 должен быть 16 байт" }
    val s = IntArray(16)
    s[0] = 0x61707865.toInt()
    s[1] = 0x3320646e.toInt()
    s[2] = 0x79622d32.toInt()
    s[3] = 0x6b206574.toInt()
    for (i in 0 until 8) s[4 + i] = key.load32Le(i * 4)
    for (i in 0 until 4) s[12 + i] = nonce16.load32Le(i * 4)
    val x = s.copyOf()
    repeat(10) { rounds(x) }
    val out = ByteArray(32)
    val indices = intArrayOf(0, 1, 2, 3, 12, 13, 14, 15)
    for (i in indices.indices) out.store32Le(i * 4, x[indices[i]])
    return out
}

private fun rounds(x: IntArray) {
    quarterRound(x, 0, 4, 8, 12)
    quarterRound(x, 1, 5, 9, 13)
    quarterRound(x, 2, 6, 10, 14)
    quarterRound(x, 3, 7, 11, 15)
    quarterRound(x, 0, 5, 10, 15)
    quarterRound(x, 1, 6, 11, 12)
    quarterRound(x, 2, 7, 8, 13)
    quarterRound(x, 3, 4, 9, 14)
}

private fun quarterRound(x: IntArray, a: Int, b: Int, c: Int, d: Int) {
    x[a] += x[b]
    x[d] = (x[d] xor x[a]).rotateLeft(16)
    x[c] += x[d]
    x[b] = (x[b] xor x[c]).rotateLeft(12)
    x[a] += x[b]
    x[d] = (x[d] xor x[a]).rotateLeft(8)
    x[c] += x[d]
    x[b] = (x[b] xor x[c]).rotateLeft(7)
}
