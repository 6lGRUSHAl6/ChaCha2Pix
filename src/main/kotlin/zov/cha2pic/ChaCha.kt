package zov.cha2pic

/**
 * HChaCha20 - единственный криптопримитив, которого нет в JDK.
 *
 * превращает 256-битный ключ и первые 16 байт 24-байтного nonce в подключ,
 * после чего XChaCha20-Poly1305 сводится к стандартному ChaCha20-Poly1305 (RFC 8439)
 * с 12-байтным nonce, который выполняет проверенная реализация из JDK.
 */
internal fun hChaCha20(key: ByteArray, nonce16: ByteArray): ByteArray {
    require(key.size == 32) { "ключ должен быть 32 байта" }
    require(nonce16.size == 16) { "nonce HChaCha20 должен быть 16 байт" }
    val x = IntArray(16)
    x[0] = 0x61707865
    x[1] = 0x3320646e
    x[2] = 0x79622d32
    x[3] = 0x6b206574
    for (i in 0 until 8) x[4 + i] = key.load32Le(i * 4)
    for (i in 0 until 4) x[12 + i] = nonce16.load32Le(i * 4)
    repeat(10) { doubleRound(x) }
    val out = ByteArray(32)
    for (i in 0 until 4) out.store32Le(i * 4, x[i])
    for (i in 0 until 4) out.store32Le(16 + i * 4, x[12 + i])
    return out
}

private fun doubleRound(x: IntArray) {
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