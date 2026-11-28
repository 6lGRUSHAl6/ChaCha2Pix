package zov.cha2pic

internal fun ByteArray.load32Le(off: Int): Int =
    (this[off].toInt() and 0xff) or
            ((this[off + 1].toInt() and 0xff) shl 8) or
            ((this[off + 2].toInt() and 0xff) shl 16) or
            ((this[off + 3].toInt() and 0xff) shl 24)

internal fun ByteArray.load32Be(off: Int): Int =
    ((this[off].toInt() and 0xff) shl 24) or
            ((this[off + 1].toInt() and 0xff) shl 16) or
            ((this[off + 2].toInt() and 0xff) shl 8) or
            (this[off + 3].toInt() and 0xff)

internal fun ByteArray.store32Le(off: Int, value: Int) {
    this[off] = value.toByte()
    this[off + 1] = (value ushr 8).toByte()
    this[off + 2] = (value ushr 16).toByte()
    this[off + 3] = (value ushr 24).toByte()
}

internal fun ByteArray.store32Be(off: Int, value: Int) {
    this[off] = (value ushr 24).toByte()
    this[off + 1] = (value ushr 16).toByte()
    this[off + 2] = (value ushr 8).toByte()
    this[off + 3] = value.toByte()
}

internal fun String.hexToBytes(): ByteArray {
    require(length % 2 == 0) { "hex должен содержать чётное число символов" }
    return ByteArray(length / 2) { i ->
        val hi = Character.digit(this[i * 2], 16)
        val lo = Character.digit(this[i * 2 + 1], 16)
        require(hi >= 0 && lo >= 0) { "некорректный hex: $this" }
        ((hi shl 4) or lo).toByte()
    }
}

internal fun ByteArray.toHex(): String = buildString(size * 2) {
    for (b in this@toHex) {
        append(HEX_DIGITS[(b.toInt() ushr 4) and 0xf])
        append(HEX_DIGITS[b.toInt() and 0xf])
    }
}

private const val HEX_DIGITS = "0123456789abcdef"