package zov.cha2pic

private const val MASK = 0x3ffffffL
private const val WORD_MASK = 0xffffffffL

internal object Poly1305 {
    fun macMessage(oneTimeKey: ByteArray, message: ByteArray): ByteArray {
        val mac = Mac(oneTimeKey)
        var offset = 0
        while (offset < message.size) {
            val remaining = message.size - offset
            if (remaining >= 16) {
                mac.absorb(message, offset, true)
                offset += 16
            } else {
                val block = ByteArray(16)
                message.copyInto(block, 0, offset, message.size)
                block[remaining] = 1
                mac.absorb(block, 0, false)
                break
            }
        }
        return mac.finish()
    }

    fun mac(oneTimeKey: ByteArray, aad: ByteArray, ciphertext: ByteArray): ByteArray {
        val mac = Mac(oneTimeKey)
        mac.absorbPadded(aad)
        mac.absorbPadded(ciphertext)
        val lengths = ByteArray(16)
        lengths.store64Le(0, aad.size.toLong())
        lengths.store64Le(8, ciphertext.size.toLong())
        mac.absorb(lengths, 0, true)
        return mac.finish()
    }

    private class Mac(oneTimeKey: ByteArray) {
        private val r0 = u32(oneTimeKey.load32Le(0)) and 0x3ffffffL
        private val r1 = (u32(oneTimeKey.load32Le(3)) ushr 2) and 0x3ffff03L
        private val r2 = (u32(oneTimeKey.load32Le(6)) ushr 4) and 0x3ffc0ffL
        private val r3 = (u32(oneTimeKey.load32Le(9)) ushr 6) and 0x3f03fffL
        private val r4 = (u32(oneTimeKey.load32Le(12)) ushr 8) and 0x00fffffL
        private val pad0 = u32(oneTimeKey.load32Le(16))
        private val pad1 = u32(oneTimeKey.load32Le(20))
        private val pad2 = u32(oneTimeKey.load32Le(24))
        private val pad3 = u32(oneTimeKey.load32Le(28))

        private var h0 = 0L
        private var h1 = 0L
        private var h2 = 0L
        private var h3 = 0L
        private var h4 = 0L

        fun absorb(block: ByteArray, base: Int, full: Boolean) {
            h0 += u32(block.load32Le(base)) and MASK
            h1 += (u32(block.load32Le(base + 3)) ushr 2) and MASK
            h2 += (u32(block.load32Le(base + 6)) ushr 4) and MASK
            h3 += (u32(block.load32Le(base + 9)) ushr 6) and MASK
            h4 += (u32(block.load32Le(base + 12)) ushr 8) and MASK
            if (full) h4 += 1L shl 24

            val d0 = h0 * r0 + h1 * r4 * 5 + h2 * r3 * 5 + h3 * r2 * 5 + h4 * r1 * 5
            var d1 = h0 * r1 + h1 * r0 + h2 * r4 * 5 + h3 * r3 * 5 + h4 * r2 * 5
            var d2 = h0 * r2 + h1 * r1 + h2 * r0 + h3 * r4 * 5 + h4 * r3 * 5
            var d3 = h0 * r3 + h1 * r2 + h2 * r1 + h3 * r0 + h4 * r4 * 5
            var d4 = h0 * r4 + h1 * r3 + h2 * r2 + h3 * r1 + h4 * r0

            var carry = d0 ushr 26
            h0 = d0 and MASK
            d1 += carry
            carry = d1 ushr 26
            h1 = d1 and MASK
            d2 += carry
            carry = d2 ushr 26
            h2 = d2 and MASK
            d3 += carry
            carry = d3 ushr 26
            h3 = d3 and MASK
            d4 += carry
            carry = d4 ushr 26
            h4 = d4 and MASK
            h0 += carry * 5
            carry = h0 ushr 26
            h0 = h0 and MASK
            h1 += carry
        }

        fun absorbPadded(data: ByteArray) {
            var offset = 0
            while (offset < data.size) {
                val remaining = data.size - offset
                if (remaining >= 16) {
                    absorb(data, offset, true)
                    offset += 16
                } else {
                    val block = ByteArray(16)
                    data.copyInto(block, 0, offset, data.size)
                    absorb(block, 0, true)
                    break
                }
            }
        }

        fun finish(): ByteArray {
            var carry = h1 ushr 26
            h1 = h1 and MASK
            h2 += carry
            carry = h2 ushr 26
            h2 = h2 and MASK
            h3 += carry
            carry = h3 ushr 26
            h3 = h3 and MASK
            h4 += carry
            carry = h4 ushr 26
            h4 = h4 and MASK
            h0 += carry * 5
            carry = h0 ushr 26
            h0 = h0 and MASK
            h1 += carry

            val g0 = h0 + 5
            carry = g0 ushr 26
            val q0 = g0 and MASK
            val g1 = h1 + carry
            carry = g1 ushr 26
            val q1 = g1 and MASK
            val g2 = h2 + carry
            carry = g2 ushr 26
            val q2 = g2 and MASK
            val g3 = h3 + carry
            carry = g3 ushr 26
            val q3 = g3 and MASK
            val q4 = h4 + carry - (1L shl 26)

            val select = (q4 ushr 63) - 1L
            val keep = select.inv()
            h0 = (h0 and keep) or (q0 and select)
            h1 = (h1 and keep) or (q1 and select)
            h2 = (h2 and keep) or (q2 and select)
            h3 = (h3 and keep) or (q3 and select)
            h4 = (h4 and keep) or (q4 and select)

            var w0 = (h0 or (h1 shl 26)) and WORD_MASK
            var w1 = ((h1 ushr 6) or (h2 shl 20)) and WORD_MASK
            var w2 = ((h2 ushr 12) or (h3 shl 14)) and WORD_MASK
            var w3 = ((h3 ushr 18) or (h4 shl 8)) and WORD_MASK

            var f = w0 + pad0
            w0 = f and WORD_MASK
            f = w1 + pad1 + (f ushr 32)
            w1 = f and WORD_MASK
            f = w2 + pad2 + (f ushr 32)
            w2 = f and WORD_MASK
            f = w3 + pad3 + (f ushr 32)
            w3 = f and WORD_MASK

            val tag = ByteArray(16)
            tag.store32Le(0, w0.toInt())
            tag.store32Le(4, w1.toInt())
            tag.store32Le(8, w2.toInt())
            tag.store32Le(12, w3.toInt())
            return tag
        }
    }
}

private fun u32(value: Int): Long = value.toLong() and WORD_MASK
