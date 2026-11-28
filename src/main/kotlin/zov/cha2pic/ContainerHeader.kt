package zov.cha2pic

internal class ContainerHeader(
    val aead: Int,
    val kdf: Int,
    val kdfIterations: Int,
    val width: Int,
    val height: Int,
    val dataLength: Int,
    val nonce: ByteArray,
    val salt: ByteArray,
) {
    init {
        require(nonce.size == NONCE_SIZE) { "nonce должен быть $NONCE_SIZE байта" }
        require(salt.size == SALT_SIZE) { "salt должна быть $SALT_SIZE байт" }
    }

    fun encode(): ByteArray {
        val out = ByteArray(SIZE)
        out.store32Be(0, MAGIC)
        out[4] = VERSION.toByte()
        out[5] = aead.toByte()
        out[6] = kdf.toByte()
        out[7] = 0
        out.store32Be(8, kdfIterations)
        out.store32Be(12, width)
        out.store32Be(16, height)
        out.store32Be(20, dataLength)
        nonce.copyInto(out, 24)
        salt.copyInto(out, 48)
        return out
    }

    companion object {
        const val MAGIC = 0x43485058
        const val VERSION = 2
        const val SIZE = 64
        const val TAG_SIZE = 16
        const val PREFIX_SIZE = SIZE + TAG_SIZE
        const val NONCE_SIZE = 24
        const val SALT_SIZE = 16

        const val AEAD_XCHACHA20_POLY1305 = 1
        const val KDF_NONE = 0
        const val KDF_PBKDF2_HMAC_SHA256 = 1

        const val MIN_PBKDF2_ITERATIONS = 100_000
        const val MAX_PBKDF2_ITERATIONS = 10_000_000

        fun decode(bytes: ByteArray): ContainerHeader {
            require(bytes.size >= SIZE) { "файл слишком мал или не является шумом ChaChaPix" }
            require(bytes.load32Be(0) == MAGIC) { "неверный формат файла" }
            val version = bytes[4].toInt() and 0xff
            require(version == VERSION) { "неподдерживаемая версия формата: $version" }

            val aead = bytes[5].toInt() and 0xff
            require(aead == AEAD_XCHACHA20_POLY1305) { "неподдерживаемый алгоритм шифрования: $aead" }

            val kdf = bytes[6].toInt() and 0xff
            require(kdf == KDF_NONE || kdf == KDF_PBKDF2_HMAC_SHA256) {
                "неподдерживаемая функция выработки ключа: $kdf"
            }
            require(bytes[7].toInt() == 0) { "зарезервированное поле заголовка не равно нулю" }

            val iterations = bytes.load32Be(8)
            if (kdf == KDF_NONE) {
                require(iterations == 0) { "для сырого ключа число итераций должно быть равно нулю" }
            } else {
                require(iterations in MIN_PBKDF2_ITERATIONS..MAX_PBKDF2_ITERATIONS) {
                    "число итераций PBKDF2 вне допустимого диапазона: $iterations"
                }
            }

            val width = bytes.load32Be(12)
            val height = bytes.load32Be(16)
            val dataLength = bytes.load32Be(20)
            require(width > 0 && height > 0) { "некорректные размеры изображения" }
            require(dataLength.toLong() == width.toLong() * height.toLong() * 4L) {
                "некорректная длина данных"
            }

            return ContainerHeader(
                aead = aead,
                kdf = kdf,
                kdfIterations = iterations,
                width = width,
                height = height,
                dataLength = dataLength,
                nonce = bytes.copyOfRange(24, 24 + NONCE_SIZE),
                salt = bytes.copyOfRange(48, 48 + SALT_SIZE),
            )
        }
    }
}