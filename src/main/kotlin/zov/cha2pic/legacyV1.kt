package zov.cha2pic

/** Чтение контейнеров версии 1 (58-байтный заголовок, padding не аутентифицирован). */
internal object LegacyV1 {
    const val VERSION = 1
    const val PREFIX_SIZE = 74

    private const val HEADER_SIZE = 58
    private const val FLAG_RAW = 0
    private const val FLAG_PASSWORD = 1
    private const val PBKDF2_ITERATIONS = 210_000

    fun decrypt(container: ByteArray, spec: KeySpec): Decoded {
        require(container.size >= PREFIX_SIZE) { "файл слишком мал или не является шумом ChaChaPix" }
        val header = container.copyOfRange(0, HEADER_SIZE)
        val flag = header[5].toInt()
        require(flag == FLAG_RAW || flag == FLAG_PASSWORD) { "неизвестный тип ключа" }
        when (spec) {
            is KeySpec.Raw -> require(flag == FLAG_RAW) { "файл защищён паролем, используйте --pass" }
            is KeySpec.Password -> require(flag == FLAG_PASSWORD) { "файл защищён ключом, используйте --key" }
        }

        val width = header.load32Be(6)
        val height = header.load32Be(10)
        val dataLength = header.load32Be(14)
        require(width > 0 && height > 0) { "некорректные размеры изображения" }
        require(dataLength.toLong() == width.toLong() * height.toLong() * 4L) {
            "некорректная длина данных"
        }
        require(PREFIX_SIZE.toLong() + dataLength.toLong() <= container.size) { "обрезанный файл" }

        val nonce = header.copyOfRange(18, 42)
        val salt = header.copyOfRange(42, HEADER_SIZE)
        val tag = container.copyOfRange(HEADER_SIZE, PREFIX_SIZE)
        val ciphertext = container.copyOfRange(PREFIX_SIZE, PREFIX_SIZE + dataLength)

        val key = Kdf.keyFor(spec, salt, PBKDF2_ITERATIONS)
        val plain = try {
            XChaCha20Poly1305.open(key, nonce, ciphertext, tag, header)
        } finally {
            Kdf.wipe(spec, key)
        }
        return Decoded(width, height, plain)
    }
}