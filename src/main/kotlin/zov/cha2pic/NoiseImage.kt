package zov.cha2pic

import java.awt.image.BufferedImage
import java.io.File
import java.security.SecureRandom
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.PBEKeySpec
import javax.imageio.ImageIO

sealed interface KeySpec {
    data class Raw(val key: ByteArray) : KeySpec
    data class Password(val password: CharArray) : KeySpec
}

object NoiseImage {
    private const val MAGIC = 0x43485058
    private const val VERSION = 1
    private const val FLAG_RAW = 0
    private const val FLAG_PASSWORD = 1
    private const val SALT_SIZE = 16
    private const val NONCE_SIZE = 24
    private const val HEADER_SIZE = 58
    private const val TAG_SIZE = 16
    private const val PREFIX_SIZE = HEADER_SIZE + TAG_SIZE
    private const val PBKDF2_ITERATIONS = 210_000

    fun encrypt(source: File, target: File, spec: KeySpec) {
        val image = ImageIO.read(source)
            ?: throw IllegalArgumentException("не удалось прочитать изображение: ${source.name}")
        val width = image.width
        val height = image.height
        require(width > 0 && height > 0) { "изображение пустое" }

        val pixelCount = width.toLong() * height.toLong()
        require(pixelCount * 4 <= Int.MAX_VALUE) { "изображение слишком большое" }
        val dataLength = (pixelCount * 4).toInt()

        val pixels = image.getRGB(0, 0, width, height, null, 0, width)
        val plain = ByteArray(dataLength)
        for (i in pixels.indices) plain.store32Be(i * 4, pixels[i])

        val random = SecureRandom()
        val nonce = ByteArray(NONCE_SIZE).also { random.nextBytes(it) }
        val salt = ByteArray(SALT_SIZE)
        val flag = when (spec) {
            is KeySpec.Raw -> FLAG_RAW
            is KeySpec.Password -> {
                random.nextBytes(salt)
                FLAG_PASSWORD
            }
        }
        val key = keyFor(spec, salt)

        val header = ByteArray(HEADER_SIZE)
        header.store32Be(0, MAGIC)
        header[4] = VERSION.toByte()
        header[5] = flag.toByte()
        header.store32Be(6, width)
        header.store32Be(10, height)
        header.store32Be(14, dataLength)
        nonce.copyInto(header, 18)
        salt.copyInto(header, 42)

        val sealed = XChaCha20Poly1305.seal(key, nonce, plain, header)
        val payloadSize = PREFIX_SIZE.toLong() + dataLength.toLong()
        require(payloadSize <= Int.MAX_VALUE) { "изображение слишком большое" }

        val stride = width.toLong() * 3L
        val outputHeight = ((payloadSize + stride - 1) / stride).toInt()
        val capacity = stride * outputHeight.toLong()
        require(capacity <= Int.MAX_VALUE) { "изображение слишком большое" }

        val container = ByteArray(capacity.toInt())
        header.copyInto(container, 0)
        sealed.tag.copyInto(container, HEADER_SIZE)
        sealed.ciphertext.copyInto(container, PREFIX_SIZE)
        val padding = ByteArray(capacity.toInt() - PREFIX_SIZE - dataLength).also { random.nextBytes(it) }
        padding.copyInto(container, PREFIX_SIZE + dataLength)

        val noise = BufferedImage(width, outputHeight, BufferedImage.TYPE_INT_RGB)
        val noisePixels = IntArray(width * outputHeight)
        var position = 0
        for (i in noisePixels.indices) {
            val r = container[position].toInt() and 0xff
            val g = container[position + 1].toInt() and 0xff
            val b = container[position + 2].toInt() and 0xff
            noisePixels[i] = 0xff000000.toInt() or (r shl 16) or (g shl 8) or b
            position += 3
        }
        noise.setRGB(0, 0, width, outputHeight, noisePixels, 0, width)
        if (!ImageIO.write(noise, "png", target)) {
            throw IllegalStateException("не удалось записать PNG: ${target.name}")
        }
    }

    fun decrypt(source: File, target: File, spec: KeySpec) {
        val image = ImageIO.read(source)
            ?: throw IllegalArgumentException("не удалось прочитать изображение: ${source.name}")
        val width = image.width
        val height = image.height
        val capacity = width.toLong() * height.toLong() * 3L
        require(capacity <= Int.MAX_VALUE) { "изображение слишком большое" }

        val container = ByteArray(capacity.toInt())
        val pixels = image.getRGB(0, 0, width, height, null, 0, width)
        var position = 0
        for (rgb in pixels) {
            container[position] = (rgb shr 16).toByte()
            container[position + 1] = (rgb shr 8).toByte()
            container[position + 2] = rgb.toByte()
            position += 3
        }
        require(container.size >= PREFIX_SIZE) { "файл слишком мал или не является шумом ChaChaPix" }

        val header = container.copyOfRange(0, HEADER_SIZE)
        require(header.load32Be(0) == MAGIC) { "неверный формат файла" }
        require(header[4].toInt() == VERSION) { "неподдерживаемая версия формата" }
        val flag = header[5].toInt()
        require(flag == FLAG_RAW || flag == FLAG_PASSWORD) { "неизвестный тип ключа" }
        when (spec) {
            is KeySpec.Raw -> require(flag == FLAG_RAW) { "файл защищён паролем, используйте --pass" }
            is KeySpec.Password -> require(flag == FLAG_PASSWORD) { "файл защищён ключом, используйте --key" }
        }

        val outWidth = header.load32Be(6)
        val outHeight = header.load32Be(10)
        val dataLength = header.load32Be(14)
        require(outWidth > 0 && outHeight > 0) { "некорректные размеры изображения" }
        require(dataLength.toLong() == outWidth.toLong() * outHeight.toLong() * 4L) {
            "некорректная длина данных"
        }
        require(PREFIX_SIZE.toLong() + dataLength.toLong() <= container.size) { "обрезанный файл" }

        val nonce = header.copyOfRange(18, 42)
        val salt = header.copyOfRange(42, HEADER_SIZE)
        val tag = container.copyOfRange(HEADER_SIZE, PREFIX_SIZE)
        val ciphertext = container.copyOfRange(PREFIX_SIZE, PREFIX_SIZE + dataLength)
        val key = keyFor(spec, salt)
        val plain = XChaCha20Poly1305.open(key, nonce, ciphertext, tag, header)

        val restoredPixels = IntArray(outWidth * outHeight)
        for (i in restoredPixels.indices) restoredPixels[i] = plain.load32Be(i * 4)
        val restored = BufferedImage(outWidth, outHeight, BufferedImage.TYPE_INT_ARGB)
        restored.setRGB(0, 0, outWidth, outHeight, restoredPixels, 0, outWidth)
        if (!ImageIO.write(restored, "png", target)) {
            throw IllegalStateException("не удалось записать PNG: ${target.name}")
        }
    }

    private fun keyFor(spec: KeySpec, salt: ByteArray): ByteArray = when (spec) {
        is KeySpec.Raw -> spec.key.also {
            require(it.size == 32) { "ключ должен быть 32 байта (64 hex-символа)" }
        }
        is KeySpec.Password -> derivePasswordKey(spec.password, salt)
    }

    private fun derivePasswordKey(password: CharArray, salt: ByteArray): ByteArray {
        val spec = PBEKeySpec(password, salt, PBKDF2_ITERATIONS, 256)
        return try {
            SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256").generateSecret(spec).encoded
        } finally {
            spec.clearPassword()
        }
    }
}
