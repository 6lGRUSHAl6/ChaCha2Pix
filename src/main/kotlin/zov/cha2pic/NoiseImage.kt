package zov.cha2pic

import java.awt.image.BufferedImage
import java.io.File
import java.security.SecureRandom
import javax.imageio.ImageIO

sealed interface KeySpec {
    data class Raw(val key: ByteArray) : KeySpec
    data class Password(val password: CharArray) : KeySpec
}

/** Расшифрованные ARGB-байты; [argb] может быть длиннее `width * height * 4` (padding). */
internal class Decoded(val width: Int, val height: Int, val argb: ByteArray)

object NoiseImage {
    const val DEFAULT_PBKDF2_ITERATIONS = 600_000

    private class Layout(val rows: Int, val capacity: Int) {
        /** Длина шифруемого тела: пиксели и padding до полной строки. */
        val bodyLength: Int get() = capacity - ContainerHeader.PREFIX_SIZE
    }

    fun encrypt(
        source: File,
        target: File,
        spec: KeySpec,
        pbkdf2Iterations: Int = DEFAULT_PBKDF2_ITERATIONS,
    ) {
        val image = ImageIO.read(source)
            ?: throw IllegalArgumentException("не удалось прочитать изображение: ${source.name}")
        val width = image.width
        val height = image.height
        require(width > 0 && height > 0) { "изображение пустое" }

        val pixelCount = width.toLong() * height.toLong()
        require(pixelCount * 4 <= Int.MAX_VALUE) { "изображение слишком большое" }
        val dataLength = (pixelCount * 4).toInt()
        val layout = layoutFor(width, dataLength)

        // Тело = пиксели + нулевой padding. После шифрования padding выглядит как шум,
        // а тег Poly1305 покрывает его целиком.
        val plain = ByteArray(layout.bodyLength)
        val pixels = image.getRGB(0, 0, width, height, null, 0, width)
        for (i in pixels.indices) plain.store32Be(i * 4, pixels[i])

        val random = SecureRandom()
        val nonce = ByteArray(ContainerHeader.NONCE_SIZE).also { random.nextBytes(it) }
        val salt = ByteArray(ContainerHeader.SALT_SIZE)
        val (kdf, iterations) = when (spec) {
            is KeySpec.Raw -> ContainerHeader.KDF_NONE to 0
            is KeySpec.Password -> {
                require(
                    pbkdf2Iterations in
                            ContainerHeader.MIN_PBKDF2_ITERATIONS..ContainerHeader.MAX_PBKDF2_ITERATIONS
                ) {
                    "число итераций PBKDF2 должно быть от " +
                            "${ContainerHeader.MIN_PBKDF2_ITERATIONS} до ${ContainerHeader.MAX_PBKDF2_ITERATIONS}"
                }
                random.nextBytes(salt)
                ContainerHeader.KDF_PBKDF2_HMAC_SHA256 to pbkdf2Iterations
            }
        }

        val headerBytes = ContainerHeader(
            aead = ContainerHeader.AEAD_XCHACHA20_POLY1305,
            kdf = kdf,
            kdfIterations = iterations,
            width = width,
            height = height,
            dataLength = dataLength,
            nonce = nonce,
            salt = salt,
        ).encode()

        val key = Kdf.keyFor(spec, salt, iterations)
        val sealed = try {
            XChaCha20Poly1305.seal(key, nonce, plain, headerBytes)
        } finally {
            Kdf.wipe(spec, key)
        }

        val container = ByteArray(layout.capacity)
        headerBytes.copyInto(container, 0)
        sealed.tag.copyInto(container, ContainerHeader.SIZE)
        sealed.ciphertext.copyInto(container, ContainerHeader.PREFIX_SIZE)
        writeNoise(container, width, layout.rows, target)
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
        require(container.size >= LegacyV1.PREFIX_SIZE) { "файл слишком мал или не является шумом ChaChaPix" }
        require(container.load32Be(0) == ContainerHeader.MAGIC) { "неверный формат файла" }

        val decoded = when (val version = container[4].toInt() and 0xff) {
            LegacyV1.VERSION -> LegacyV1.decrypt(container, spec)
            ContainerHeader.VERSION -> decryptV2(container, width, height, spec)
            else -> throw IllegalArgumentException("неподдерживаемая версия формата: $version")
        }

        val restoredPixels = IntArray(decoded.width * decoded.height)
        for (i in restoredPixels.indices) restoredPixels[i] = decoded.argb.load32Be(i * 4)
        val restored = BufferedImage(decoded.width, decoded.height, BufferedImage.TYPE_INT_ARGB)
        restored.setRGB(0, 0, decoded.width, decoded.height, restoredPixels, 0, decoded.width)
        if (!ImageIO.write(restored, "png", target)) {
            throw IllegalStateException("не удалось записать PNG: ${target.name}")
        }
    }

    private fun decryptV2(container: ByteArray, imageWidth: Int, imageHeight: Int, spec: KeySpec): Decoded {
        require(container.size >= ContainerHeader.PREFIX_SIZE) {
            "файл слишком мал или не является шумом ChaChaPix"
        }
        val headerBytes = container.copyOfRange(0, ContainerHeader.SIZE)
        val header = ContainerHeader.decode(headerBytes)
        when (spec) {
            is KeySpec.Raw -> require(header.kdf == ContainerHeader.KDF_NONE) {
                "файл защищён паролем, используйте --pass"
            }
            is KeySpec.Password -> require(header.kdf == ContainerHeader.KDF_PBKDF2_HMAC_SHA256) {
                "файл защищён ключом, используйте --key"
            }
        }

        // Размер шума должен точно соответствовать заголовку: ни лишних, ни недостающих строк.
        val layout = layoutFor(header.width, header.dataLength)
        require(imageWidth == header.width && imageHeight == layout.rows) {
            "размер шума не соответствует заголовку"
        }

        val tag = container.copyOfRange(ContainerHeader.SIZE, ContainerHeader.PREFIX_SIZE)
        val body = container.copyOfRange(ContainerHeader.PREFIX_SIZE, container.size)
        val key = Kdf.keyFor(spec, header.salt, header.kdfIterations)
        val plain = try {
            XChaCha20Poly1305.open(key, header.nonce, body, tag, headerBytes)
        } finally {
            Kdf.wipe(spec, key)
        }
        return Decoded(header.width, header.height, plain)
    }

    private fun layoutFor(width: Int, dataLength: Int): Layout {
        val stride = width.toLong() * 3L
        val payloadSize = ContainerHeader.PREFIX_SIZE.toLong() + dataLength.toLong()
        val rows = (payloadSize + stride - 1) / stride
        val capacity = stride * rows
        require(capacity <= Int.MAX_VALUE) { "изображение слишком большое" }
        return Layout(rows.toInt(), capacity.toInt())
    }

    private fun writeNoise(container: ByteArray, width: Int, rows: Int, target: File) {
        val noise = BufferedImage(width, rows, BufferedImage.TYPE_INT_RGB)
        val noisePixels = IntArray(width * rows)
        var position = 0
        for (i in noisePixels.indices) {
            val r = container[position].toInt() and 0xff
            val g = container[position + 1].toInt() and 0xff
            val b = container[position + 2].toInt() and 0xff
            noisePixels[i] = 0xff000000.toInt() or (r shl 16) or (g shl 8) or b
            position += 3
        }
        noise.setRGB(0, 0, width, rows, noisePixels, 0, width)
        if (!ImageIO.write(noise, "png", target)) {
            throw IllegalStateException("не удалось записать PNG: ${target.name}")
        }
    }
}