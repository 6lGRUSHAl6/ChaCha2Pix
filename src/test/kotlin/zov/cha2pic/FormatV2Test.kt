package zov.cha2pic

import java.awt.image.BufferedImage
import java.io.File
import java.nio.file.Files
import java.util.Random
import javax.imageio.ImageIO
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

class FormatV2Test {
    // ---- заголовок ----

    @Test
    fun headerRoundTrip() {
        val header = sampleHeader()
        val bytes = header.encode()
        assertEquals(ContainerHeader.SIZE, bytes.size)

        val decoded = ContainerHeader.decode(bytes)
        assertEquals(header.aead, decoded.aead)
        assertEquals(header.kdf, decoded.kdf)
        assertEquals(header.kdfIterations, decoded.kdfIterations)
        assertEquals(header.width, decoded.width)
        assertEquals(header.height, decoded.height)
        assertEquals(header.dataLength, decoded.dataLength)
        assertContentEquals(header.nonce, decoded.nonce)
        assertContentEquals(header.salt, decoded.salt)
    }

    @Test
    fun headerRejectsUnknownValues() {
        fun mutated(index: Int, value: Int) = sampleHeader().encode().also { it[index] = value.toByte() }

        assertFailsWith<IllegalArgumentException> { ContainerHeader.decode(mutated(4, 1)) }   // версия
        assertFailsWith<IllegalArgumentException> { ContainerHeader.decode(mutated(5, 9)) }   // AEAD
        assertFailsWith<IllegalArgumentException> { ContainerHeader.decode(mutated(6, 9)) }   // KDF
        assertFailsWith<IllegalArgumentException> { ContainerHeader.decode(mutated(7, 1)) }   // резерв
        assertFailsWith<IllegalArgumentException> { ContainerHeader.decode(mutated(0, 0)) }   // magic
    }

    @Test
    fun headerRejectsBadIterations() {
        val tooLow = sampleHeader(iterations = ContainerHeader.MIN_PBKDF2_ITERATIONS - 1).encode()
        val tooHigh = sampleHeader(iterations = ContainerHeader.MAX_PBKDF2_ITERATIONS + 1).encode()
        val rawWithIterations = sampleHeader(kdf = ContainerHeader.KDF_NONE, iterations = 5).encode()

        assertFailsWith<IllegalArgumentException> { ContainerHeader.decode(tooLow) }
        assertFailsWith<IllegalArgumentException> { ContainerHeader.decode(tooHigh) }
        assertFailsWith<IllegalArgumentException> { ContainerHeader.decode(rawWithIterations) }
    }

    @Test
    fun headerRejectsInconsistentLength() {
        val bad = ContainerHeader(
            aead = ContainerHeader.AEAD_XCHACHA20_POLY1305,
            kdf = ContainerHeader.KDF_NONE,
            kdfIterations = 0,
            width = 7,
            height = 3,
            dataLength = 85,
            nonce = ByteArray(ContainerHeader.NONCE_SIZE),
            salt = ByteArray(ContainerHeader.SALT_SIZE),
        ).encode()
        assertFailsWith<IllegalArgumentException> { ContainerHeader.decode(bad) }
    }

    // ---- аутентификация всего файла ----

    @Test
    fun paddingIsAuthenticated() {
        val dir = temporaryDirectory()
        val source = File(dir, "source.png")
        val noise = File(dir, "noise.png")
        val tampered = File(dir, "tampered.png")
        // 7x3: 84 байта данных + 80 префикса = 164, строка 21 байт -> 8 строк (168), padding 4 байта.
        check(ImageIO.write(randomImage(7, 3), "png", source))

        val spec = KeySpec.Raw(ByteArray(32) { it.toByte() })
        NoiseImage.encrypt(source, noise, spec)

        val image = ImageIO.read(noise)
        assertTrue(image.width * image.height * 3 > ContainerHeader.PREFIX_SIZE + 7 * 3 * 4, "padding должен быть")

        val x = image.width - 1
        val y = image.height - 1
        image.setRGB(x, y, image.getRGB(x, y) xor 1)
        check(ImageIO.write(image, "png", tampered))

        assertFailsWith<IllegalArgumentException> {
            NoiseImage.decrypt(tampered, File(dir, "restored.png"), spec)
        }
    }

    @Test
    fun extraRowIsRejected() {
        val dir = temporaryDirectory()
        val source = File(dir, "source.png")
        val noise = File(dir, "noise.png")
        val extended = File(dir, "extended.png")
        check(ImageIO.write(randomImage(9, 5), "png", source))

        val spec = KeySpec.Raw(ByteArray(32))
        NoiseImage.encrypt(source, noise, spec)

        val original = ImageIO.read(noise)
        val bigger = BufferedImage(original.width, original.height + 1, BufferedImage.TYPE_INT_RGB)
        for (y in 0 until original.height) {
            for (x in 0 until original.width) bigger.setRGB(x, y, original.getRGB(x, y))
        }
        check(ImageIO.write(bigger, "png", extended))

        assertFailsWith<IllegalArgumentException> {
            NoiseImage.decrypt(extended, File(dir, "restored.png"), spec)
        }
    }

    // ---- параметры KDF в заголовке ----

    @Test
    fun customPbkdf2IterationsRoundTrip() {
        val dir = temporaryDirectory()
        val source = File(dir, "source.png")
        val noise = File(dir, "noise.png")
        val restored = File(dir, "restored.png")
        val expected = randomImage(6, 4)
        check(ImageIO.write(expected, "png", source))

        val spec = KeySpec.Password("пароль".toCharArray())
        NoiseImage.encrypt(source, noise, spec, pbkdf2Iterations = ContainerHeader.MIN_PBKDF2_ITERATIONS)
        NoiseImage.decrypt(noise, restored, spec)

        assertContentEquals(expected.pixels(), ImageIO.read(restored).pixels())
    }

    @Test
    fun encryptRejectsOutOfRangeIterations() {
        val dir = temporaryDirectory()
        val source = File(dir, "source.png")
        check(ImageIO.write(randomImage(3, 3), "png", source))

        assertFailsWith<IllegalArgumentException> {
            NoiseImage.encrypt(
                source,
                File(dir, "noise.png"),
                KeySpec.Password("x".toCharArray()),
                pbkdf2Iterations = ContainerHeader.MIN_PBKDF2_ITERATIONS - 1,
            )
        }
    }

    // ---- совместимость с версией 1 ----

    @Test
    fun legacyV1RawKeyStillDecrypts() {
        val dir = temporaryDirectory()
        val noise = File(dir, "legacy.png")
        val restored = File(dir, "restored.png")
        val expected = randomImage(6, 5)
        val key = ByteArray(32) { (it * 7).toByte() }

        writeLegacyNoise(expected, key, flag = 0, salt = ByteArray(16), target = noise)
        NoiseImage.decrypt(noise, restored, KeySpec.Raw(key))

        assertContentEquals(expected.pixels(), ImageIO.read(restored).pixels())
    }

    @Test
    fun legacyV1PasswordStillDecrypts() {
        val dir = temporaryDirectory()
        val noise = File(dir, "legacy.png")
        val restored = File(dir, "restored.png")
        val expected = randomImage(5, 5)
        val password = "старый пароль".toCharArray()
        val salt = ByteArray(16) { (it + 1).toByte() }
        val key = Kdf.pbkdf2(password, salt, 210_000)

        writeLegacyNoise(expected, key, flag = 1, salt = salt, target = noise)
        NoiseImage.decrypt(noise, restored, KeySpec.Password(password))

        assertContentEquals(expected.pixels(), ImageIO.read(restored).pixels())
    }

    /** Собирает шум по алгоритму версии 1: заголовок 58 байт, padding вне тега. */
    private fun writeLegacyNoise(image: BufferedImage, key: ByteArray, flag: Int, salt: ByteArray, target: File) {
        val width = image.width
        val height = image.height
        val dataLength = width * height * 4
        val plain = ByteArray(dataLength)
        val argb = image.pixels()
        for (i in argb.indices) plain.store32Be(i * 4, argb[i])

        val nonce = ByteArray(24) { (it * 3).toByte() }
        val header = ByteArray(58)
        header.store32Be(0, 0x43485058)
        header[4] = 1
        header[5] = flag.toByte()
        header.store32Be(6, width)
        header.store32Be(10, height)
        header.store32Be(14, dataLength)
        nonce.copyInto(header, 18)
        salt.copyInto(header, 42)

        val sealed = XChaCha20Poly1305.seal(key, nonce, plain, header)
        val stride = width * 3
        val rows = (74 + dataLength + stride - 1) / stride
        val container = ByteArray(stride * rows)
        header.copyInto(container, 0)
        sealed.tag.copyInto(container, 58)
        sealed.ciphertext.copyInto(container, 74)

        val noise = BufferedImage(width, rows, BufferedImage.TYPE_INT_RGB)
        var position = 0
        for (i in 0 until width * rows) {
            val r = container[position].toInt() and 0xff
            val g = container[position + 1].toInt() and 0xff
            val b = container[position + 2].toInt() and 0xff
            noise.setRGB(i % width, i / width, 0xff000000.toInt() or (r shl 16) or (g shl 8) or b)
            position += 3
        }
        check(ImageIO.write(noise, "png", target))
    }

    // ---- утилиты ----

    private fun sampleHeader(
        kdf: Int = ContainerHeader.KDF_PBKDF2_HMAC_SHA256,
        iterations: Int = 600_000,
    ) = ContainerHeader(
        aead = ContainerHeader.AEAD_XCHACHA20_POLY1305,
        kdf = kdf,
        kdfIterations = iterations,
        width = 7,
        height = 3,
        dataLength = 84,
        nonce = ByteArray(ContainerHeader.NONCE_SIZE) { it.toByte() },
        salt = ByteArray(ContainerHeader.SALT_SIZE) { (it + 100).toByte() },
    )

    private fun temporaryDirectory(): File = Files.createTempDirectory("chachapix-v2-test").toFile()

    private fun randomImage(width: Int, height: Int): BufferedImage {
        val image = BufferedImage(width, height, BufferedImage.TYPE_INT_ARGB)
        val random = Random(20261130L)
        for (y in 0 until height) {
            for (x in 0 until width) image.setRGB(x, y, random.nextInt())
        }
        return image
    }

    private fun BufferedImage.pixels(): IntArray = getRGB(0, 0, width, height, null, 0, width)
}