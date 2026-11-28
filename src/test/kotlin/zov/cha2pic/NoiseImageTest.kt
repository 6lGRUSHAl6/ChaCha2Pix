package zov.cha2pic

import java.awt.image.BufferedImage
import java.io.File
import java.nio.file.Files
import java.security.SecureRandom
import java.util.Random
import javax.imageio.ImageIO
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertFailsWith

class NoiseImageTest {
    @Test
    fun roundTripPreservesEveryPixel() {
        val dir = temporaryDirectory()
        val source = File(dir, "source.png")
        val noise = File(dir, "noise.png")
        val restored = File(dir, "restored.png")
        val expected = randomImage(37, 23)
        check(ImageIO.write(expected, "png", source))

        val key = ByteArray(32).also { SecureRandom().nextBytes(it) }
        val spec = KeySpec.Raw(key)
        NoiseImage.encrypt(source, noise, spec)
        NoiseImage.decrypt(noise, restored, spec)

        assertContentEquals(expected.pixels(), ImageIO.read(restored).pixels())
    }

    @Test
    fun roundTripWithPassword() {
        val dir = temporaryDirectory()
        val source = File(dir, "source.png")
        val noise = File(dir, "noise.png")
        val restored = File(dir, "restored.png")
        val expected = randomImage(17, 11)
        check(ImageIO.write(expected, "png", source))

        val spec = KeySpec.Password("правильный пароль".toCharArray())
        NoiseImage.encrypt(source, noise, spec)
        NoiseImage.decrypt(noise, restored, spec)

        assertContentEquals(expected.pixels(), ImageIO.read(restored).pixels())
    }

    @Test
    fun tamperedNoiseIsRejected() {
        val dir = temporaryDirectory()
        val source = File(dir, "source.png")
        val noise = File(dir, "noise.png")
        val tampered = File(dir, "tampered.png")
        val expected = randomImage(24, 9)
        check(ImageIO.write(expected, "png", source))

        val spec = KeySpec.Raw(ByteArray(32) { it.toByte() })
        NoiseImage.encrypt(source, noise, spec)
        val image = ImageIO.read(noise)
        val pixelIndex = 30
        val x = pixelIndex % image.width
        val y = pixelIndex / image.width
        image.setRGB(x, y, image.getRGB(x, y) xor 1)
        check(ImageIO.write(image, "png", tampered))

        assertFailsWith<IllegalArgumentException> {
            NoiseImage.decrypt(tampered, File(dir, "restored.png"), spec)
        }
    }

    @Test
    fun wrongKeyIsRejected() {
        val dir = temporaryDirectory()
        val source = File(dir, "source.png")
        val noise = File(dir, "noise.png")
        val expected = randomImage(9, 7)
        check(ImageIO.write(expected, "png", source))

        NoiseImage.encrypt(source, noise, KeySpec.Raw(ByteArray(32)))
        val wrongKey = KeySpec.Raw(ByteArray(32) { 1 })

        assertFailsWith<IllegalArgumentException> {
            NoiseImage.decrypt(noise, File(dir, "restored.png"), wrongKey)
        }
    }

    @Test
    fun tinyImageRoundTrip() {
        val dir = temporaryDirectory()
        val source = File(dir, "source.png")
        val noise = File(dir, "noise.png")
        val restored = File(dir, "restored.png")
        val expected = randomImage(1, 1)
        check(ImageIO.write(expected, "png", source))

        val spec = KeySpec.Raw(ByteArray(32))
        NoiseImage.encrypt(source, noise, spec)
        NoiseImage.decrypt(noise, restored, spec)

        assertContentEquals(expected.pixels(), ImageIO.read(restored).pixels())
    }

    private fun temporaryDirectory(): File = Files.createTempDirectory("chachapix-test").toFile()

    private fun randomImage(width: Int, height: Int): BufferedImage {
        val image = BufferedImage(width, height, BufferedImage.TYPE_INT_ARGB)
        val random = Random(20261128L)
        for (y in 0 until height) {
            for (x in 0 until width) image.setRGB(x, y, random.nextInt())
        }
        return image
    }

    private fun BufferedImage.pixels(): IntArray = getRGB(0, 0, width, height, null, 0, width)
}
