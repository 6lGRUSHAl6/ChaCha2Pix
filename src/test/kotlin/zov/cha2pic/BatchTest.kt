package zov.cha2pic

import java.awt.image.BufferedImage
import java.io.File
import java.nio.file.Files
import java.security.SecureRandom
import java.util.Random
import javax.imageio.ImageIO
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals

class BatchTest {
    @Test
    fun parallelRoundTripPreservesEveryPixel() {
        val root = Files.createTempDirectory("chachapix-batch").toFile()
        val sourceDir = File(root, "source").also { it.mkdirs() }
        val noiseDir = File(root, "noise")
        val restoredDir = File(root, "restored")

        val expected = (0 until 6).associate { i ->
            val image = randomImage(9 + i, 7)
            val name = "img$i.jpg"
            check(ImageIO.write(image, "png", File(sourceDir, name)))
            name to image.pixels()
        }
        val spec = KeySpec.Raw(ByteArray(32).also { SecureRandom().nextBytes(it) })

        val encrypted = Batch.encrypt(sourceDir, noiseDir, spec, threads = 3)
        assertEquals(6, encrypted.total)
        assertEquals(6, encrypted.succeeded)
        assertEquals(emptyList(), encrypted.failures)

        val decrypted = Batch.decrypt(noiseDir, restoredDir, spec, threads = 4)
        assertEquals(6, decrypted.total)
        assertEquals(6, decrypted.succeeded)
        assertEquals(emptyList(), decrypted.failures)

        for ((name, pixels) in expected) {
            val restored = File(restoredDir, "$name.restored.png")
            assertContentEquals(pixels, ImageIO.read(restored).pixels())
        }
    }

    @Test
    fun badFileIsReportedWithoutStoppingOtherFiles() {
        val root = Files.createTempDirectory("chachapix-batch").toFile()
        val sourceDir = File(root, "source").also { it.mkdirs() }
        val noiseDir = File(root, "noise")
        check(ImageIO.write(randomImage(5, 5), "png", File(sourceDir, "good.png")))
        File(sourceDir, "bad.jpg").writeBytes(byteArrayOf(1, 2, 3))

        val result = Batch.encrypt(sourceDir, noiseDir, KeySpec.Raw(ByteArray(32)), threads = 2)

        assertEquals(2, result.total)
        assertEquals(1, result.succeeded)
        assertEquals(listOf("bad.jpg"), result.failures.map { it.first.name })
    }

    private fun randomImage(width: Int, height: Int): BufferedImage {
        val image = BufferedImage(width, height, BufferedImage.TYPE_INT_ARGB)
        val random = Random(20261129L)
        for (y in 0 until height) {
            for (x in 0 until width) image.setRGB(x, y, random.nextInt())
        }
        return image
    }

    private fun BufferedImage.pixels(): IntArray = getRGB(0, 0, width, height, null, 0, width)
}
