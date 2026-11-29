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
import kotlin.test.assertNotNull
import kotlin.test.assertTrue

class SafeBatchTest {
    // ---- Batch ----

    @Test
    fun sameInputAndOutputDirectoryIsRejected() {
        val dir = temporaryDirectory()
        writeImage(File(dir, "a.png"), 4, 4)
        val spec = KeySpec.Raw(ByteArray(32))

        assertFailsWith<IllegalArgumentException> { Batch.encrypt(dir, dir, spec, threads = 1) }
        assertFailsWith<IllegalArgumentException> { Batch.encrypt(dir, File(dir, "."), spec, threads = 1) }
        assertEquals(listOf("a.png"), dir.list()!!.sorted())
    }

    @Test
    fun existingResultsAreNotOverwrittenWithoutForce() {
        val root = temporaryDirectory()
        val source = File(root, "source").also { it.mkdirs() }
        val output = File(root, "out")
        for (name in listOf("a", "b")) writeImage(File(source, "$name.png"), 5, 4)
        val spec = KeySpec.Raw(ByteArray(32) { it.toByte() })

        assertEquals(2, Batch.encrypt(source, output, spec, threads = 2).succeeded)

        val a = File(output, "a.png.png")
        val b = File(output, "b.png.png")
        a.writeText("keep")
        val bBefore = b.readBytes()

        val second = Batch.encrypt(source, output, spec, threads = 2)
        assertEquals(0, second.succeeded)
        assertEquals(2, second.failures.size)
        assertEquals("keep", a.readText())
        assertContentEquals(bBefore, b.readBytes())

        val third = Batch.encrypt(source, output, spec, threads = 2, overwrite = true)
        assertEquals(2, third.succeeded)
        assertNotNull(ImageIO.read(a))
        assertNoTemporaryFiles(output)
    }

    @Test
    fun failedFileLeavesNoTemporaryFiles() {
        val root = temporaryDirectory()
        val source = File(root, "source").also { it.mkdirs() }
        val output = File(root, "out")
        writeImage(File(source, "good.png"), 5, 5)
        File(source, "bad.jpg").writeBytes(byteArrayOf(1, 2, 3))

        val result = Batch.encrypt(source, output, KeySpec.Raw(ByteArray(32)), threads = 2)

        assertEquals(1, result.succeeded)
        assertEquals(listOf("good.png.png"), output.list()!!.sorted())
    }

    // ---- SafeOutput ----

    @Test
    fun temporaryFileIsCreatedNextToTarget() {
        val dir = temporaryDirectory()
        val target = File(dir, "result.png")
        var seen: File? = null

        SafeOutput.write(target, overwrite = false) { temp ->
            seen = temp
            temp.writeText("data")
        }

        assertEquals(dir.canonicalFile, seen!!.parentFile.canonicalFile)
        assertTrue(seen!!.name != target.name)
        assertEquals("data", target.readText())
        assertEquals(listOf("result.png"), dir.list()!!.sorted())
    }

    @Test
    fun failedWriteKeepsOldTargetAndRemovesTemporaryFile() {
        val dir = temporaryDirectory()
        val target = File(dir, "result.png").also { it.writeText("old") }

        assertFailsWith<IllegalStateException> {
            SafeOutput.write(target, overwrite = true) { temp ->
                temp.writeText("partial")
                throw IllegalStateException("boom")
            }
        }

        assertEquals("old", target.readText())
        assertEquals(listOf("result.png"), dir.list()!!.sorted())
    }

    @Test
    fun existingTargetIsRejectedWithoutOverwrite() {
        val dir = temporaryDirectory()
        val target = File(dir, "result.png").also { it.writeText("old") }
        var called = false

        assertFailsWith<IllegalArgumentException> {
            SafeOutput.write(target, overwrite = false) { called = true }
        }

        assertEquals(false, called)
        assertEquals("old", target.readText())
        assertEquals(listOf("result.png"), dir.list()!!.sorted())
    }

    @Test
    fun overwriteReplacesTarget() {
        val dir = temporaryDirectory()
        val target = File(dir, "result.png").also { it.writeText("old") }

        SafeOutput.write(target, overwrite = true) { temp -> temp.writeText("new") }

        assertEquals("new", target.readText())
        assertEquals(listOf("result.png"), dir.list()!!.sorted())
    }

    // ---- утилиты ----

    private fun assertNoTemporaryFiles(dir: File) {
        val leftovers = dir.list()!!.filter { it.endsWith(".tmp") }
        assertEquals(emptyList(), leftovers)
    }

    private fun temporaryDirectory(): File = Files.createTempDirectory("chachapix-safe").toFile()

    private fun writeImage(target: File, width: Int, height: Int) {
        val image = BufferedImage(width, height, BufferedImage.TYPE_INT_ARGB)
        val random = Random(20261201L)
        for (y in 0 until height) {
            for (x in 0 until width) image.setRGB(x, y, random.nextInt())
        }
        check(ImageIO.write(image, "png", target))
    }
}