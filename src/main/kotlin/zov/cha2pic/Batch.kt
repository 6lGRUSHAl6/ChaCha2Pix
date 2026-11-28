package zov.cha2pic

import java.io.File
import java.util.concurrent.ExecutionException
import java.util.concurrent.Executors
import kotlin.system.measureTimeMillis

/** Пакетная обработка изображений с параллельными воркерами. */
object Batch {
    data class Result(
        val total: Int,
        val succeeded: Int,
        val failures: List<Pair<File, String>>,
        val elapsedMs: Long,
    )

    private val imageExtensions = setOf("png", "jpg", "jpeg", "bmp", "gif", "wbmp", "tif", "tiff")

    fun defaultThreads(): Int = maxOf(1, minOf(Runtime.getRuntime().availableProcessors(), 8))

    fun encrypt(inputDir: File, outputDir: File, spec: KeySpec, threads: Int = defaultThreads()): Result =
        process(inputDir, outputDir, spec, threads, encrypt = true)

    fun decrypt(inputDir: File, outputDir: File, spec: KeySpec, threads: Int = defaultThreads()): Result =
        process(inputDir, outputDir, spec, threads, encrypt = false)

    private fun process(
        inputDir: File,
        outputDir: File,
        spec: KeySpec,
        threads: Int,
        encrypt: Boolean,
    ): Result {
        require(inputDir.isDirectory) { "не найдена папка: ${inputDir.name}" }
        require(threads > 0) { "число потоков должно быть положительным" }
        if (!outputDir.exists()) {
            require(outputDir.mkdirs()) { "не удалось создать папку: ${outputDir.name}" }
        }
        require(outputDir.isDirectory) { "не является папкой: ${outputDir.name}" }

        val files = inputDir.listFiles { file ->
            file.isFile && file.name.substringAfterLast('.', "").lowercase() in
                (if (encrypt) imageExtensions else setOf("png"))
        }?.sortedBy { it.name } ?: emptyList()

        val pool = Executors.newFixedThreadPool(minOf(threads, maxOf(1, files.size)))
        val failures = mutableListOf<Pair<File, String>>()
        val elapsedMs = measureTimeMillis {
            try {
                val tasks = files.map { source ->
                    val target = File(outputDir, targetName(source.name, encrypt))
                    source to pool.submit {
                        if (encrypt) NoiseImage.encrypt(source, target, spec)
                        else NoiseImage.decrypt(source, target, spec)
                    }
                }
                for ((source, task) in tasks) {
                    try {
                        task.get()
                    } catch (e: ExecutionException) {
                        failures += source to (e.cause?.message ?: e.message ?: "неизвестная ошибка")
                    } catch (e: InterruptedException) {
                        Thread.currentThread().interrupt()
                        failures += source to "обработка прервана"
                    }
                }
            } finally {
                pool.shutdown()
            }
        }
        return Result(files.size, files.size - failures.size, failures, elapsedMs)
    }

    private fun targetName(name: String, encrypt: Boolean): String = if (encrypt) {
        "$name.png"
    } else {
        val stem = if (name.endsWith(".png", ignoreCase = true)) name.dropLast(4) else name
        "$stem.restored.png"
    }
}
