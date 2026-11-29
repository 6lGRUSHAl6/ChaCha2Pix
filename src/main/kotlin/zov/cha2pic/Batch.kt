package zov.cha2pic

import java.io.File
import java.nio.file.Files
import java.util.concurrent.ExecutionException
import java.util.concurrent.Executors
import java.util.concurrent.Future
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

    /**
     * Шифрует все изображения из [inputDir] в [outputDir].
     *
     * Существующие файлы результата не перезаписываются, пока [overwrite] равен false:
     * такой файл попадает в [Result.failures], а остальные обрабатываются дальше.
     */
    @JvmOverloads
    fun encrypt(
        inputDir: File,
        outputDir: File,
        spec: KeySpec,
        threads: Int = defaultThreads(),
        overwrite: Boolean = false,
    ): Result = process(inputDir, outputDir, spec, threads, overwrite, encrypt = true)

    @JvmOverloads
    fun decrypt(
        inputDir: File,
        outputDir: File,
        spec: KeySpec,
        threads: Int = defaultThreads(),
        overwrite: Boolean = false,
    ): Result = process(inputDir, outputDir, spec, threads, overwrite, encrypt = false)

    private fun process(
        inputDir: File,
        outputDir: File,
        spec: KeySpec,
        threads: Int,
        overwrite: Boolean,
        encrypt: Boolean,
    ): Result {
        require(inputDir.isDirectory) { "не найдена папка: ${inputDir.name}" }
        require(threads > 0) { "число потоков должно быть положительным" }
        if (!outputDir.exists()) {
            require(outputDir.mkdirs()) { "не удалось создать папку: ${outputDir.name}" }
        }
        require(outputDir.isDirectory) { "не является папкой: ${outputDir.name}" }
        // isSameFile разрешает симлинки и сегменты вроде "." и "..".
        require(!Files.isSameFile(inputDir.toPath(), outputDir.toPath())) {
            "входная и выходная папки совпадают: ${inputDir.name}"
        }

        val files = inputDir.listFiles { file ->
            file.isFile && file.name.substringAfterLast('.', "").lowercase() in
                    (if (encrypt) imageExtensions else setOf("png"))
        }?.sortedBy { it.name } ?: emptyList()

        val pool = Executors.newFixedThreadPool(minOf(threads, maxOf(1, files.size)))
        val failures = mutableListOf<Pair<File, String>>()
        val elapsedMs = measureTimeMillis {
            try {
                // Регистр игнорируется намеренно: на Windows и macOS "A.png" и "a.png" - один файл.
                val claimedTargets = HashMap<String, File>()
                val tasks = ArrayList<Pair<File, Future<*>>>()
                for (source in files) {
                    val target = File(outputDir, targetName(source.name, encrypt))
                    val earlier = claimedTargets.putIfAbsent(target.name.lowercase(), source)
                    if (earlier != null) {
                        failures += source to "имя результата совпадает с результатом для ${earlier.name}"
                        continue
                    }
                    val task = pool.submit(Runnable {
                        SafeOutput.write(target, overwrite) { temp ->
                            if (encrypt) NoiseImage.encrypt(source, temp, spec)
                            else NoiseImage.decrypt(source, temp, spec)
                        }
                    })
                    tasks += source to task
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