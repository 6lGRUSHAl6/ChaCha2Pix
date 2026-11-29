package zov.cha2pic

import java.io.File
import java.nio.file.AtomicMoveNotSupportedException
import java.nio.file.FileAlreadyExistsException
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.Path
import java.nio.file.StandardCopyOption
import java.util.UUID

/**
 * Безопасная запись результата: данные сначала пишутся во временный файл в той же папке,
 * затем он переименовывается в целевой. Частично записанный файл под настоящим именем
 * не появляется, а при ошибке старый результат остаётся нетронутым.
 */
internal object SafeOutput {
    /**
     * Вызывает [produce] с путём временного файла и по успеху переносит его в [target].
     *
     * Если [overwrite] равен false и [target] уже существует, [produce] не вызывается.
     */
    fun write(target: File, overwrite: Boolean, produce: (File) -> Unit) {
        val targetPath = target.absoluteFile.toPath()
        require(overwrite || !Files.exists(targetPath, LinkOption.NOFOLLOW_LINKS)) {
            "файл уже существует: ${target.name} (для перезаписи нужен флаг --force)"
        }

        // Временный файл обязан лежать на той же файловой системе, иначе rename не атомарен.
        val temp = targetPath.parent.resolve(".${target.name}.${UUID.randomUUID()}.tmp")
        try {
            produce(temp.toFile())
            commit(temp, targetPath, overwrite)
        } finally {
            Files.deleteIfExists(temp)
        }
    }

    private fun commit(temp: Path, target: Path, overwrite: Boolean) {
        if (overwrite) {
            try {
                Files.move(temp, target, StandardCopyOption.ATOMIC_MOVE)
            } catch (e: AtomicMoveNotSupportedException) {
                Files.move(temp, target, StandardCopyOption.REPLACE_EXISTING)
            }
        } else {
            try {
                Files.move(temp, target)
            } catch (e: FileAlreadyExistsException) {
                throw IllegalArgumentException(
                    "файл уже существует: ${target.fileName} (для перезаписи нужен флаг --force)",
                    e,
                )
            }
        }
    }
}