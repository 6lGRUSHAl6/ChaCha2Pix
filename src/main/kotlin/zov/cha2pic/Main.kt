package zov.cha2pic

import java.io.File
import java.security.SecureRandom
import kotlin.system.exitProcess

fun main(args: Array<String>) {
    if (args.isEmpty()) {
        printUsage()
        return
    }
    when (args[0].lowercase()) {
        "key" -> println(ByteArray(32).also { SecureRandom().nextBytes(it) }.toHex())
        "enc", "encrypt" -> runCipher(args, encrypt = true)
        "dec", "decrypt" -> runCipher(args, encrypt = false)
        else -> {
            printUsage()
            exitProcess(2)
        }
    }
}

private fun runCipher(args: Array<String>, encrypt: Boolean) {
    if (args.size < 4) {
        printUsage()
        exitProcess(2)
    }
    val source = File(args[1])
    val target = File(args[2])
    val spec = resolveKeySpec(args)
    val started = System.nanoTime()
    try {
        if (encrypt) NoiseImage.encrypt(source, target, spec) else NoiseImage.decrypt(source, target, spec)
    } catch (e: Exception) {
        System.err.println("ошибка: ${e.message}")
        exitProcess(1)
    }
    val elapsedMs = (System.nanoTime() - started) / 1_000_000
    val action = if (encrypt) "зашифровано" else "расшифровано"
    println("$action: ${target.name} ($elapsedMs мс)")
}

private fun resolveKeySpec(args: Array<String>): KeySpec {
    val keyIndex = args.indexOf("--key")
    if (keyIndex >= 0) {
        require(keyIndex + 1 < args.size) { "не указан ключ после --key" }
        return KeySpec.Raw(hexArgument(args[keyIndex + 1]))
    }
    val passIndex = listOf("--pass", "--password").firstOrNull { it in args }
    if (passIndex != null) {
        val index = args.indexOf(passIndex)
        require(index + 1 < args.size) { "не указан пароль после $passIndex" }
        return KeySpec.Password(args[index + 1].toCharArray())
    }
    return KeySpec.Raw(hexArgument(args[3]))
}

private fun hexArgument(value: String): ByteArray = try {
    value.hexToBytes()
} catch (e: IllegalArgumentException) {
    throw IllegalArgumentException("ожидался 32-байтный ключ в hex (64 символа), получено: $value", e)
}

private fun printUsage() {
    println(
        """
        ChaChaPix — шифрование фотографии в визуальный шум (XChaCha20-Poly1305).

        Использование:
          key                          сгенерировать случайный ключ 256 бит
          enc <фото> <шум.png> --key <hex>
          enc <фото> <шум.png> --pass <пароль>
          dec <шум.png> <фото.png> --key <hex>
          dec <шум.png> <фото.png> --pass <пароль>

        Выходной файл всегда PNG. Для точного восстановления нужен тот же ключ
        или пароль; шум проверяется тегом Poly1305.
        """.trimIndent()
    )
}
