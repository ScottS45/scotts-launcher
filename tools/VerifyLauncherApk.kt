import java.io.IOException
import java.io.OutputStream
import java.nio.file.Files
import java.nio.file.InvalidPathException
import java.nio.file.Path
import java.security.DigestInputStream
import java.security.MessageDigest
import java.util.HexFormat
import kotlin.system.exitProcess

/**
 * Checks a downloaded Scott's Launcher APK against a trusted release checksum.
 *
 * With Kotlin and JDK 17 or newer:
 *   kotlinc tools/VerifyLauncherApk.kt -include-runtime -d verify-launcher-apk.jar
 *   java -jar verify-launcher-apk.jar <downloaded.apk> <expected-sha256>
 *
 * Exit codes: 0 for a match, 1 for a mismatch or unreadable file, 2 for invalid arguments.
 */
fun main(args: Array<String>) {
    if (args.size != 2 || !args[1].matches(Regex("[0-9a-fA-F]{64}"))) {
        System.err.println("Usage: java -jar verify-launcher-apk.jar <downloaded.apk> <expected-sha256>")
        exitProcess(2)
    }

    val apk = try {
        Path.of(args[0])
    } catch (error: InvalidPathException) {
        System.err.println("Invalid APK path: ${error.input}")
        exitProcess(2)
    }

    val digest = MessageDigest.getInstance("SHA-256")
    try {
        DigestInputStream(Files.newInputStream(apk), digest).use { input ->
            input.transferTo(OutputStream.nullOutputStream())
        }
    } catch (error: IOException) {
        System.err.println("Could not read ${apk.fileName}: ${error.message}")
        exitProcess(1)
    }

    val actual = HexFormat.of().formatHex(digest.digest())
    if (!actual.equals(args[1], ignoreCase = true)) {
        System.err.println("SHA-256 mismatch for ${apk.fileName}. Actual: $actual")
        exitProcess(1)
    }

    println("SHA-256 verified for ${apk.fileName}: $actual")
}
