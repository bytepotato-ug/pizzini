package app.pizzini.android.engine

import app.pizzini.ffi.PizziniException
import app.pizzini.ffi.torRetireCircuits
import app.pizzini.ffi.torStart
import app.pizzini.ffi.torStatus
import app.pizzini.ffi.torStop
import java.io.File
import java.nio.file.Files
import java.nio.file.attribute.PosixFilePermissions

data class TorState(val percent: Int, val ready: Boolean, val blocked: Boolean, val label: String)

/** The Tor client the messenger dials through. In the app it is Arti inside the native library; tests can swap it. */
interface TorRuntime {
    /** Start the client; bootstrap continues in the background. Throws when it cannot start at all. */
    fun start()
    fun status(): TorState
    fun retireCircuits()
    fun stop()
}

/**
 * Arti, in process (`tor_start` of the shared Rust library). `socksSocketPath` is a Unix socket path Arti binds for its
 * SOCKS5 front end; the messenger does not use it (it dials Arti's streams directly), and no Kotlin code ever connects to
 * it. A Unix socket path may be at most 107 bytes: `.../files/tor/s` is far below that, checked here.
 */
class ArtiRuntime(private val stateDir: File, private val cacheDir: File, private val socksSocket: File) : TorRuntime {
    override fun start() {
        stateDir.mkdirs()
        cacheDir.mkdirs()
        // The core refuses a socket directory that others can enter. Set the mode here instead of relying on the umask,
        // also for a directory an older version of the app created.
        socksSocket.parentFile?.let { dir ->
            dir.mkdirs()
            Files.setPosixFilePermissions(dir.toPath(), PosixFilePermissions.fromString("rwx------"))
        }
        require(socksSocket.absolutePath.toByteArray().size <= 100) { "socket path too long: ${socksSocket.absolutePath}" }
        torStart(stateDir.absolutePath, cacheDir.absolutePath, socksSocket.absolutePath)
    }

    override fun status(): TorState = try {
        val s = torStatus()
        TorState(s.percent.toInt(), s.ready, s.blocked, s.label)
    } catch (e: PizziniException) {
        TorState(0, false, true, "failed")
    }

    override fun retireCircuits() {
        try {
            torRetireCircuits()
        } catch (e: PizziniException) {
            // Not running: nothing to retire.
        }
    }

    override fun stop() {
        try {
            torStop()
        } catch (e: PizziniException) {
            // Already stopped.
        }
    }
}

/** For tests against a loopback relay: nothing to start, always ready. */
object NoTor : TorRuntime {
    override fun start() = Unit
    override fun status() = TorState(100, true, false, "done")
    override fun retireCircuits() = Unit
    override fun stop() = Unit
}
