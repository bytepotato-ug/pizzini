package app.pizzini.android.engine

import app.pizzini.ffi.PizziniException

/** What an error is to the user. The texts of the core are diagnostics: they are not shown and can name internals. */
enum class ErrorKind { STORAGE, NEWER_DATA, SECURITY_CHECK, GENERAL }

fun errorKind(e: Throwable): ErrorKind = when (e) {
    is PizziniException.StorageWrongKey, is PizziniException.StorageCorrupt -> ErrorKind.STORAGE
    is PizziniException.StorageNewer -> ErrorKind.NEWER_DATA
    is PizziniException.BadSignature, is PizziniException.PairAuth, is PizziniException.PqAuth, is PizziniException.ListStale,
    is PizziniException.ListKeyMismatch, is PizziniException.ListFuture, is PizziniException.SessionReplacement,
    is PizziniException.DeviceGate, is PizziniException.TransparencyLog,
    -> ErrorKind.SECURITY_CHECK
    else -> ErrorKind.GENERAL
}
