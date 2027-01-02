package app.pizzini.android.ui

import androidx.annotation.StringRes
import app.pizzini.android.R
import app.pizzini.android.engine.ErrorKind

@StringRes
fun errorText(kind: ErrorKind): Int = when (kind) {
    ErrorKind.STORAGE -> R.string.pizzini_couldnt_read_its_saved_b3e4a6
    ErrorKind.NEWER_DATA -> R.string.the_saved_data_is_from_a_newer_23a5bc
    ErrorKind.SECURITY_CHECK -> R.string.a_security_check_failed_so_this_14e2eb
    ErrorKind.GENERAL -> R.string.that_didnt_work_please_try_again_e03813
}
