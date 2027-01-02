package app.pizzini.android.ui

import androidx.annotation.StringRes
import androidx.compose.runtime.Composable
import androidx.compose.ui.res.stringResource
import app.pizzini.android.R

/**
 * The Rust core writes the system lines of a conversation in English (they are diagnostics the host may replace,
 * `messenger/groups.rs`). Most of them are the same sentences iOS shows, so they are looked up here and shown in the
 * language of the phone; a line that is not known is shown as the core wrote it.
 */
object SystemTexts {
    class Match(@StringRes val res: Int, val args: List<Any>)

    private class Rule(val regex: Regex, @StringRes val res: Int, val numeric: Boolean = false)

    private val rules = listOf(
        Rule(Regex("Couldn't change this message\\. It may be too old or already deleted\\."), R.string.couldn_t_change_this_message_it_24839a),
        Rule(Regex("Couldn't encrypt this message\\. Try sending it again\\."), R.string.couldn_t_encrypt_this_message_18b495),
        Rule(Regex("Added from your other device\\. Not verified here\\."), R.string.added_from_your_other_device_not_50fc00),
        Rule(Regex("You are no longer a member of this group\\."), R.string.you_are_no_longer_a_member_of_6071d9),
        Rule(Regex("Group encryption isn't ready yet, waiting for keys to arrive from other members\\."), R.string.group_encryption_isn_t_ready_yet_53ce14),
        Rule(Regex("Group integrity warning: someone signed two different versions of the same group action\\."), R.string.group_integrity_warning_someone_e6cdb7),
        Rule(Regex("Group integrity warning: a group action's member list didn't match what this device has\\. The action was rejected\\."), R.string.group_integrity_warning_a_group_b57088),
        Rule(Regex("Group integrity warning: (.*) sees a different version of this group than this device\\. An admin can resynchronise the group\\."), R.string.group_integrity_warning_sees_a_62defb),
        Rule(Regex("Couldn't verify group history from before you joined this group\\. The action was ignored\\."), R.string.couldn_t_verify_group_history_6ae84a),
        Rule(Regex("(.*) was added to this group\\. You have not personally verified their identity yet, only the admin who added them has\\."), R.string.was_added_to_this_group_you_have_a8a873),
        Rule(Regex("Can't send (.*): files of this type can run when tapped on iOS\\. Pizzini blocks them at send\\."), R.string.can_t_send_files_of_this_type_7c0af4),
        Rule(Regex("Couldn't encrypt chunk (\\d+)/(\\d+) of this attachment\\. Try sending it again\\."), R.string.couldn_t_encrypt_chunk_lld_lld_f70664, numeric = true),
        Rule(Regex("Refreshing connection, re-attach this file once it's back online\\."), R.string.refreshing_connection_re_attach_62cca0),
    )

    /** The resource and its arguments for a line of the core, or null when the line is not one of the known ones. */
    fun match(core: String): Match? {
        for (r in rules) {
            val m = r.regex.matchEntire(core) ?: continue
            val args: List<Any> = m.groupValues.drop(1).map { if (r.numeric) it.toLong() else it }
            return Match(r.res, args)
        }
        return null
    }
}

@Composable
fun noteText(core: String): String {
    val m = SystemTexts.match(core) ?: return core
    return stringResource(m.res, *m.args.toTypedArray())
}
