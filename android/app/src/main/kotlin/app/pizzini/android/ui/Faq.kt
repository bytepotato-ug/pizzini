package app.pizzini.android.ui

import app.pizzini.android.R

/**
 * The FAQ of the Android app: the same questions, grouping and order as `FAQView.swift` on iOS, with the answers checked against what
 * the Android app does (docs/ANDROID-APP.md, "FAQ"). Strings come from the generated resources: an iOS text where it is true for
 * Android as well, an Android text (`keys.json`, "new") where it is not. Sections the Android app has no counterpart for are left out:
 * panic mode and the device integrity warnings.
 */
enum class FaqCategory(val title: Int) {
    GETTING_STARTED(R.string.getting_started_831d0f),
    PRIVACY_BASICS(R.string.privacy_basics_71299b),
    RELAY_FLEET(R.string.the_relay_fleet_b385c2),
    FILES_AND_MEDIA(R.string.files_and_media_35bfea),
    SAFETY_FEATURES(R.string.safety_features_09306e),
    KNOWN_LIMITS(R.string.known_limits_021bd1);

    val sections: List<FaqSection> get() = FaqSection.entries.filter { it.category == this }
}

/**
 * One question. [key] is the name of the iOS enum case (it stays stable for deep links). An advanced only section has no [body]
 * and shows only while "Advanced" is chosen; [advanced] is the extra detail under "More detail".
 */
enum class FaqSection(val category: FaqCategory, val advancedOnly: Boolean, val title: Int, val body: Int?, val advanced: Int?) {
    purchase(FaqCategory.GETTING_STARTED, false, R.string.free_trial_and_purchase_3452ec, R.string.pizzini_from_google_play_is_free_8a9af9, null),
    encryption(FaqCategory.GETTING_STARTED, false, R.string.how_pizzini_encrypts_your_7098d6, R.string.every_message_is_end_to_end_5a18ab, R.string.key_exchange_uses_pqxdh_4a73f8),
    qrCode(FaqCategory.GETTING_STARTED, false, R.string.what_s_in_your_qr_code_11d260, R.string.your_qr_code_encodes_your_random_e78ccf, R.string.the_text_is_a_pizzini1_link_the_df5955),
    noPhoneNumbers(FaqCategory.GETTING_STARTED, false, R.string.why_no_phone_numbers_a2c5b8, R.string.pizzini_doesn_t_ask_for_a_phone_544f8c, null),
    cryptoPrimitives(FaqCategory.GETTING_STARTED, true, R.string.cryptography_primitives_591bb3, null, R.string.the_full_list_of_primitives_in_ffea26),
    screenCapture(FaqCategory.PRIVACY_BASICS, false, R.string.screenshots_screen_recording_and_3282c8, R.string.pizzini_blocks_screenshots_of_ede6cc, R.string.pizzini_sets_the_secure_window_64038f),
    pushNotifications(FaqCategory.PRIVACY_BASICS, false, R.string.what_notifications_leak_d1832f, R.string.when_a_message_arrives_while_5f781a, R.string.the_actual_encrypted_message_5eeaff),
    wipingData(FaqCategory.PRIVACY_BASICS, false, R.string.deleting_your_data_173da0, R.string.pizzini_for_android_has_two_ways_1550a7, null),
    messageActions(FaqCategory.PRIVACY_BASICS, false, R.string.voice_messages_replies_reactions_25d239, R.string.voice_messages_press_and_hold_e4d072, null),
    relayVisibility(FaqCategory.RELAY_FLEET, false, R.string.what_the_relay_can_see_e8cc98, R.string.the_relay_shuttles_encrypted_b16598, R.string.most_relay_state_is_in_memory_27ae93),
    runYourOwnRelay(FaqCategory.RELAY_FLEET, false, R.string.running_your_own_relay_eba618, R.string.the_relay_s_source_code_is_e88eec, null),
    transparencyLog(FaqCategory.RELAY_FLEET, false, R.string.the_transparency_log_40b8c0, R.string.pizzini_publishes_a_signed_log_0d8400, R.string.what_settings_relays_relay_097512),
    tokenChains(FaqCategory.RELAY_FLEET, true, R.string.hash_chain_delivery_tokens_55eec0, null, R.string.after_pairing_you_mint_a_32_byte_539831),
    reproducibleBuilds(FaqCategory.RELAY_FLEET, true, R.string.reproducible_relay_builds_8d1da7, null, R.string.the_relay_binary_is_reproducible_ee8afb),
    mediaStripping(FaqCategory.FILES_AND_MEDIA, false, R.string.what_s_stripped_from_images_and_a01d64, R.string.before_any_image_or_video_leaves_ff8a7d, null),
    prnu(FaqCategory.FILES_AND_MEDIA, false, R.string.the_sensor_fingerprint_warning_f825d9, R.string.every_camera_sensor_has_tiny_038cba, null),
    documentMetadata(FaqCategory.FILES_AND_MEDIA, false, R.string.why_documents_can_still_identify_d9ab30, R.string.pdfs_word_docs_excel_sheets_131d98, null),
    noPreview(FaqCategory.FILES_AND_MEDIA, false, R.string.how_pizzini_handles_files_you_29fde4, R.string.a_received_file_is_stored_203283, R.string.attachment_bytes_never_land_in_ad882d),
    blockedTypes(FaqCategory.FILES_AND_MEDIA, false, R.string.file_types_pizzini_won_t_let_you_c7c58b, R.string.three_file_types_mobileconfig_5a1b39, null),
    executableWarning(FaqCategory.FILES_AND_MEDIA, false, R.string.files_marked_executable_on_896daf, R.string.files_like_exe_dll_bat_or_24c024, null),
    duressPasscode(FaqCategory.SAFETY_FEATURES, false, R.string.the_duress_passcode_silent_wipe_d2a48b, R.string.the_duress_passcode_is_a_second_42a4e5, R.string.what_the_duress_wipe_touches_in_654e93),
    backupAndTransfer(FaqCategory.SAFETY_FEATURES, false, R.string.new_phone_and_backups_f1a28b, R.string.there_are_two_ways_to_bring_512301, R.string.transfer_channel_the_new_phone_d57315),
    linkedDevices(FaqCategory.SAFETY_FEATURES, false, R.string.using_pizzini_on_more_than_one_eb5c7e, R.string.you_can_use_one_pizzini_account_355e81, R.string.every_device_has_its_own_device_a21a33),
    notYetShipped(FaqCategory.KNOWN_LIMITS, false, R.string.what_pizzini_doesn_t_do_yet_bdd543, R.string.the_protocol_surface_storage_48fdc6, null),
    threatModelLimits(FaqCategory.KNOWN_LIMITS, true, R.string.what_pizzini_doesn_t_defend_5d8a66, null, R.string.the_threat_model_assumes_a_680b4d);

    val key: String get() = name
}

/** The labels of the screen itself (the iOS strings). */
object FaqLabels {
    val TITLE = R.string.faq_dbc468
    val DETAIL_LEVEL = R.string.detail_level_d0c052
    val BASICS = R.string.basics_8fdd2e
    val ADVANCED = R.string.advanced_9f088d
    val MORE_DETAIL = R.string.more_detail_18e34b
    val BASICS_NOTE = R.string.plain_language_answers_to_the_ce5f20
    val ADVANCED_NOTE = R.string.mechanism_primitives_and_code_990e12
}

/** A piece of an answer: a paragraph (lines joined with line breaks) or one list item. */
sealed interface FaqBlock {
    data class Paragraph(val text: String) : FaqBlock
    data class Bullet(val text: String) : FaqBlock
}

private val BULLET = "\u2022 "

/**
 * Splits an answer the way it is written: paragraphs are separated by a blank line, a line that starts with a bullet is a list item,
 * any other lines of a paragraph stay together.
 */
fun parseFaqText(text: String): List<FaqBlock> {
    val out = mutableListOf<FaqBlock>()
    for (paragraph in text.split("\n\n")) {
        val plain = mutableListOf<String>()
        fun flush() {
            if (plain.isNotEmpty()) out += FaqBlock.Paragraph(plain.joinToString("\n"))
            plain.clear()
        }
        for (line in paragraph.split("\n")) {
            if (line.startsWith(BULLET)) {
                flush()
                out += FaqBlock.Bullet(line.removePrefix(BULLET))
            } else if (line.isNotBlank()) {
                plain += line
            }
        }
        flush()
    }
    return out
}
