#!/usr/bin/env python3
"""Writes docs/store/play-data-safety.csv, the Google Play data safety answers of Pizzini (the CSV format of the Play Console
export/import; the Android Publisher API `applications.dataSafety` takes the same text as `safetyLabels`).

    python3 tools/store/play-data-safety.py

The answers and the evidence for each are in docs/PLAY-FORMULARE.md, section Data safety. Change both together.
Upload: tools/store/upload-play.sh. Question and answer IDs follow the open source fastlane-plugin-google_data_safety
(as in europe.social); Google rejects an unknown ID when the file is uploaded.
"""
import csv
import os

HERE = os.path.dirname(os.path.abspath(__file__))
TARGET = os.path.join(HERE, '..', '..', 'docs', 'store', 'play-data-safety.csv')

TYPES = [
    ('PSL_DATA_TYPES_PERSONAL', ['PSL_NAME', 'PSL_EMAIL', 'PSL_USER_ACCOUNT', 'PSL_ADDRESS', 'PSL_PHONE', 'PSL_RACE_ETHNICITY',
                                 'PSL_POLITICAL_RELIGIOUS', 'PSL_SEXUAL_ORIENTATION_GENDER_IDENTITY', 'PSL_OTHER_PERSONAL']),
    ('PSL_DATA_TYPES_FINANCIAL', ['PSL_CREDIT_DEBIT_BANK_ACCOUNT_NUMBER', 'PSL_PURCHASE_HISTORY', 'PSL_CREDIT_SCORE', 'PSL_OTHER']),
    ('PSL_DATA_TYPES_LOCATION', ['PSL_APPROX_LOCATION', 'PSL_PRECISE_LOCATION']),
    ('PSL_DATA_TYPES_SEARCH_AND_BROWSING', ['PSL_WEB_BROWSING_HISTORY']),
    ('PSL_DATA_TYPES_EMAIL_AND_TEXT', ['PSL_EMAILS', 'PSL_SMS_CALL_LOG', 'PSL_OTHER_MESSAGES']),
    ('PSL_DATA_TYPES_PHOTOS_AND_VIDEOS', ['PSL_PHOTOS', 'PSL_VIDEOS']),
    ('PSL_DATA_TYPES_AUDIO', ['PSL_AUDIO', 'PSL_MUSIC', 'PSL_OTHER_AUDIO']),
    ('PSL_DATA_TYPES_HEALTH_AND_FITNESS', ['PSL_HEALTH', 'PSL_FITNESS']),
    ('PSL_DATA_TYPES_CONTACTS', ['PSL_CONTACTS']),
    ('PSL_DATA_TYPES_CALENDAR', ['PSL_CALENDAR']),
    ('PSL_DATA_TYPES_APP_PERFORMANCE', ['PSL_CRASH_LOGS', 'PSL_PERFORMANCE_DIAGNOSTICS', 'PSL_OTHER_PERFORMANCE']),
    ('PSL_DATA_TYPES_FILES_AND_DOCS', ['PSL_FILES_AND_DOCS']),
    ('PSL_DATA_TYPES_APP_ACTIVITY', ['PSL_USER_INTERACTION', 'PSL_IN_APP_SEARCH_HISTORY', 'PSL_APPS_ON_DEVICE',
                                     'PSL_USER_GENERATED_CONTENT', 'PSL_OTHER_APP_ACTIVITY']),
    ('PSL_DATA_TYPES_IDENTIFIERS', ['PSL_DEVICE_ID']),
]
PURPOSES = ['PSL_APP_FUNCTIONALITY', 'PSL_ANALYTICS', 'PSL_DEVELOPER_COMMUNICATIONS', 'PSL_FRAUD_PREVENTION_SECURITY',
          'PSL_ADVERTISING', 'PSL_PERSONALIZATION', 'PSL_ACCOUNT_MANAGEMENT']

F = 'PSL_APP_FUNCTIONALITY'
# Collected: type -> (required?, ephemeral?, purposes). Pizzini has no account. The relay operator (we) sees a pseudonymous
# peer ID on every connection and keeps it while it queues sealed messages (7 days at most) and, only if the person turned
# push on, the push endpoint. Message contents are sealed end to end: the relay cannot read them, so by Google's own rule
# for end-to-end encrypted data they are not "collected" (evidence and the conservative alternative: docs/PLAY-FORMULARE.md).
COLLECTED = {
    'PSL_USER_ACCOUNT': (True,  False, [F]),   # peer ID, the pseudonymous routing address (relay/src/main.rs, docs/PROTOCOL.md 7)
    'PSL_DEVICE_ID':    (False, False, [F]),   # UnifiedPush endpoint, only when notifications are on (docs/ANDROID-APP.md, Push)
}

LABEL = {
    'PSL_DATA_COLLECTION_COLLECTS_PERSONAL_DATA': 'Does your app collect or share any of the required user data types?',
    'PSL_DATA_COLLECTION_ENCRYPTED_IN_TRANSIT': 'Is all of the user data collected by your app encrypted in transit?',
}


def rows():
    z = []
    z.append(['PSL_DATA_COLLECTION_COLLECTS_PERSONAL_DATA', '', 'true', 'REQUIRED', LABEL['PSL_DATA_COLLECTION_COLLECTS_PERSONAL_DATA']])
    z.append(['PSL_DATA_COLLECTION_ENCRYPTED_IN_TRANSIT', '', 'true', 'MAYBE_REQUIRED', LABEL['PSL_DATA_COLLECTION_ENCRYPTED_IN_TRANSIT']])
    # Konto: Benutzername und Passkey (keine Passwörter, kein OAuth)
    for acm in ['PSL_ACM_USER_ID_PASSWORD', 'PSL_ACM_USER_ID_OTHER_AUTH', 'PSL_ACM_USER_ID_PASSWORD_OTHER_AUTH', 'PSL_ACM_OAUTH', 'PSL_ACM_OTHER', 'PSL_ACM_NONE']:
        z.append(['PSL_SUPPORTED_ACCOUNT_CREATION_METHODS', acm, 'true' if acm == 'PSL_ACM_NONE' else '', 'MULTIPLE_CHOICE', 'Account creation methods'])
    z.append(['PSL_ACM_SPECIFY', '', '', 'MAYBE_REQUIRED', 'Describe the account creation method'])
    z.append(['PSL_ACCOUNT_DELETION_URL', '', '', 'MAYBE_REQUIRED', 'Account deletion link'])
    for d in ['DATA_DELETION_YES', 'DATA_DELETION_NO', 'DATA_DELETION_NO_AUTO_DELETED']:
        z.append(['PSL_SUPPORT_DATA_DELETION_BY_USER', d, 'true' if d == 'DATA_DELETION_NO_AUTO_DELETED' else '', 'SINGLE_CHOICE', 'Can users request data deletion without deleting their account?'])
    z.append(['PSL_DATA_DELETION_URL', '', '', 'MAYBE_REQUIRED', 'Delete data URL'])
    z.append(['PSL_DATA_COLLECTION_COMPLIES_FAMILY_POLICY', '', '', 'OPTIONAL', 'Families policy'])
    z.append(['PSL_INDEPENDENTLY_VALIDATED', '', '', 'OPTIONAL', 'Independent security review'])
    z.append(['PSL_UPI_BADGE_OPT_IN', '', '', 'OPTIONAL', 'Show badge'])
    # Konten von außerhalb der App: Google lässt die Frage für Apps mit eigener Kontoerstellung nicht zu
    # („You cannot answer PSL_HAS_OUTSIDE_APP_ACCOUNTS“, 2026-11-17), also leer
    z.append(['PSL_HAS_OUTSIDE_APP_ACCOUNTS', '', '', 'OPTIONAL', 'Can users log in with accounts created outside the app?'])
    for o in ['PSL_LOGIN_WITH_OUTSIDE_APP_ID', 'PSL_LOGIN_THROUGH_EMPLOYMENT_OR_ENTERPRISE_ACCOUNT', 'PSL_OUTSIDE_APP_ACCOUNT_TYPE_OTHER']:
        z.append(['PSL_OUTSIDE_APP_ACCOUNT_TYPES', o, '', 'MULTIPLE_CHOICE', 'Outside app account types'])
    z.append(['PSL_OUTSIDE_APP_ACCOUNT_TYPE_SPECIFY', '', '', 'MAYBE_REQUIRED', 'Describe how these accounts are created'])
    for gruppe, typen in TYPES:
        for t in typen:
            z.append([gruppe, t, 'true' if t in COLLECTED else '', 'MULTIPLE_CHOICE', t])
    for _, typen in TYPES:
        for t in typen:
            p = f'PSL_DATA_USAGE_RESPONSES:{t}:'
            e = COLLECTED.get(t)
            z.append([p + 'PSL_DATA_USAGE_COLLECTION_AND_SHARING', 'PSL_DATA_USAGE_ONLY_COLLECTED', 'true' if e else '', 'MULTIPLE_CHOICE', 'Collected'])
            z.append([p + 'PSL_DATA_USAGE_COLLECTION_AND_SHARING', 'PSL_DATA_USAGE_ONLY_SHARED', '', 'MULTIPLE_CHOICE', 'Shared'])
            z.append([p + 'PSL_DATA_USAGE_EPHEMERAL', '', ('true' if e[1] else 'false') if e else '', 'MAYBE_REQUIRED', 'Processed ephemerally?'])
            z.append([p + 'DATA_USAGE_USER_CONTROL', 'PSL_DATA_USAGE_USER_CONTROL_OPTIONAL', 'true' if e and not e[0] else '', 'SINGLE_CHOICE', 'Users can choose'])
            z.append([p + 'DATA_USAGE_USER_CONTROL', 'PSL_DATA_USAGE_USER_CONTROL_REQUIRED', 'true' if e and e[0] else '', 'SINGLE_CHOICE', 'Required'])
            for zw in PURPOSES:
                z.append([p + 'DATA_USAGE_COLLECTION_PURPOSE', zw, 'true' if e and zw in e[2] else '', 'MULTIPLE_CHOICE', 'Collection purpose'])
            for zw in PURPOSES:
                z.append([p + 'DATA_USAGE_SHARING_PURPOSE', zw, '', 'MULTIPLE_CHOICE', 'Sharing purpose'])
    return z


if __name__ == '__main__':
    z = rows()
    with open(TARGET, 'w', newline='', encoding='utf-8') as f:
        w = csv.writer(f, lineterminator='\n')
        w.writerow(['Question ID (machine readable)', 'Response ID (machine readable)', 'Response value', 'Answer requirement', 'Human-friendly question label'])
        w.writerows(z)
    print(f'{os.path.relpath(TARGET)}: {len(z)} rows, {len(COLLECTED)} data types collected, none shared')
