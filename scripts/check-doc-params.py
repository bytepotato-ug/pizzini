#!/usr/bin/env python3
"""Check that the Argon2id parameter sets named in the documents match the code.

There are two sets: the database key and the passcodes (64 MiB, 3 passes, 1 lane) and new
backup files (128 MiB, 4 passes, 1 lane). A backup reader accepts at most 256 MiB.
Exit status 1 when the code or a document disagrees.

    python3 scripts/check-doc-params.py
"""
import os
import re
import subprocess
import sys

ROOT = subprocess.run(['git', 'rev-parse', '--show-toplevel'], capture_output=True, text=True,
                      cwd=os.path.dirname(os.path.abspath(__file__))).stdout.strip()


def read(path):
    with open(os.path.join(ROOT, path), encoding='utf-8') as f:
        return f.read()


def squash(text):
    return re.sub(r'\s+', ' ', text)


failures = []


def need(ok, message):
    if not ok:
        failures.append(message)


rust = read('client-core/src/backup/file.rs')
need(re.search(r'PRODUCTION_PARAMS: Argon2Params = Argon2Params \{ memory_kib: 128 \* 1024, iterations: 4, parallelism: 1 \}', rust),
     'client-core/src/backup/file.rs: PRODUCTION_PARAMS is not 128 MiB, 4, 1')
need(re.search(r'MINIMUM_PARAMS: Argon2Params = Argon2Params \{ memory_kib: 64 \* 1024, iterations: 3, parallelism: 1 \}', rust),
     'client-core/src/backup/file.rs: MINIMUM_PARAMS is not 64 MiB, 3, 1')
need(re.search(r'MAXIMUM_MEMORY_KIB: u32 = 256 \* 1024', rust), 'client-core/src/backup/file.rs: MAXIMUM_MEMORY_KIB is not 256 MiB')

swift_backup = read('pizzini/pizzini/Backup/BackupFile.swift')
need(re.search(r'productionParams = Argon2id\.Params\(memoryKiB: 128 \* 1024, timeIterations: 4, parallelism: 1\)', swift_backup),
     'BackupFile.swift: productionParams is not 128 MiB, 4, 1')

swift_core = squash(read('swift/Sources/PizziniCryptoCore/PizziniCryptoCore.swift'))
need(re.search(r'public static let production = Params\( memoryKiB: 64 \* 1024, timeIterations: 3, parallelism: 1,? \)', swift_core),
     'PizziniCryptoCore.swift: Argon2id.Params.production is not 64 MiB, 3, 1')

for doc in ('README.md', 'docs/SECURITY-MODEL.md', 'docs/DEVICES-AND-BACKUP.md'):
    text = squash(read(doc))
    need('128 MiB, 4 passes' in text, f'{doc}: does not state the backup set (128 MiB, 4 passes)')
    need(re.search(r'64 MiB, 3( passes)?', text) is not None, f'{doc}: does not state the database set (64 MiB, 3 passes)')

for f in failures:
    print('FAIL', f)
print('Argon2id parameter sets: %s' % ('consistent' if not failures else f'{len(failures)} problem(s)'))
sys.exit(1 if failures else 0)
