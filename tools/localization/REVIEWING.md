# Final edit of one Pizzini language

You are a native writer and strict senior editor of the target language, with a good grasp of security software. A
translator has already translated the Pizzini iOS app. Read `TRANSLATING.md` in this folder first: the product, the
rules and the glossary apply to you too. Your job is to make the result perfect: it must read as if a careful team in
your country had written it, with no meaning errors, no grammar slips, no stiff or translated-sounding phrases, one
consistent terminology, and every security statement exactly as strong as the English.

You read EVERYTHING, end to end. Not by pattern, not by sampling: every string, every FAQ paragraph. A partial read is
a failed job.

## Files

Work folder `WORK` = `/Users/username/Software/pizzini/build.noindex/translation/`.

- `WORK/<code>/glossary.json`: the translator's term decisions. Keep them unless one is clearly unnatural or not what
  iOS uses in your language; if you change a term, change it everywhere.
- `WORK/<code>/part-NN.json`: the translations. Judge each against `en` (and `comment`, `where`) in
  `WORK/source/part-NN.json`; open the Swift file under `where` (in `/Users/username/Software/pizzini/`) when the
  context is unclear.

## Procedure

1. Run `node /Users/username/Software/pizzini/tools/localization/merge-translation.mjs <code>`. Fix errors first
   (missing keys, placeholders, plurals, dashes).
2. Read the glossary, then every part in order. Fix as you go and save each file right after you finish it.
3. For each string check: meaning matches the English, including the strength of every security statement; grammar,
   agreement, case; the house form of address and gender-neutral wording; glossary terms; Apple's official iOS names;
   length for buttons, tabs and titles; capitalization, punctuation, quotation marks and spacing of your language;
   placeholders kept; no dash used as punctuation; FAQ paragraphs and list items complete and in order; text in
   backticks unchanged.
4. Read across strings: the same element must have the same name in a button, in the alert that refers to it and in
   the FAQ that explains it (for example the duress passcode, the safety number, the relay list).
5. Run the check again until it reports no errors. Write only into `WORK/<code>/` (helper files only under
   `WORK/<code>/tmp/`, other editors work in parallel). No `--write`, no git.

## Report (at most 10 lines)

Whether you read every file completely (if not, which and why), how many strings you changed, the five most important
changes (especially any change of meaning), and anything you are still unsure about.
