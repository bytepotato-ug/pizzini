#!/usr/bin/env python3
"""Prüft die fertige Release-APK auf Aufrufe, die es auf minSdk noch nicht gibt.

Übernommen aus unfog/android/tools/api-min-pruefung.py (2026-12-12); je App angepasst ist nur EIGENER_CODE.

Anlass: Unfog 1.1.0 rief in `core` `ByteArrayOutputStream.toString(Charset)` auf (erst ab API 33). `core` ist ein
reines JVM-Modul (JDK 21), dort prüft Android Lint nichts; auf Android 12 stürzte die App beim Einschalten der
Ablagen anderer ab und danach bei jedem Start.

Vorgehen: Den Dex-Code der APK mit `dexdump` lesen (nach R8/D8, also nach deren Rückportierungen), jede Referenz auf
Methoden, Felder und Klassen aus `java.*`, `javax.*`, `android.*` und `kotlin`-fremden Plattformpaketen gegen
`api-versions.xml` der neuesten Plattform halten (Vererbung über `extends`/`implements` aufgelöst). Gemeldet werden nur
Aufrufe aus eigenem Code (EIGENER_CODE), zurückübersetzt über `mapping.txt`. Fremdbibliotheken (AndroidX,
Play-Dienste) prüfen ihre API-Stufe selbst.

Eine Stelle, die bewusst hinter `Build.VERSION.SDK_INT` liegt, kommt mit Begründung in `tools/api-min-ausnahmen.txt`
(Zeile: `<Klasse>.<methode> -> <Ziel> # Grund`).

Aufruf: python3 tools/api-min-pruefung.py [--apk PFAD] [--mapping PFAD] [--min N]
Ausgang 0: nichts gefunden. Ausgang 1: Fundstellen. Ausgang 2: Werkzeug oder Eingabe fehlt.
Selbsttest: python3 tools/api-min-pruefung.py --selbsttest
"""
import argparse
import glob
import os
import re
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET
import zipfile

HIER = os.path.dirname(os.path.abspath(__file__))
ANDROID = os.path.dirname(HIER)
# Paketpräfixe des eigenen Codes dieser App (je App anpassen).
EIGENER_CODE = ("app.pizzini.",)
PLATTFORM_PAKETE = ("java/", "javax/", "android/", "dalvik/", "org/json/", "org/xml/", "org/w3c/")


def sdk_wurzel():
    # Nur vorhandene Verzeichnisse: Upload-Skripte setzen ANDROID_HOME teils auf einen Standardpfad, den es nicht auf
    # jedem Mac gibt (MacBook M5 Max: SDK unter /opt/homebrew/share/android-commandlinetools).
    for k in ("ANDROID_HOME", "ANDROID_SDK_ROOT"):
        if os.environ.get(k) and os.path.isdir(os.environ[k]):
            return os.environ[k]
    lp = os.path.join(ANDROID, "local.properties")
    if os.path.exists(lp):
        for z in open(lp):
            if z.startswith("sdk.dir=") and os.path.isdir(z.split("=", 1)[1].strip()):
                return z.split("=", 1)[1].strip()
    for p in ("/opt/homebrew/share/android-commandlinetools", os.path.expanduser("~/Library/Android/sdk")):
        if os.path.isdir(p):
            return p
    return None


def neueste(pfadmuster):
    treffer = sorted(glob.glob(pfadmuster), key=lambda p: [int(x) for x in re.findall(r"\d+", p)])
    return treffer[-1] if treffer else None


def stufe(text):
    """`since` kann seit API 37 auch `37.0` heißen."""
    return int(float(text))


class Api:
    """api-versions.xml: Klasse -> (since, Eltern, {member: since})."""

    def __init__(self, pfad):
        self.k = {}
        for c in ET.parse(pfad).getroot().iter("class"):
            name = c.get("name")
            since = stufe(c.get("since", "1"))
            eltern = [e.get("name") for e in c if e.tag in ("extends", "implements")]
            mitglieder = {}
            for m in c:
                if m.tag in ("method", "field"):
                    mitglieder[m.get("name")] = stufe(m.get("since", str(since)))
            self.k[name] = (since, eltern, mitglieder)

    def klasse(self, name):
        e = self.k.get(name)
        return e[0] if e else None

    def mitglied(self, name, sig, gesehen=None):
        """Kleinste API-Stufe, ab der `sig` auf `name` (oder geerbt) existiert; None, wenn nirgends. Achtung: Methoden
        aus nicht öffentlichen Oberklassen (z. B. `AbstractStringBuilder.setLength`) fehlen in der Liste; solche
        Fälle prüft ein Mensch und trägt sie in die Ausnahmen ein."""
        return self._mitglied(name, sig, gesehen)

    def _mitglied(self, name, sig, gesehen=None):
        gesehen = gesehen or set()
        if name in gesehen or name not in self.k:
            return None
        gesehen.add(name)
        since, eltern, mitglieder = self.k[name]
        beste = None
        if sig in mitglieder:
            beste = max(mitglieder[sig], since)
        for e in eltern:
            s = self._mitglied(e, sig, gesehen)
            if s is not None:
                s = max(s, since)
                beste = s if beste is None else min(beste, s)
        return beste


class Mapping:
    """R8-mapping.txt: verschleierte Klasse -> Originalname, und je verschleierter Methode die Originalmethoden, aus
    denen sie stammt. R8 verschiebt Methoden in fremde Klassen (Unfog 1.1.0: `DropNet.readLimited` landete in der
    Klasse, die `kotlin.jvm.internal.Intrinsics` heißt); die Methodenzeilen nennen dann den vollen Herkunftsnamen."""

    METHODE = re.compile(r"^\s+(?:\d+:\d+:)?\S+ ([\w$.<>]+)\(.*?\)(?::\d+(?::\d+)?)? -> (\S+)$")

    def __init__(self, pfad):
        self.k, self.m = {}, {}
        if pfad and os.path.exists(pfad):
            klasse_orig, klasse_obf = None, None
            for z in open(pfad, encoding="utf-8"):
                if z.startswith("#"):
                    continue
                m = re.match(r"^(\S+) -> (\S+):$", z)
                if m:
                    klasse_orig, klasse_obf = m.group(1), m.group(2)
                    self.k[klasse_obf] = klasse_orig
                    continue
                m = self.METHODE.match(z)
                if m and klasse_obf:
                    name = m.group(1)
                    herkunft = name if "." in name.replace("$", "") and "." in name else f"{klasse_orig}.{name}"
                    self.m.setdefault((klasse_obf, m.group(2)), []).append(herkunft)

    def original(self, dexname):
        k = dexname[1:-1].replace("/", ".") if dexname.startswith("L") else dexname
        return self.k.get(k, k)

    def methode(self, dexklasse, name, eigen=EIGENER_CODE):
        """Eigene Herkunft der Methode (erste Methode aus EIGENER_CODE), sonst Klasse.Methode nach Zuordnung."""
        k = dexklasse[1:-1].replace("/", ".")
        quellen = self.m.get((k, name), [])
        for q in quellen:
            if q.startswith(eigen):
                return q
        return f"{self.original(dexklasse)}.{name}"


REF = re.compile(r"(invoke-\S+|[is]get\S*|[is]put\S*|new-instance|const-class|check-cast|instance-of)\s.*?"
                 r"(L[^;\s]+;)(?:\.([^:\s]+):(\S+))?")
KOPF = re.compile(r"^\s+#\d+\s+:\s+\(in (L[^;]+;)\)")
NAME = re.compile(r"^\s+name\s+:\s+'([^']*)'")
TYP = re.compile(r"^\s+type\s+:\s+'([^']*)'")


def referenzen(dexdump_text):
    """(Klasse, Methode, Zielklasse, Mitglied-Name oder None, Mitglied-Signatur oder None) für jede Referenz."""
    aktuell, methode = None, None
    for z in dexdump_text.splitlines():
        m = KOPF.match(z)
        if m:
            aktuell, methode = m.group(1), None
            continue
        m = NAME.match(z)
        if m and aktuell:
            methode = m.group(1)
            continue
        m = TYP.match(z)
        if m and aktuell and methode and "(" not in methode:
            methode = methode + m.group(1)
            continue
        if "|" not in z or aktuell is None:
            continue
        m = REF.search(z.split("|", 1)[1])
        if not m:
            continue
        ziel = m.group(2)[1:-1]
        name = m.group(3)
        sig = None
        if name:
            sig = name + m.group(4) if m.group(4).startswith("(") else name
        yield aktuell, methode, ziel, name, sig


def ist_auslagerung(orig):
    """R8 lagert Aufrufe über minSdk in synthetische Klassen aus (`$$ExternalSyntheticApiModelOutline…`)."""
    return "$$ExternalSynthetic" in orig


def pruefe(dex_texte, api, mapping, min_sdk, ausnahmen, eigen=EIGENER_CODE):
    """Direkte Plattform-Aufrufe aus eigenem Code und solche, die R8 in Hilfsklassen ausgelagert hat."""
    eigene, ausgelagert = [], {}
    for text in dex_texte:
        for klasse, methode, ziel, name, sig in referenzen(text):
            orig = mapping.original(klasse)
            if ist_auslagerung(orig):
                if ziel.startswith(PLATTFORM_PAKETE):
                    ausgelagert.setdefault((klasse[1:-1], methode), []).append((ziel, sig))
                continue
            mname = methode.split("(", 1)[0] if methode else ""
            herkunft = mapping.methode(klasse, mname, eigen)
            if herkunft.startswith(eigen):
                eigene.append((herkunft, ziel, sig))
    funde = {}
    for herkunft, ziel, sig in eigene:
        if ziel.startswith(PLATTFORM_PAKETE):
            ziele = [(ziel, sig, "")]
        elif (ziel, sig) in ausgelagert:
            ziele = [(z, s, ", von R8 ausgelagert") for z, s in ausgelagert[(ziel, sig)]]
        else:
            continue
        for z, s, hinweis in ziele:
            if s is None:
                stufe = api.klasse(z)
                was = z.replace("/", ".")
            else:
                stufe = api.mitglied(z, s)
                was = f"{z.replace('/', '.')}.{s}"
            if stufe is None:
                grund = "nicht in der Android-API-Liste"
            elif stufe > min_sdk:
                grund = f"erst ab API {stufe}"
            else:
                continue
            schluessel = f"{herkunft} -> {was}"
            if any(schluessel.startswith(x) for x in ausnahmen):
                continue
            funde.setdefault(schluessel, grund + hinweis)
    return funde


def lies_ausnahmen():
    p = os.path.join(HIER, "api-min-ausnahmen.txt")
    if not os.path.exists(p):
        return []
    return [z.split("#", 1)[0].strip() for z in open(p, encoding="utf-8") if z.split("#", 1)[0].strip()]


def min_sdk_aus_build():
    for n in ("build.gradle.kts", "build.gradle"):
        p = os.path.join(ANDROID, "app", n)
        if os.path.exists(p):
            m = re.search(r"minSdk(?:Version)?\s*=?\s*(\d+)", open(p, encoding="utf-8").read())
            return int(m.group(1)) if m else None
    return None


def selbsttest(api_pfad):
    api = Api(api_pfad)
    assert api.mitglied("java/io/ByteArrayOutputStream", "toString(Ljava/nio/charset/Charset;)Ljava/lang/String;") == 33
    assert api.mitglied("java/io/ByteArrayOutputStream", "toByteArray()[B") == 1
    assert api.mitglied("java/io/ByteArrayOutputStream", "hashCode()I") == 1, "geerbt von Object"
    assert api.mitglied("java/io/ByteArrayOutputStream", "gibtsnicht()V") is None
    dex = ("  #3              : (in Lcom/bytepotato/unfog/core/drops/DropNet;)\n"
           "      name          : 'readLimited'\n"
           "000010: 6e20 1234 0100                         |0003: invoke-virtual {v1, v0}, "
           "Ljava/io/ByteArrayOutputStream;.toString:(Ljava/nio/charset/Charset;)Ljava/lang/String; // method@1234\n"
           "000016: 6e10 1235 0100                         |0006: invoke-virtual {v1}, "
           "Ljava/io/ByteArrayOutputStream;.toByteArray:()[B // method@1235\n"
           "  #4              : (in Landroidx/core/Foo;)\n"
           "      name          : 'bar'\n"
           "000020: 6e20 1234 0100                         |0003: invoke-virtual {v1, v0}, "
           "Ljava/io/ByteArrayOutputStream;.toString:(Ljava/nio/charset/Charset;)Ljava/lang/String; // method@1234\n")
    # R8-Auslagerung: eigener Code ruft l2.l, l2 (laut Zuordnung ...$$ExternalSyntheticApiModelOutline2) ruft die API
    aus = ("  #1              : (in Ll2;)\n"
           "      name          : 'l'\n"
           "      type          : '(Ljava/io/ByteArrayOutputStream;Ljava/nio/charset/Charset;)Ljava/lang/String;'\n"
           "000030: 6e20 1a3a 1000                         |0000: invoke-virtual {v0, v1}, "
           "Ljava/io/ByteArrayOutputStream;.toString:(Ljava/nio/charset/Charset;)Ljava/lang/String; // method@3a1a\n"
           "  #2              : (in Lt92;)\n"
           "      name          : 'P'\n"
           "000040: 7120 1b3a 1000                         |0004: invoke-static {v0, v1}, "
           "Ll2;.l:(Ljava/io/ByteArrayOutputStream;Ljava/nio/charset/Charset;)Ljava/lang/String; // method@3a1b\n")
    mp = Mapping(None)
    mp.k = {"l2": "androidx.core.Foo$$ExternalSyntheticApiModelOutline2", "t92": "kotlin.jvm.internal.Intrinsics"}
    mp.m = {("t92", "P"): ["com.bytepotato.unfog.core.drops.DropNet.readLimited"]}
    bp = ("com.bytepotato.",)
    f2 = pruefe([aus], api, mp, 26, [], bp)
    assert len(f2) == 1 and "DropNet.readLimited" in next(iter(f2)) and "ausgelagert" in next(iter(f2.values())), f2
    mp.m = {("t92", "P"): ["kotlin.jvm.internal.Intrinsics.checkNotNull"]}
    assert pruefe([aus], api, mp, 26, [], bp) == {}, "Fremdcode, der die Auslagerung nutzt, zählt nicht"
    f = pruefe([dex], api, Mapping(None), 26, [], bp)
    assert len(f) == 1 and "DropNet.readLimited" in next(iter(f)) and "API 33" in next(iter(f.values())), f
    assert pruefe([dex], api, Mapping(None), 33, [], bp) == {}
    assert pruefe([dex], api, Mapping(None), 26, ["com.bytepotato.unfog.core.drops.DropNet.readLimited"], bp) == {}
    assert pruefe([dex], api, Mapping(None), 26, [], ("com.example.",)) == {}, "fremdes Präfix zählt nicht als eigen"
    assert not EIGENER_CODE[0].startswith("@@"), "EIGENER_CODE nicht eingestellt"
    print("Selbsttest ok")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--apk", default=os.path.join(ANDROID, "app/build/outputs/apk/play/release/app-play-release.apk"))
    ap.add_argument("--mapping", default=os.path.join(ANDROID, "app/build/outputs/mapping/playRelease/mapping.txt"))
    ap.add_argument("--min", type=int, default=None)
    ap.add_argument("--selbsttest", action="store_true")
    a = ap.parse_args()

    sdk = sdk_wurzel()
    api_pfad = neueste(os.path.join(sdk or "", "platforms", "android-*", "data", "api-versions.xml"))
    dexdump = neueste(os.path.join(sdk or "", "build-tools", "*", "dexdump"))
    if not api_pfad or not dexdump:
        print("FEHLER: Android-SDK mit platforms/*/data/api-versions.xml und build-tools/*/dexdump nicht gefunden")
        return 2
    if a.selbsttest:
        selbsttest(api_pfad)
        return 0
    min_sdk = a.min or min_sdk_aus_build()
    if not min_sdk or not os.path.exists(a.apk):
        print(f"FEHLER: minSdk ({min_sdk}) oder APK ({a.apk}) fehlt; erst ./gradlew :app:assembleRelease")
        return 2
    if not os.path.exists(a.mapping):
        print(f"FEHLER: mapping.txt fehlt ({a.mapping}); ohne sie lässt sich eigener Code nicht erkennen")
        return 2
    api = Api(api_pfad)
    texte = []
    with tempfile.TemporaryDirectory() as tmp, zipfile.ZipFile(a.apk) as z:
        # APK: classes*.dex im Wurzelverzeichnis; App-Bundle (.aab): base/dex/classes*.dex
        dexe = sorted(n for n in z.namelist() if re.fullmatch(r"(base/dex/)?classes\d*\.dex", n))
        for n in dexe:
            p = z.extract(n, tmp)
            texte.append(subprocess.run([dexdump, "-d", p], capture_output=True, check=True).stdout.decode("utf-8", "replace"))
    mapping = Mapping(a.mapping)
    eigene = sum(1 for t in texte for k, _m, z, *_ in referenzen(t)
                 if z.startswith(PLATTFORM_PAKETE) and mapping.original(k).startswith(EIGENER_CODE))
    if eigene == 0:
        print("FEHLER: keine einzige Plattform-Referenz aus eigenem Code gefunden; Prüfer liest die APK falsch")
        return 2
    funde = pruefe(texte, api, mapping, min_sdk, lies_ausnahmen())
    print(f"{len(dexe)} Dex-Dateien, {eigene} Plattform-Referenzen aus eigenem Code, minSdk {min_sdk}, "
          f"API-Liste {os.path.basename(os.path.dirname(os.path.dirname(api_pfad)))}")
    for k in sorted(funde):
        print(f"  FUND  {k}  ({funde[k]})")
    print("ok" if not funde else f"{len(funde)} Fundstellen")
    return 1 if funde else 0


if __name__ == "__main__":
    sys.exit(main())
