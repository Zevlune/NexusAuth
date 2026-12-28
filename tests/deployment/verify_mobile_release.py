"""Check decoded native release metadata offline. Never read a session or print identifiers."""

import argparse
import plistlib
import re
import xml.etree.ElementTree as ET
from pathlib import Path


APP_ID = "com.nexusauth.demo.mobile"
ANDROID = "{http://schemas.android.com/apk/res/android}"


def ios(entitlements: Path) -> bool:
    values = plistlib.loads(entitlements.read_bytes())
    identifier = values.get("application-identifier", "")
    return (
        re.fullmatch(r"[A-Z0-9]{10}\." + re.escape(APP_ID), identifier) is not None
        and values.get("keychain-access-groups", [identifier]) == [identifier]
        and values.get("get-task-allow", False) is False
    )


def android(decoded: Path) -> bool:
    manifest = ET.parse(decoded / "AndroidManifest.xml").getroot()
    app = manifest.find("application")
    if manifest.get("package") != APP_ID or app is None or app.get(ANDROID + "debuggable", "false") != "false":
        return False

    for attribute, root, sections in (
        ("fullBackupContent", "full-backup-content", ["."]),
        ("dataExtractionRules", "data-extraction-rules", ["cloud-backup", "device-transfer"]),
    ):
        name = re.fullmatch(r"@xml/([a-z0-9_]+)", app.get(ANDROID + attribute, ""))
        if not name:
            return False
        filename = name[1] + ".xml"
        if not (decoded / "res" / "xml" / filename).is_file():
            return False
        for path in (decoded / "res").glob(f"xml*/{filename}"):
            rules = ET.parse(path).getroot()
            if rules.tag != root or any(
                rules.find(f"{section}/exclude[@domain='sharedpref'][@path='SecureStore']") is None
                for section in sections
            ):
                return False
    return True


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("platform", choices=["ios", "android"])
    parser.add_argument("path", type=Path)
    args = parser.parse_args()
    try:
        passed = (ios if args.platform == "ios" else android)(args.path)
    except (OSError, ValueError, TypeError, AttributeError, ET.ParseError, plistlib.InvalidFileException):
        passed = False
    print(str(passed).lower())
    raise SystemExit(0 if passed else 1)
