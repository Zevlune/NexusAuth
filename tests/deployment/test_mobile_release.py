import plistlib
import tempfile
import unittest
from pathlib import Path

from verify_mobile_release import android, ios


class MobileReleaseChecks(unittest.TestCase):
    def test_ios_only_accepts_the_private_group(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "entitlements.plist"
            app = "ABCDE12345.com.nexusauth.demo.mobile"
            for groups, expected in [([app], True), ([app, "ABCDE12345.shared"], False)]:
                path.write_bytes(plistlib.dumps({"application-identifier": app, "keychain-access-groups": groups}))
                self.assertEqual(ios(path), expected)

    def test_android_requires_exclusion_in_every_backup_and_transfer_rule(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "AndroidManifest.xml").write_text(
                '<manifest xmlns:android="http://schemas.android.com/apk/res/android" '
                'package="com.nexusauth.demo.mobile"><application android:fullBackupContent="@xml/backup" '
                'android:dataExtractionRules="@xml/transfer"/></manifest>', encoding="utf-8")
            xml = root / "res" / "xml"
            xml.mkdir(parents=True)
            exclude = '<exclude domain="sharedpref" path="SecureStore"/>'
            (xml / "backup.xml").write_text(f"<full-backup-content>{exclude}</full-backup-content>", encoding="utf-8")
            for transfer in [exclude, ""]:
                (xml / "transfer.xml").write_text(
                    f"<data-extraction-rules><cloud-backup>{exclude}</cloud-backup>"
                    f"<device-transfer>{transfer}</device-transfer></data-extraction-rules>", encoding="utf-8")
                self.assertEqual(android(root), bool(transfer))
