"""Unit tests for fetch_line_apk.py."""
from __future__ import annotations

import shutil
import sys
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch

SCRIPTS_DIR = Path(__file__).resolve().parent
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import fetch_line_apk


class FetchLineApkTest(unittest.TestCase):
    def test_parse_version_key_ordering(self) -> None:
        versions = ["26.9.0", "26.18.2", "26.19.1", "26.19.2"]
        ordered = sorted(versions, key=fetch_line_apk.parse_version_key, reverse=True)
        self.assertEqual(ordered, ["26.19.2", "26.19.1", "26.18.2", "26.9.0"])

    def test_list_versions_and_resolve_latest_ignore_upload_order(self) -> None:
        landing_html = """
        <a href="/apk/line-corporation/line/line-calls-messages-26-18-2-release/">26.18.2</a>
        <a href="/apk/line-corporation/line/line-calls-messages-26-19-2-release/">26.19.2</a>
        <a href="/apk/line-corporation/line/line-calls-messages-26-19-1-release/">26.19.1</a>
        """
        version_html = """
        <div class="table-row">
            <a href="/apk/line-corporation/line/line-calls-messages-26-19-2-release/line-calls-messages-26-19-2-android-apk-download/">dl</a>
            <span>arm64-v8a</span>
        </div></div>
        """
        variant_html = (
            '<a href="/apk/line-corporation/line/line-calls-messages-26-19-2-release/'
            'line-calls-messages-26-19-2-android-apk-download/download/?key=' + "a" * 40 + '">'
            "Download APK Bundle</a>"
        )
        key_html = (
            '<a href="/wp-content/themes/APKMirror/download.php?id=123&amp;key='
            + "b" * 40
            + '">click here</a>'
        )
        pages = {
            fetch_line_apk.APP_LANDING: landing_html,
            fetch_line_apk.HOST
            + "/apk/line-corporation/line/line-calls-messages-26-19-2-release/": version_html,
            fetch_line_apk.HOST
            + "/apk/line-corporation/line/line-calls-messages-26-19-2-release/"
            "line-calls-messages-26-19-2-android-apk-download/": variant_html,
            fetch_line_apk.HOST
            + "/apk/line-corporation/line/line-calls-messages-26-19-2-release/"
            "line-calls-messages-26-19-2-android-apk-download/download/?key="
            + "a" * 40: key_html,
        }

        with patch.object(fetch_line_apk, "fetch_text", side_effect=lambda _op, u: pages[u]):
            versions = fetch_line_apk.list_versions(None)
            self.assertEqual([v for v, _ in versions], ["26.19.2", "26.19.1", "26.18.2"])
            ver, direct = fetch_line_apk.resolve(None, "latest", "arm64-v8a")
            self.assertEqual(ver, "26.19.2")
            self.assertEqual(
                direct,
                fetch_line_apk.HOST
                + "/wp-content/themes/APKMirror/download.php?id=123&key="
                + "b" * 40,
            )

    def test_main_extracts_when_out_is_outside_repo_root(self) -> None:
        out_dir = Path.home() / ".local/state/linejs-fetch-test"
        shutil.rmtree(out_dir, ignore_errors=True)
        try:
            def fake_stream(_op, _url: str, apkm_path: Path) -> int:
                apkm_path.parent.mkdir(parents=True, exist_ok=True)
                with zipfile.ZipFile(apkm_path, "w") as zf:
                    zf.writestr("base.apk", b"apk-bytes")
                return apkm_path.stat().st_size

            with (
                patch.object(
                    fetch_line_apk,
                    "resolve",
                    return_value=("26.19.2", "https://example.invalid/dl"),
                ),
                patch.object(fetch_line_apk, "stream_to_file", side_effect=fake_stream),
                patch.object(
                    sys,
                    "argv",
                    ["fetch_line_apk.py", "--out", str(out_dir)],
                ),
            ):
                fetch_line_apk.main()

            self.assertTrue((out_dir / "base.apk").is_file())
        finally:
            shutil.rmtree(out_dir, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
