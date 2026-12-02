"""The scanner page must offer manual input even when the camera never starts (issue #38)."""
import ast
import os
import unittest

from test_sip_forwarding import REPO


def scanner_html() -> str:
    with open(os.path.join(REPO, "custom_components", "siedle", "__init__.py")) as handle:
        tree = ast.parse(handle.read())
    for node in tree.body:
        if isinstance(node, ast.Assign) and node.targets[0].id == "QR_SCANNER_HTML":
            return node.value.value
    raise AssertionError("QR_SCANNER_HTML not found")


class QrScannerPageTest(unittest.TestCase):
    def setUp(self):
        self.html = scanner_html()

    def test_manual_tab_is_visible_before_the_camera_answers(self):
        # While Chrome waits for the camera permission, no callback runs
        self.assertIn('<div class="tab-bar" id="tab-bar" style="display: flex;">', self.html)

    def test_missing_scanner_library_leads_to_manual_input(self):
        guard = self.html.index("typeof Html5Qrcode === 'undefined'")
        self.assertLess(guard, self.html.index("new Html5Qrcode("))
        self.assertIn("switchTab('manual')", self.html[guard:self.html.index("new Html5Qrcode(")])


if __name__ == "__main__":
    unittest.main()
