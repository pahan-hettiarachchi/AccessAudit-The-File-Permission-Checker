import json
import unittest
from pathlib import Path
from scanner import assess, csv_report


class AuditTests(unittest.TestCase):
    def test_broad_write(self):
        r = {'sid': 'S-1-1-0', 'allow': True, 'mask': 2}
        self.assertEqual(assess('file', [r])['Risk'], 'High')

    def test_broad_read(self):
        r = {'sid': 'S-1-5-11', 'allow': True, 'mask': 1}
        self.assertEqual(assess('file', [r])['Risk'], 'Medium')

    def test_deny_ignored(self):
        r = {'sid': 'S-1-1-0', 'allow': False, 'mask': 2}
        self.assertEqual(assess('file', [r])['Risk'], 'No flag')

    def test_inherit_only(self):
        r = {'sid': 'S-1-1-0', 'allow': True, 'mask': 2, 'inherit_only': True}
        self.assertEqual(assess('dir', [r])['Risk'], 'No flag')

    def test_demo(self):
        data = json.loads(Path(__file__).with_name('demo.json').read_text(encoding='utf-8'))
        risks = [assess(x['name'], x['rules'])['Risk'] for x in data]
        self.assertEqual(risks, ['High', 'Medium', 'No flag', 'Review'])

    def test_csv_formula(self):
        row = assess('=1+1', [])
        self.assertIn("'=1+1", csv_report([row]))


if __name__ == '__main__':
    unittest.main()