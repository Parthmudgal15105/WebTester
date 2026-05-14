import unittest
from unittest.mock import MagicMock
from core.utils import is_soft_404
from scanners.exposed_files import validate_file_content

class TestSoft404AndContentValidation(unittest.TestCase):

    def test_is_soft_404_title_match(self):
        res = MagicMock()
        res.status_code = 200
        res.headers = {"Content-Type": "text/html"}
        res.text = "<html><head><title>404 Not Found</title></head><body>Oops</body></html>"
        
        self.assertTrue(is_soft_404(res))

    def test_is_soft_404_baseline_match(self):
        baseline = MagicMock()
        baseline.status_code = 200
        baseline.text = "<html><body>Generic Error Page with 100 bytes of content here...</body></html>"
        
        res = MagicMock()
        res.status_code = 200
        res.headers = {"Content-Type": "text/html"}
        res.text = "<html><body>Generic Error Page with 100 bytes of content here!</body></html>"
        
        self.assertTrue(is_soft_404(res, baseline))

    def test_is_soft_404_body_indicators(self):
        res = MagicMock()
        res.status_code = 200
        res.headers = {"Content-Type": "text/html"}
        res.text = "<html><body>Oops! The page you're looking for doesn't exist. Return home.</body></html>"
        
        self.assertTrue(is_soft_404(res))

    def test_not_soft_404_valid_json(self):
        res = MagicMock()
        res.status_code = 200
        res.headers = {"Content-Type": "application/json"}
        res.text = '{"name": "test-app", "version": "1.0.0"}'
        
        self.assertFalse(is_soft_404(res))

    def test_validate_file_content_env(self):
        valid_env = "DB_HOST=localhost\nDATABASE_URL=postgres://user:pass@localhost:5432/db"
        invalid_env = "<html><body>Not Found</body></html>"
        
        self.assertTrue(validate_file_content("/.env", valid_env))
        self.assertFalse(validate_file_content("/.env", invalid_env))

    def test_validate_file_content_git_config(self):
        valid_git = "[core]\n\trepositoryformatversion = 0\n\tfilemode = true\n\tlogallrefupdates = true"
        invalid_git = "Not a git config"
        
        self.assertTrue(validate_file_content("/.git/config", valid_git))
        self.assertFalse(validate_file_content("/.git/config", invalid_git))

    def test_validate_file_content_package_json(self):
        valid_pkg = '{"name": "my-app", "version": "1.0.0", "scripts": {"start": "node index.js"}, "dependencies": {"express": "^4.17.1"}}'
        invalid_pkg = '<html><body>Not a JSON</body></html>'
        
        self.assertTrue(validate_file_content("/package.json", valid_pkg))
        self.assertFalse(validate_file_content("/package.json", invalid_pkg))


if __name__ == '__main__':
    unittest.main()
