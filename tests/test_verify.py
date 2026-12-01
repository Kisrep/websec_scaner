import types
import unittest

from scanner.verify import is_local, new_token, verify_ownership, verify_url


class FakeSession:
    def __init__(self, status, text):
        self.status, self.text, self.requested = status, text, None

    def get(self, url, **kwargs):
        self.requested = url
        return types.SimpleNamespace(status_code=self.status, text=self.text)


class VerifyTests(unittest.TestCase):
    def test_local_hosts_need_no_proof(self):
        self.assertTrue(is_local("http://localhost:8080"))
        self.assertTrue(is_local("http://127.0.0.1:3000/x"))
        self.assertFalse(is_local("https://example.com"))
        self.assertTrue(verify_ownership("http://localhost:8080", None))

    def test_remote_site_without_token_is_rejected(self):
        self.assertFalse(verify_ownership("https://example.com", None))

    def test_remote_site_with_correct_file(self):
        token = new_token()
        session = FakeSession(200, f"{token}\n")
        self.assertTrue(verify_ownership("https://example.com/page", token, session=session))
        self.assertEqual(session.requested, verify_url("https://example.com/page"))
        self.assertEqual(session.requested, "https://example.com/.well-known/websec-verify.txt")

    def test_remote_site_with_wrong_content(self):
        self.assertFalse(verify_ownership("https://example.com", new_token(),
                                          session=FakeSession(200, "something else")))
        self.assertFalse(verify_ownership("https://example.com", new_token(),
                                          session=FakeSession(404, "")))

    def test_tokens_are_unique(self):
        self.assertNotEqual(new_token(), new_token())


if __name__ == "__main__":
    unittest.main()
