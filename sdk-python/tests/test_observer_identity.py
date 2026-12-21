import unittest
from crawlcheck import observer_identity, WITNESS_TOKEN_ISSUER

class ObserverIdentity(unittest.TestCase):
    def test_reads_new_then_deprecated_name(self):
        self.assertIs(observer_identity({"signature": True, "github_identity": True}), True)
        self.assertIs(observer_identity({"github_identity": True, "observer_identity": True}), True)
        self.assertIs(observer_identity({"observer_identity": False, "directory_key": True}), False)
        self.assertIs(observer_identity({"github_identity": False, "observer_identity": True}), True)
        self.assertIsNone(observer_identity({}))
        self.assertIsNone(observer_identity(None))
        self.assertEqual(WITNESS_TOKEN_ISSUER, "https://token.actions.githubusercontent.com")

if __name__ == "__main__":
    unittest.main()
