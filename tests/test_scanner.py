import unittest
from sentinel.scanner import normalize_target, TargetError

class ScannerValidationTests(unittest.TestCase):
    def test_rejects_localhost(self):
        with self.assertRaises(TargetError): normalize_target("localhost")
    def test_rejects_path(self):
        with self.assertRaises(TargetError): normalize_target("https://example.com/admin")
    def test_rejects_private_resolution(self):
        import sentinel.scanner as scanner
        old=scanner.socket.getaddrinfo
        scanner.socket.getaddrinfo=lambda *a,**k: [(None,None,None,None,("127.0.0.1",443))]
        try:
            with self.assertRaises(TargetError): normalize_target("https://example.com")
        finally: scanner.socket.getaddrinfo=old
    def test_rejects_invalid_dns_label(self):
        with self.assertRaises(TargetError): normalize_target("https://bad_host.example.com")
    def test_rejects_credentials(self):
        with self.assertRaises(TargetError): normalize_target("https://u:p@example.com")

if __name__=="__main__": unittest.main()
