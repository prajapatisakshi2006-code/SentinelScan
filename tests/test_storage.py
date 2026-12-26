import json, tempfile, unittest
from pathlib import Path
from unittest.mock import patch
from sentinel import storage

class StorageTests(unittest.TestCase):
    def test_save_and_read(self):
        with tempfile.TemporaryDirectory() as folder, patch.dict("os.environ",{"SENTINEL_DB_PATH":str(Path(folder)/"test.db")}):
            payload={"target":"example.com","scanned_at":"2026-01-01T00:00:00Z","score":90,"grade":"A","findings":[],"checks":{}}
            scan_id=storage.save(payload); row=storage.get(scan_id)
            self.assertEqual(row["source"],"live")
            self.assertEqual(json.loads(row["payload"])["score"],90)

if __name__=="__main__": unittest.main()
