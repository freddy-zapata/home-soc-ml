"""Offline export regression tests: python ml/tests/test_export_duplicates.py."""
import copy
import importlib.util
import json
import hashlib
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch

import pandas as pd


ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("export_under_test", ROOT / "ml/export/export_wazuh.py")
EXP = importlib.util.module_from_spec(spec)
spec.loader.exec_module(EXP)


def source():
    return {
        "id": "123.456", "timestamp": "2026-01-01T12:01:01Z",
        "manager": {"name": "test-manager"},
        "agent": {"id": "001", "name": "test-host"},
        "location": "EventChannel", "full_log": "original event A",
        "data": {"win": {
            "system": {"eventID": "1", "eventRecordID": "101",
                       "systemTime": "2026-01-01T12:01:00Z",
                       "channel": "Microsoft-Windows-Sysmon/Operational"},
            "eventdata": {"image": "cmd.exe", "processGuid": "test-process-A",
                          "commandLine": "cmd.exe /c echo A"}}},
    }


def hit(s, doc_id, index="test-archives"):
    return {"_index": index, "_id": doc_id, "_source": copy.deepcopy(s)}


def response(hits, **extra):
    r = Mock()
    r.json.return_value = {"_scroll_id": "test-scroll", "hits": {"hits": hits}, **extra}
    return r


def export_pages(*pages):
    replies = [response(p) for p in pages] + [response([])]
    with patch.object(EXP, "PASS", "test-only"), \
         patch.object(EXP.requests, "get", side_effect=replies), \
         patch.object(EXP.requests, "delete"):
        return EXP.run_export("2026-01-01T12:00:00Z", "2026-01-01T12:05:00Z")


class ExportDuplicatesTests(unittest.TestCase):
    def test_reindexed_document_counted_once_across_scroll_pages(self):
        s = source()
        df, kept, dropped = export_pages([hit(s, "first")], [hit(s, "resent")])
        self.assertEqual((len(df), kept, dropped), (1, 1, 0))
        self.assertEqual(df.iloc[0].meta_document_copies, 2)
        self.assertEqual(json.loads(df.iloc[0].meta_document_refs), [
            {"index": "test-archives", "id": "first"},
            {"index": "test-archives", "id": "resent"}])
        self.assertEqual(df.attrs["export_audit"]["duplicate_documents"], 1)

    def test_same_wazuh_id_and_flattened_columns_do_not_merge_different_events(self):
        a, b = source(), source()
        b["data"]["win"]["system"]["eventRecordID"] = "102"
        b["data"]["win"]["eventdata"]["processGuid"] = "test-process-B"
        b["data"]["win"]["eventdata"]["commandLine"] = "cmd.exe /c echo B"
        b["full_log"] = "original event B"
        self.assertEqual(EXP.flatten(a), EXP.flatten(b))  # old schema loses identity
        df, kept, _ = export_pages([hit(a, "a"), hit(b, "b")])
        self.assertEqual(kept, 2)
        self.assertEqual(set(df.meta_win_record_id), {"101", "102"})

    def test_missing_identity_is_retained_even_if_content_matches(self):
        for field in ("id", "manager", "agent", "timestamp", "location"):
            with self.subTest(field=field):
                s = source()
                del s[field]
                df, kept, _ = export_pages([hit(s, "a"), hit(s, "b")])
                self.assertEqual(kept, 2)
                self.assertEqual(df.attrs["export_audit"]["documents_without_identity"], 2)

    def test_json_key_order_does_not_prevent_exact_duplicate_detection(self):
        s = source()
        reordered = dict(reversed(list(s.items())))
        df, kept, _ = export_pages([hit(s, "a"), hit(reordered, "b", "other-archives")])
        self.assertEqual(kept, 1)
        self.assertEqual(df.iloc[0].meta_document_copies, 2)

    def test_different_receipt_or_manager_or_content_remains_separate(self):
        baseline = source()
        receipt, manager, content = source(), source(), source()
        receipt["timestamp"] = "2026-01-01T12:02:00Z"
        manager["manager"]["name"] = "other-manager"
        content["full_log"] = "different content not used by the model"
        df, kept, _ = export_pages([
            hit(s, str(i)) for i, s in enumerate([baseline, receipt, manager, content])])
        self.assertEqual(kept, 4)
        self.assertEqual(df.attrs["export_audit"]["duplicate_documents"], 0)

    def test_network_flow_replay_does_not_double_bytes(self):
        s = source()
        s["location"] = "suricata/eve.json"
        s["data"] = {"event_type": "flow", "flow_id": "large-id.000000",
                     "flow": {"start": "2026-01-01T12:01:00Z",
                              "bytes_toserver": 123, "bytes_toclient": 456}}
        df, kept, _ = export_pages([hit(s, "a"), hit(s, "b")])
        self.assertEqual(kept, 1)
        self.assertEqual(df.flow_toserver.sum(), 123)
        self.assertEqual(df.flow_toclient.sum(), 456)

    def test_noise_and_duplicate_counts_reconcile_with_documents_read(self):
        noise = {**source(), "location": "rootcheck"}
        df, kept, dropped = export_pages([
            hit(source(), "a"), hit(source(), "b"), hit(noise, "n1"), hit(noise, "n2")])
        self.assertEqual((kept, dropped), (1, 2))
        audit = df.attrs["export_audit"]
        self.assertEqual(audit["documents_read"], 4)
        self.assertEqual(audit["documents_read"], kept + dropped + audit["duplicate_documents"])

    def test_error_after_a_duplicate_page_does_not_return_partial_success(self):
        with patch.object(EXP, "PASS", "test-only"), \
             patch.object(EXP.requests, "get", side_effect=[
                 response([hit(source(), "a"), hit(source(), "b")]),
                 response([], timed_out=True)]), \
             patch.object(EXP.requests, "delete"):
            with self.assertRaisesRegex(RuntimeError, "timed_out"):
                EXP.run_export("start", "end")

    def test_malformed_source_aborts_instead_of_exporting_an_empty_event(self):
        with self.assertRaisesRegex(RuntimeError, "_source"):
            export_pages([hit(source(), "a"), {"_id": "bad", "_source": None}])

    def test_same_content_from_another_agent_is_not_removed(self):
        a, b = source(), source()
        b["agent"]["id"] = "002"
        df, kept, _ = export_pages([hit(a, "a"), hit(b, "b")])
        self.assertEqual(kept, 2)
        self.assertEqual(set(df.agent_id), {"001", "002"})

    def test_parquet_roundtrip_and_audit_preserve_provenance(self):
        df, _, _ = export_pages([hit(source(), "a"), hit(source(), "b")])
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "events.parquet"
            audit_path = EXP.save_export(df, output)
            restored = pd.read_parquet(output)
            pd.testing.assert_frame_equal(restored, df)
            audit = json.loads(audit_path.read_text(encoding="utf-8"))
            self.assertEqual(audit["parquet_sha256"], hashlib.sha256(output.read_bytes()).hexdigest())
            self.assertEqual(audit["exported_events"], 1)
            self.assertEqual(audit["duplicate_documents"], 1)
            self.assertNotIn("test-only", audit_path.read_text())

    def test_existing_raw_or_audit_is_never_overwritten(self):
        df, _, _ = export_pages([hit(source(), "a")])
        for existing in ("events.parquet", "events.parquet.audit.json"):
            with self.subTest(existing=existing), tempfile.TemporaryDirectory() as directory:
                sentinel = Path(directory) / existing
                sentinel.write_bytes(b"original evidence")
                with self.assertRaises(FileExistsError):
                    EXP.save_export(df, Path(directory) / "events.parquet")
                self.assertEqual(sentinel.read_bytes(), b"original evidence")
                self.assertEqual(len(list(Path(directory).iterdir())), 1)

    def test_failed_scroll_does_not_publish_cli_output(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "events.parquet"
            with patch.object(EXP, "PASS", "test-only"), \
                 patch.object(EXP.sys, "argv", ["export", "--start", "start", "--end", "end", "--out", str(output)]), \
                 patch.object(EXP.requests, "get", side_effect=[
                     response([hit(source(), "a")]), response([], _shards={"failed": 1})]), \
                 patch.object(EXP.requests, "delete"):
                with self.assertRaisesRegex(RuntimeError, "shards"):
                    EXP.main()
            self.assertEqual(list(Path(directory).iterdir()), [])

    def test_empty_export_still_has_auditable_counts(self):
        df, kept, dropped = export_pages()
        self.assertEqual((len(df), kept, dropped), (0, 0, 0))
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "empty.parquet"
            audit = json.loads(EXP.save_export(df, output).read_text())
            self.assertEqual(audit["documents_read"], 0)
            self.assertTrue(pd.read_parquet(output).empty)


if __name__ == "__main__":
    unittest.main(verbosity=2)
