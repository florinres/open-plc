import types
import unittest
from datetime import datetime, timezone
from unittest.mock import patch

from s7_status import read_cpu_status


class S7StatusTests(unittest.TestCase):
    def test_read_cpu_status(self):
        cpu_info = types.SimpleNamespace(
            ModuleTypeName=b"CPU 1214C",
            Name=b"PLC_1",
            SerialNumber=b"S C-A1",
        )
        client = types.SimpleNamespace(
            set_param=lambda name, value: None,
            connect=lambda address, rack, slot: None,
            get_cpu_state=lambda: "S7CpuStatusRun",
            get_plc_datetime=lambda: datetime(2026, 12, 26, 12, 0, tzinfo=timezone.utc),
            get_cpu_info=lambda: cpu_info,
            disconnect=lambda: None,
        )
        snap7 = types.ModuleType("snap7")
        snap7.client = types.SimpleNamespace(Client=lambda: client)

        with patch.dict("sys.modules", {"snap7": snap7}):
            status = read_cpu_status("192.168.0.1")

        self.assertEqual(status.state, "S7CpuStatusRun")
        self.assertEqual(status.model, "CPU 1214C")
        self.assertEqual(status.module_name, "PLC_1")
        self.assertEqual(status.serial_number, "S C-A1")
        self.assertEqual(status.cpu_datetime.year, 2026)

    def test_missing_snap7_reports_install_instruction(self):
        import builtins

        original_import = builtins.__import__

        def missing_snap7(name, *args, **kwargs):
            if name == "snap7":
                raise ImportError("missing")
            return original_import(name, *args, **kwargs)

        with patch("builtins.__import__", side_effect=missing_snap7):
            try:
                read_cpu_status("192.168.0.1")
            except RuntimeError as exc:
                self.assertIn("python-snap7", str(exc))
            else:
                self.fail("Expected a S7StatusError")


if __name__ == "__main__":
    unittest.main()
