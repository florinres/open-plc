import os
import sys
import types
import unittest
from unittest.mock import MagicMock, patch

from dcp import (
    DCP_IDENTIFY_RESPONSE_FRAME_ID,
    DCP_SIGNAL_FRAME_ID,
    _identify_request,
    _parse_identify_device,
    _parse_dcp_response,
    _raw_socket,
    _receive_frame,
    _send_frame,
    _signal_error_code,
    _signal_request,
    analyze_pcap,
    get_interface_mac,
    get_network_interfaces,
)


LOCAL_MAC = bytes.fromhex("020000000001")
PLC_MAC = bytes.fromhex("020000000002")
XID = bytes.fromhex("12345678")


def vlan_frame(payload: bytes) -> bytes:
    return (
        LOCAL_MAC
        + PLC_MAC
        + bytes.fromhex("810000008892")
        + payload
    )


class ProfinetDCPTests(unittest.TestCase):
    def test_identify_request_layout(self):
        frame = _identify_request(LOCAL_MAC, XID)
        expected = bytes.fromhex(
            "010ecf0000000200000000018892fefe05001234567800800004ffff0000"
        )

        self.assertEqual(len(frame), 60)
        self.assertEqual(frame[: len(expected)], expected)

    def test_vlan_identify_response_is_matched(self):
        blocks = bytes.fromhex(
            "02020009000054657374504c4300"
            "0102000e0001c0000201ffffff0000000000"
        )
        dcp = b"\x05\x01" + XID + b"\x00\x00" + len(blocks).to_bytes(2, "big") + blocks
        frame = vlan_frame(DCP_IDENTIFY_RESPONSE_FRAME_ID + dcp)

        response = _parse_dcp_response(
            frame,
            LOCAL_MAC,
            None,
            DCP_IDENTIFY_RESPONSE_FRAME_ID,
            0x05,
            XID,
        )

        self.assertIsNotNone(response)
        source, service_type, data = response
        self.assertEqual(source, PLC_MAC)
        self.assertEqual(service_type, 0x01)
        self.assertEqual(len(data), len(blocks))
        device = _parse_identify_device(source, data)
        self.assertEqual(device.name, "TestPLC")
        self.assertEqual(device.ip, "192.0.2.1")
        self.assertEqual(device.mac, "02:00:00:00:00:02")

    def test_signal_request_layout(self):
        frame = _signal_request(LOCAL_MAC, PLC_MAC, XID)

        self.assertEqual(len(frame), 60)
        self.assertEqual(
            frame[:34],
            bytes.fromhex(
                "0200000000020200000000018892fefd04001234567800000008"
                "0503000400000100"
            ),
        )

    def test_vlan_signal_acknowledgement_is_success(self):
        block = bytes.fromhex("05040003050300")
        blocks = block + b"\x00"
        dcp = b"\x04\x01" + XID + b"\x00\x00" + len(blocks).to_bytes(2, "big") + blocks
        frame = vlan_frame(DCP_SIGNAL_FRAME_ID + dcp)

        self.assertEqual(_signal_error_code(frame, LOCAL_MAC, PLC_MAC, XID), 0)

    def test_vlan_signal_error_is_reported(self):
        block = bytes.fromhex("05040003050302")
        blocks = block + b"\x00"
        dcp = b"\x04\x01" + XID + b"\x00\x00" + len(blocks).to_bytes(2, "big") + blocks
        frame = vlan_frame(DCP_SIGNAL_FRAME_ID + dcp)

        self.assertEqual(_signal_error_code(frame, LOCAL_MAC, PLC_MAC, XID), 2)


class WindowsBackendTests(unittest.TestCase):
    def test_windows_uses_scapy_for_interfaces_and_ethernet_io(self):
        interface = types.SimpleNamespace(
            name="\\Device\\NPF_{1234}",
            description="Ethernet",
        )
        raw_socket = MagicMock()
        packet = bytes.fromhex("010203")
        scapy_all = types.ModuleType("scapy.all")
        scapy_all.conf = types.SimpleNamespace(
            ifaces={"ethernet": interface},
            L2socket=MagicMock(return_value=raw_socket),
        )
        scapy_all.get_if_hwaddr = MagicMock(return_value="02:00:00:00:00:01")
        scapy_all.Ether = MagicMock(return_value="ethernet-packet")
        scapy_all.sniff = MagicMock(return_value=[packet])
        scapy_error = types.ModuleType("scapy.error")

        class ScapyException(Exception):
            pass

        scapy_error.Scapy_Exception = ScapyException
        scapy = types.ModuleType("scapy")
        scapy.__path__ = []
        modules = {
            "scapy": scapy,
            "scapy.all": scapy_all,
            "scapy.error": scapy_error,
        }

        with patch.dict(sys.modules, modules), patch("profinet_dcp.sys.platform", "win32"):
            self.assertEqual(
                get_network_interfaces(),
                [(interface.name, f"Ethernet ({interface.name})")],
            )
            self.assertEqual(get_interface_mac(interface.name), LOCAL_MAC)
            self.assertIs(_raw_socket(interface.name), raw_socket)

            _send_frame(raw_socket, b"frame")
            self.assertEqual(_receive_frame(raw_socket, 0.1), packet)

        scapy_all.conf.L2socket.assert_called_once_with(iface=interface.name)
        scapy_all.Ether.assert_called_once_with(b"frame")
        raw_socket.send.assert_called_once_with("ethernet-packet")
        scapy_all.sniff.assert_called_once_with(
            opened_socket=raw_socket,
            count=1,
            timeout=0.1,
            store=True,
        )


if __name__ == "__main__":
    unittest.main()
