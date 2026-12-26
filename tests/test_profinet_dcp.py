import unittest

from profinet_dcp import (
    DCP_IDENTIFY_RESPONSE_FRAME_ID,
    DCP_SIGNAL_FRAME_ID,
    _identify_request,
    _parse_identify_device,
    _parse_dcp_response,
    _signal_error_code,
    _signal_request,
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


if __name__ == "__main__":
    unittest.main()
