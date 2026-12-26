import ipaddress
import secrets
import socket
import struct
import sys
import time
from dataclasses import dataclass
from pathlib import Path

if sys.platform.startswith("linux"):
    import fcntl


ETH_P_ALL = 0x0003
PROFINET_ETHERTYPE = 0x8892
VLAN_ETHERTYPES = {0x8100, 0x88A8}
DCP_IDENTIFY_FRAME_ID = b"\xfe\xfe"
DCP_IDENTIFY_RESPONSE_FRAME_ID = b"\xfe\xff"
DCP_SIGNAL_FRAME_ID = b"\xfe\xfd"
DCP_IDENTIFY_MULTICAST = bytes.fromhex("010ecf000000")


class DCPError(RuntimeError):
    pass


@dataclass(frozen=True)
class PLCDevice:
    name: str
    ip: str
    mac: str


@dataclass(frozen=True)
class DCPCaptureReport:
    identify_requests: int
    identify_responses: int
    signal_requests: int
    signal_responses: int
    signal_error_codes: tuple[int, ...]
    devices: tuple[PLCDevice, ...]


def _scapy():
    try:
        from scapy.all import conf, get_if_hwaddr
        from scapy.error import Scapy_Exception
    except ImportError as exc:
        raise DCPError(
            "Windows packet capture requires Scapy and Npcap. Install the project "
            "requirements and Npcap, then run the application as Administrator."
        ) from exc
    return conf, get_if_hwaddr, Scapy_Exception


def get_network_interfaces() -> list[tuple[str, str]]:
    if sys.platform.startswith("linux"):
        return [
            (name, f"{name} (index {index})")
            for index, name in socket.if_nameindex()
        ]
    if sys.platform == "win32":
        conf, _, scapy_exception = _scapy()
        try:
            return [
                (interface.name, f"{interface.description} ({interface.name})")
                for interface in conf.ifaces.values()
            ]
        except scapy_exception as exc:
            raise DCPError(f"Could not list Windows network interfaces: {exc}") from exc
    raise DCPError(f"Unsupported operating system: {sys.platform}")


def get_interface_mac(interface: str) -> bytes:
    if sys.platform == "win32":
        _, get_if_hwaddr, scapy_exception = _scapy()
        try:
            mac = bytes.fromhex(get_if_hwaddr(interface).replace(":", ""))
            if len(mac) != 6:
                raise ValueError
            return mac
        except scapy_exception as exc:
            raise DCPError(f"Could not read the MAC address for {interface}: {exc}") from exc
        except ValueError as exc:
            raise DCPError(f"Invalid MAC address for network interface: {interface}") from exc

    if not sys.platform.startswith("linux"):
        raise DCPError(f"Unsupported operating system: {sys.platform}")

    encoded_name = interface.encode("ascii")
    if not encoded_name or len(encoded_name) > 15:
        raise ValueError("Invalid Linux network interface name")

    request = struct.pack("256s", encoded_name)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as control:
        result = fcntl.ioctl(control.fileno(), 0x8927, request)
    return result[18:24]


def _raw_socket(interface: str):
    if sys.platform == "win32":
        conf, _, scapy_exception = _scapy()
        try:
            return conf.L2socket(iface=interface)
        except OSError as exc:
            raise DCPError(
                "Could not open the network interface. Ensure Npcap is installed "
                "and run the application as Administrator."
            ) from exc
        except scapy_exception as exc:
            raise DCPError(
                "Could not open the network interface. Ensure Npcap is installed "
                "and run the application as Administrator."
            ) from exc

    if not sys.platform.startswith("linux"):
        raise DCPError(f"Unsupported operating system: {sys.platform}")

    raw = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(ETH_P_ALL))
    try:
        raw.bind((interface, 0))
    except OSError:
        raw.close()
        raise
    return raw


def _send_frame(raw, frame: bytes) -> None:
    if sys.platform == "win32":
        from scapy.all import Ether

        raw.send(Ether(frame))
    else:
        raw.sendall(frame)


def _receive_frame(raw, timeout: float) -> bytes | None:
    if sys.platform == "win32":
        from scapy.all import sniff

        packets = sniff(opened_socket=raw, count=1, timeout=timeout, store=True)
        return bytes(packets[0]) if packets else None

    raw.settimeout(timeout)
    try:
        return raw.recv(65535)
    except (TimeoutError, socket.timeout):
        return None


def _ethernet_payload(frame: bytes):
    if len(frame) < 14:
        return None

    destination = frame[:6]
    source = frame[6:12]
    ethertype = int.from_bytes(frame[12:14], "big")
    payload_offset = 14
    if ethertype in VLAN_ETHERTYPES:
        if len(frame) < 18:
            return None
        ethertype = int.from_bytes(frame[16:18], "big")
        payload_offset = 18

    return destination, source, ethertype, frame[payload_offset:]


def analyze_pcap(path: str | Path) -> DCPCaptureReport:
    pcap_path = Path(path)
    data = pcap_path.read_bytes()
    if len(data) < 24:
        raise DCPError("Capture file is too small to be a valid PCAP.")

    magics = {
        b"\xd4\xc3\xb2\xa1": ("<", 1),
        b"\xa1\xb2\xc3\xd4": (">", 1),
        b"\x4d\x3c\xb2\xa1": ("<", 1000),
        b"\xa1\xb2\x3c\x4d": (">", 1000),
    }
    magic = data[:4]
    if magic not in magics:
        raise DCPError("Unsupported capture format. Classic PCAP Ethernet is required.")

    byte_order, _ = magics[magic]
    link_type = struct.unpack(f"{byte_order}I", data[20:24])[0]
    if link_type != 1:
        raise DCPError("The capture is not Ethernet (PCAP link type 1).")

    identify_requests = 0
    identify_responses = 0
    signal_requests = 0
    signal_responses = 0
    error_codes: list[int] = []
    devices: dict[str, PLCDevice] = {}
    offset = 24

    while offset + 16 <= len(data):
        _, _, captured_length, _ = struct.unpack(
            f"{byte_order}IIII",
            data[offset : offset + 16],
        )
        offset += 16
        if captured_length <= 0 or offset + captured_length > len(data):
            raise DCPError("The PCAP contains an invalid packet record.")

        frame = data[offset : offset + captured_length]
        offset += captured_length
        ethernet = _ethernet_payload(frame)
        if ethernet is None:
            continue

        _, source, ethertype, payload = ethernet
        if ethertype != PROFINET_ETHERTYPE or len(payload) < 12:
            continue

        frame_id = payload[:2]
        dcp = payload[2:]
        service_id = dcp[0]
        service_type = dcp[1]
        data_length = int.from_bytes(dcp[8:10], "big")
        block_data = dcp[10 : 10 + data_length]
        if len(block_data) != data_length:
            continue

        if frame_id == DCP_IDENTIFY_FRAME_ID and service_id == 0x05 and service_type == 0x00:
            identify_requests += 1
        elif frame_id == DCP_IDENTIFY_RESPONSE_FRAME_ID and service_id == 0x05:
            identify_responses += 1
            if service_type == 0x01:
                device = _parse_identify_device(source, block_data)
                devices[device.mac] = device
        elif frame_id == DCP_SIGNAL_FRAME_ID and service_id == 0x04:
            if service_type == 0x00:
                signal_requests += 1
            elif service_type == 0x01:
                signal_responses += 1
                for option, suboption, block in _dcp_blocks(block_data):
                    if option == 0x05 and suboption == 0x04:
                        if len(block) >= 3:
                            error_codes.append(block[2])

    return DCPCaptureReport(
        identify_requests=identify_requests,
        identify_responses=identify_responses,
        signal_requests=signal_requests,
        signal_responses=signal_responses,
        signal_error_codes=tuple(error_codes),
        devices=tuple(devices.values()),
    )


def _parse_dcp_response(
    frame: bytes,
    local_mac: bytes,
    target_mac: bytes | None,
    frame_id: bytes,
    service_id: int,
    xid: bytes,
):
    ethernet = _ethernet_payload(frame)
    if ethernet is None:
        return None

    destination, source, ethertype, payload = ethernet
    if destination != local_mac or ethertype != PROFINET_ETHERTYPE:
        return None
    if target_mac is not None and source != target_mac:
        return None
    if len(payload) < 12 or payload[:2] != frame_id:
        return None

    dcp = payload[2:]
    if dcp[0] != service_id or dcp[2:6] != xid:
        return None

    data_length = int.from_bytes(dcp[8:10], "big")
    data = dcp[10 : 10 + data_length]
    if len(data) != data_length:
        return None
    return source, dcp[1], data


def _dcp_blocks(data: bytes):
    offset = 0
    while offset + 4 <= len(data):
        option, suboption = data[offset : offset + 2]
        block_length = int.from_bytes(data[offset + 2 : offset + 4], "big")
        block_start = offset + 4
        block_end = block_start + block_length
        if block_end > len(data):
            return
        yield option, suboption, data[block_start:block_end]
        offset = block_end + (block_length & 1)


def _parse_identify_device(source_mac: bytes, data: bytes) -> PLCDevice:
    name = ""
    ip = ""
    for option, suboption, block_data in _dcp_blocks(data):
        if option == 0x02 and suboption == 0x02 and len(block_data) >= 2:
            name = block_data[2:].rstrip(b"\x00").decode("utf-8", errors="replace")
        elif option == 0x01 and suboption == 0x02 and len(block_data) >= 6:
            try:
                ip = str(ipaddress.IPv4Address(block_data[2:6]))
            except ValueError as exc:
                raise DCPError("Invalid IPv4 address in DCP Identify response.") from exc

    mac = source_mac.hex(":")
    return PLCDevice(name=name or mac, ip=ip, mac=mac)


def _identify_request(local_mac: bytes, xid: bytes) -> bytes:
    block = b"\xff\xff\x00\x00"
    dcp = b"\x05\x00" + xid + b"\x00\x80" + len(block).to_bytes(2, "big") + block
    frame = (
        DCP_IDENTIFY_MULTICAST
        + local_mac
        + PROFINET_ETHERTYPE.to_bytes(2, "big")
        + DCP_IDENTIFY_FRAME_ID
        + dcp
    )
    return frame.ljust(60, b"\x00")


def discover_plcs(interface: str, timeout: float = 5.0) -> list[PLCDevice]:
    if timeout <= 0:
        raise ValueError("Scan timeout must be greater than zero")

    local_mac = get_interface_mac(interface)
    xid = secrets.token_bytes(4)
    devices: dict[str, PLCDevice] = {}

    with _raw_socket(interface) as raw:
        _send_frame(raw, _identify_request(local_mac, xid))
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            frame = _receive_frame(raw, min(0.25, deadline - time.monotonic()))
            if frame is None:
                continue

            response = _parse_dcp_response(
                frame,
                local_mac,
                None,
                DCP_IDENTIFY_RESPONSE_FRAME_ID,
                0x05,
                xid,
            )
            if response is None:
                continue

            source_mac, service_type, data = response
            if service_type != 0x01:
                continue

            device = _parse_identify_device(source_mac, data)
            devices[device.mac] = device

    return list(devices.values())


def _signal_request(local_mac: bytes, target_mac: bytes, xid: bytes) -> bytes:
    block = b"\x05\x03\x00\x04\x00\x00\x01\x00"
    dcp = b"\x04\x00" + xid + b"\x00\x00" + len(block).to_bytes(2, "big") + block
    frame = (
        target_mac
        + local_mac
        + PROFINET_ETHERTYPE.to_bytes(2, "big")
        + DCP_SIGNAL_FRAME_ID
        + dcp
    )
    return frame.ljust(60, b"\x00")


def _parse_mac(mac: str) -> bytes:
    try:
        parts = mac.split(":")
        result = bytes(int(part, 16) for part in parts)
    except ValueError as exc:
        raise ValueError(f"Invalid PLC MAC address: {mac}") from exc
    if len(result) != 6 or any(len(part) != 2 for part in parts):
        raise ValueError(f"Invalid PLC MAC address: {mac}")
    return result


def _signal_error_code(
    frame: bytes,
    local_mac: bytes,
    target_mac: bytes,
    xid: bytes,
) -> int | None:
    response = _parse_dcp_response(
        frame,
        local_mac,
        target_mac,
        DCP_SIGNAL_FRAME_ID,
        0x04,
        xid,
    )
    if response is None:
        return None

    _, service_type, data = response
    if service_type == 0x05:
        raise DCPError("PLC-ul nu suportă comanda DCP SET Signal.")
    if service_type != 0x01:
        return None

    for option, suboption, block_data in _dcp_blocks(data):
        if option == 0x05 and suboption == 0x04:
            if len(block_data) < 3:
                raise DCPError("Răspuns DCP SET incomplet.")
            return block_data[2]
    return 0


def signal_plc(
    interface: str,
    target_mac: str,
    timeout: float = 5.0,
) -> bool:
    if timeout <= 0:
        raise ValueError("Response timeout must be greater than zero")

    local_mac = get_interface_mac(interface)
    remote_mac = _parse_mac(target_mac)
    xid = secrets.token_bytes(4)

    with _raw_socket(interface) as raw:
        _send_frame(raw, _signal_request(local_mac, remote_mac, xid))
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            frame = _receive_frame(raw, min(0.25, deadline - time.monotonic()))
            if frame is None:
                continue

            error_code = _signal_error_code(frame, local_mac, remote_mac, xid)
            if error_code is None:
                continue
            if error_code != 0:
                raise DCPError(f"PLC-ul a respins comanda DCP Signal (cod {error_code}).")
            return True

    return False


def _main() -> int:
    if len(sys.argv) == 3 and sys.argv[1] in ("--analyze-pcap", "--poc"):
        try:
            report = analyze_pcap(sys.argv[2])
        except (DCPError, OSError, ValueError) as exc:
            print(f"Analysis failed: {exc}")
            return 1

        print(f"DCP Identify requests: {report.identify_requests}")
        print(f"DCP Identify responses: {report.identify_responses}")
        print(f"DCP Signal requests: {report.signal_requests}")
        print(f"DCP Signal responses: {report.signal_responses}")
        print(f"DCP Signal error codes: {report.signal_error_codes or 'none'}")
        for device in report.devices:
            print(f"PLC: {device.name} | {device.ip} | {device.mac}")
        return 0

    return 0


if __name__ == "__main__":
    raise SystemExit(_main())
