from dataclasses import dataclass
from datetime import datetime
import sys
from typing import Protocol


class S7StatusError(RuntimeError):
    pass


@dataclass(frozen=True)
class CPUStatus:
    state: str
    cpu_datetime: datetime | None
    model: str
    module_name: str
    serial_number: str


class Snap7Client(Protocol):
    def connect(self, address: str, rack: int, slot: int) -> None: ...
    def disconnect(self) -> None: ...
    def get_cpu_state(self) -> str: ...
    def get_cpu_info(self): ...
    def get_plc_datetime(self) -> datetime: ...


def _cpu_info_text(cpu_info, name: str) -> str:
    value = getattr(cpu_info, name, "")
    if isinstance(value, bytes):
        value = value.decode("ascii", errors="replace")
    return str(value).strip("\x00 ")


def read_cpu_status(
    ip_address: str,
    rack: int = 0,
    slot: int = 1,
    timeout_ms: int = 5000,
) -> CPUStatus:
    try:
        import snap7
    except ImportError as exc:
        raise S7StatusError(
            "python-snap7 is not installed. Run: python -m pip install -r requirements.txt"
        ) from exc

    client = snap7.client.Client()
    try:
        client.set_param("PeerTimeout", timeout_ms)
    except Exception:
        pass
    try:
        client.connect(ip_address, rack, slot)
    except Exception as exc:
        raise S7StatusError(
            f"Could not connect to CPU {ip_address} on rack {rack}, slot {slot}: {exc}"
        ) from exc

    try:
        state = str(client.get_cpu_state())
        cpu_datetime = None
        try:
            cpu_datetime = client.get_plc_datetime()
        except Exception:
            pass

        try:
            cpu_info = client.get_cpu_info()
            model = _cpu_info_text(cpu_info, "ModuleTypeName")
            module_name = _cpu_info_text(cpu_info, "Name")
            serial_number = _cpu_info_text(cpu_info, "SerialNumber")
        except Exception:
            model = ""
            module_name = ""
            serial_number = ""

        return CPUStatus(
            state=state,
            cpu_datetime=cpu_datetime,
            model=model,
            module_name=module_name,
            serial_number=serial_number,
        )
    finally:
        client.disconnect()


def _main() -> int:
    if len(sys.argv) == 3 and sys.argv[1] == "--status":
        try:
            status = read_cpu_status(sys.argv[2])
        except (S7StatusError, OSError, TimeoutError, ValueError) as exc:
            print(f"Status read failed: {exc}")
            return 1

        print(f"CPU state: {status.state}")
        if status.cpu_datetime:
            print(f"CPU time: {status.cpu_datetime.isoformat(sep=' ', timespec='seconds')}")
        if status.model:
            print(f"Model: {status.model}")
        if status.module_name:
            print(f"Module: {status.module_name}")
        if status.serial_number:
            print(f"Serial: {status.serial_number}")
        return 0

    return 0


if __name__ == "__main__":
    raise SystemExit(_main())
