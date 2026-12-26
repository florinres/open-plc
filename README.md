# Open PLC

A small Linux desktop utility for discovering PROFINET PLCs and testing their
identification LED. It implements the limited DCP traffic it needs directly
with Python's standard-library raw packet sockets; it does not depend on
`profinet-py`.

## Features

- Lists network interfaces available on the computer.
- Sends a DCP Identify request and lists responding devices by name, IP, and MAC.
- Sends a unicast DCP Signal request to the selected PLC. The PLC's identification
  LED should flash once after confirmation in the GUI.
- Handles VLAN-tagged DCP responses.

The tool only implements DCP discovery and the identification signal. It does
not read or write PLC process data, change network settings, or reset devices.

## Requirements

- Linux with `AF_PACKET` support
- Python 3.10+
- PySide6
- Permission to open raw Ethernet sockets (`CAP_NET_RAW`, usually root)

## Run

```bash
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -r requirements.txt
sudo .venv/bin/python profinet_gui.py
```

In the GUI, select the interface connected to the PLC network, click
**Scanează PLC-uri în rețea**, select a discovered PLC, then click
**Probează conexiunea PLC** and confirm the signal.

The GUI needs access to the desktop session when run with elevated privileges.
Only run it with `sudo` if you trust the source code.

## Tests

The packet construction and parsing tests use synthetic addresses and do not
send traffic:

```bash
python -m unittest discover -s tests
```

## Network use

Use this only on PLCs and networks you own or are authorized to administer.
Scanning sends a DCP Identify request on the selected interface. Probing sends
one DCP Signal request to the selected PLC.

## License

MIT. See [LICENSE](LICENSE).
