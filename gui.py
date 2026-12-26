import sys

from PySide6.QtCore import QThread, Qt, Signal
from PySide6.QtWidgets import (
    QApplication,
    QHBoxLayout,
    QLabel,
    QListWidget,
    QListWidgetItem,
    QMainWindow,
    QMessageBox,
    QPushButton,
    QVBoxLayout,
    QWidget,
)

from dcp import (
    DCPError,
    PLCDevice,
    discover_plcs,
    get_network_interfaces,
    signal_plc,
)
from s7_status import S7StatusError, read_cpu_status


class ScanWorker(QThread):
    devices_found = Signal(object)
    failed = Signal(str)

    def __init__(self, interface: str):
        super().__init__()
        self.interface = interface

    def run(self) -> None:
        try:
            self.devices_found.emit(discover_plcs(self.interface, timeout=5))
        except (DCPError, OSError, TimeoutError, ValueError) as exc:
            self.failed.emit(str(exc))


class SignalWorker(QThread):
    completed = Signal(bool, str)

    def __init__(self, interface: str, device: PLCDevice):
        super().__init__()
        self.interface = interface
        self.device = device

    def run(self) -> None:
        try:
            acknowledged = signal_plc(self.interface, self.device.mac, timeout=5)
        except (DCPError, OSError, TimeoutError, ValueError) as exc:
            self.completed.emit(False, str(exc))
            return

        if acknowledged:
            self.completed.emit(
                True,
                f"PLC-ul {self.device.name} a confirmat comanda; LED-ul de identificare ar trebui să clipească.",
            )
        else:
            self.completed.emit(
                False,
                f"PLC-ul {self.device.name} nu a răspuns la comanda Signal.",
            )


class StatusWorker(QThread):
    completed = Signal(bool, str)

    def __init__(self, device: PLCDevice):
        super().__init__()
        self.device = device

    def run(self) -> None:
        try:
            status = read_cpu_status(self.device.ip)
        except (S7StatusError, OSError, TimeoutError, ValueError) as exc:
            self.completed.emit(False, str(exc))
            return

        cpu_time = status.cpu_datetime.isoformat(sep=" ", timespec="seconds") if status.cpu_datetime else "indisponibil"
        details = [
            f"Stare CPU: {status.state}",
            f"Ora CPU: {cpu_time}",
        ]
        if status.model:
            details.append(f"Model: {status.model}")
        if status.module_name:
            details.append(f"Modul: {status.module_name}")
        if status.serial_number:
            details.append(f"Serie: {status.serial_number}")

        self.completed.emit(True, "\n".join(details))


class ProfinetWindow(QMainWindow):
    def __init__(self):
        super().__init__()
        self.setWindowTitle("Testare PLC PROFINET")
        self.resize(760, 480)
        self._scan_worker: ScanWorker | None = None
        self._signal_worker: SignalWorker | None = None
        self._status_worker: StatusWorker | None = None

        self.interfaces = QListWidget()
        self.devices = QListWidget()
        self.interfaces.currentItemChanged.connect(self._interface_changed)
        self.devices.currentItemChanged.connect(self._update_controls)

        self.scan_button = QPushButton("Scanează PLC-uri în rețea")
        self.scan_button.clicked.connect(self._scan)
        self.signal_button = QPushButton("Probează conexiunea PLC")
        self.signal_button.clicked.connect(self._signal_selected)
        self.signal_button.setEnabled(False)
        self.status_button = QPushButton("Verifică starea CPU")
        self.status_button.clicked.connect(self._status_selected)
        self.status_button.setEnabled(False)

        lists_layout = QHBoxLayout()
        interface_layout = QVBoxLayout()
        interface_layout.addWidget(QLabel("Interfețe de rețea"))
        interface_layout.addWidget(self.interfaces)
        device_layout = QVBoxLayout()
        device_layout.addWidget(QLabel("PLC-uri găsite"))
        device_layout.addWidget(self.devices)
        lists_layout.addLayout(interface_layout)
        lists_layout.addLayout(device_layout)

        buttons_layout = QHBoxLayout()
        buttons_layout.addWidget(self.scan_button)
        buttons_layout.addWidget(self.signal_button)
        buttons_layout.addWidget(self.status_button)

        central = QWidget()
        layout = QVBoxLayout(central)
        layout.addLayout(lists_layout)
        layout.addLayout(buttons_layout)
        self.setCentralWidget(central)
        self.statusBar().showMessage("Selectează interfața conectată la rețeaua PLC.")

        self._load_interfaces()

    def _load_interfaces(self) -> None:
        try:
            interfaces = get_network_interfaces()
        except (DCPError, OSError) as exc:
            self.statusBar().showMessage(f"Nu pot lista interfețele de rețea: {exc}")
            return

        for name, label in interfaces:
            item = QListWidgetItem(label)
            item.setData(Qt.ItemDataRole.UserRole, name)
            self.interfaces.addItem(item)

    def _interface_changed(self, current, previous) -> None:
        self.devices.clear()
        self._update_controls()

    def _selected_interface(self) -> str | None:
        item = self.interfaces.currentItem()
        return item.data(Qt.ItemDataRole.UserRole) if item else None

    def _update_controls(self, current=None, previous=None) -> None:
        busy = self._scan_worker is not None or self._signal_worker is not None
        busy = busy or self._status_worker is not None
        self.interfaces.setEnabled(not busy)
        self.devices.setEnabled(not busy)
        self.scan_button.setEnabled(not busy and self._selected_interface() is not None)
        self.signal_button.setEnabled(not busy and self.devices.currentItem() is not None)
        self.status_button.setEnabled(not busy and self.devices.currentItem() is not None)

    def _status_selected(self) -> None:
        item = self.devices.currentItem()
        if item is None:
            return

        device = item.data(Qt.ItemDataRole.UserRole)
        answer = QMessageBox.question(
            self,
            "Verifică starea CPU",
            f"Citește stare, ora și informațiile CPU pentru {device.name} ({device.ip})?\n"
            "Operația este read-only.",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No,
        )
        if answer != QMessageBox.StandardButton.Yes:
            return

        self._status_worker = StatusWorker(device)
        self._status_worker.completed.connect(self._status_finished)
        self._status_worker.finished.connect(self._worker_finished)
        self._status_worker.finished.connect(self._status_worker.deleteLater)
        self.statusBar().showMessage(f"Interoghez starea CPU {device.ip}...")
        self._update_controls()
        self._status_worker.start()

    def _status_finished(self, succeeded: bool, message: str) -> None:
        self.statusBar().showMessage(message.replace("\n", " | "))
        if succeeded:
            QMessageBox.information(self, "Stare CPU", message)
        else:
            QMessageBox.critical(self, "Citire stare CPU eșuată", message)

    def _scan(self) -> None:
        interface = self._selected_interface()
        if interface is None:
            self.statusBar().showMessage("Selectează mai întâi o interfață de rețea.")
            return

        self.devices.clear()
        self._scan_worker = ScanWorker(interface)
        self._scan_worker.devices_found.connect(self._show_devices)
        self._scan_worker.failed.connect(self._scan_failed)
        self._scan_worker.finished.connect(self._scan_finished)
        self._scan_worker.finished.connect(self._scan_worker.deleteLater)
        self.statusBar().showMessage(f"Scanez rețeaua PROFINET pe {interface}...")
        self._update_controls()
        self._scan_worker.start()

    def _show_devices(self, devices: list[PLCDevice]) -> None:
        for device in devices:
            name = device.name or "PLC fără nume"
            item = QListWidgetItem(f"{name} — {device.ip} — {device.mac}")
            item.setData(Qt.ItemDataRole.UserRole, device)
            self.devices.addItem(item)

        if devices:
            self.statusBar().showMessage(f"Scanare terminată: {len(devices)} PLC(uri) găsite.")
        else:
            self.statusBar().showMessage("Scanare terminată: nu au fost găsite PLC-uri.")

    def _scan_failed(self, message: str) -> None:
        self.statusBar().showMessage(f"Scanarea a eșuat: {message}")
        QMessageBox.critical(self, "Eroare la scanare", message)

    def _scan_finished(self) -> None:
        self._scan_worker = None
        self._update_controls()

    def _signal_selected(self) -> None:
        interface = self._selected_interface()
        item = self.devices.currentItem()
        if interface is None or item is None:
            return

        device = item.data(Qt.ItemDataRole.UserRole)
        answer = QMessageBox.question(
            self,
            "Confirmă testarea PLC-ului",
            f"Trimite comanda de identificare către {device.name} ({device.ip}, {device.mac})?\n"
            "LED-ul de identificare ar trebui să clipească o dată.",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No,
        )
        if answer != QMessageBox.StandardButton.Yes:
            return

        self._signal_worker = SignalWorker(interface, device)
        self._signal_worker.completed.connect(self._signal_finished)
        self._signal_worker.finished.connect(self._worker_finished)
        self._signal_worker.finished.connect(self._signal_worker.deleteLater)
        self.statusBar().showMessage(f"Trimit comanda de identificare către {device.name}...")
        self._update_controls()
        self._signal_worker.start()

    def _signal_finished(self, succeeded: bool, message: str) -> None:
        self.statusBar().showMessage(message)
        if succeeded:
            QMessageBox.information(self, "Test PLC", message)
        else:
            QMessageBox.critical(self, "Test PLC eșuat", message)

    def _worker_finished(self) -> None:
        if self.sender() is self._status_worker:
            self._status_worker = None
        elif self.sender() is self._signal_worker:
            self._signal_worker = None
        self._update_controls()

    def closeEvent(self, event) -> None:
        for worker in (self._scan_worker, self._signal_worker, self._status_worker):
            if worker is not None:
                worker.wait()
        event.accept()


def main() -> int:
    app = QApplication(sys.argv)
    window = ProfinetWindow()
    window.show()
    return app.exec()


if __name__ == "__main__":
    raise SystemExit(main())
