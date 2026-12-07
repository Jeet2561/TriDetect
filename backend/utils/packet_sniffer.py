"""Local packet capture helper.

Scapy is optional: on hosts where it is not installed (or where capture
permissions are unavailable, such as most PaaS platforms) the sniffer falls
back to a simulated flow generator so the dashboard remains demonstrable.
"""

from __future__ import annotations

import threading
import time
from typing import Any

import numpy as np
import pandas as pd

try:  # pragma: no cover - depends on the host
    from scapy.all import IP, TCP, UDP, conf, sniff

    SCAPY_AVAILABLE = True
except Exception:  # pragma: no cover
    SCAPY_AVAILABLE = False


class PacketSniffer:
    def __init__(self) -> None:
        self.sniffing = False
        self.thread: threading.Thread | None = None
        self.packets_buffer: list[dict[str, Any]] = []

    # ------------------------------------------------------------------
    # Flow synthesis
    # ------------------------------------------------------------------
    @staticmethod
    def _simulated_row(rng: np.random.Generator | None = None) -> dict[str, Any]:
        rng = rng or np.random.default_rng()
        length = int(rng.integers(40, 1500))
        duration = int(rng.integers(100, 5_000_000))
        src_bytes = int(length * rng.integers(1, 40))
        dst_bytes = int(length * rng.integers(0, 20))
        return {
            "duration": duration,
            "protocol_type": str(rng.choice(["tcp", "udp", "icmp"])),
            "service": str(rng.choice(["http", "private", "domain_u", "ftp", "other"])),
            "flag": str(rng.choice(["SF", "S0", "REJ", "RSTO"])),
            "src_bytes": src_bytes,
            "dst_bytes": dst_bytes,
            "count": int(rng.integers(1, 400)),
            "srv_count": int(rng.integers(1, 400)),
            "serror_rate": float(rng.random()),
            "srv_serror_rate": float(rng.random()),
            "rerror_rate": float(rng.random()),
            "same_srv_rate": float(rng.random()),
            "dst_host_count": int(rng.integers(1, 255)),
            "dst_host_srv_count": int(rng.integers(1, 255)),
            "Flow Duration": duration,
            "Total Fwd Packets": int(rng.integers(1, 50)),
            "Total Backward Packets": int(rng.integers(0, 50)),
            "Total Length of Fwd Packets": src_bytes,
            "Total Length of Bwd Packets": dst_bytes,
            "Fwd Packet Length Max": length,
            "Fwd Packet Length Min": max(0, length - int(rng.integers(0, 200))),
        }

    def start_sniffing(self, duration: int = 10) -> None:
        self.packets_buffer = []
        self.sniffing = True

        def _worker() -> None:
            if not SCAPY_AVAILABLE:
                self._simulate(duration)
                return
            try:
                sniff(
                    prn=self._packet_callback,
                    timeout=duration,
                    store=False,
                    L3socket=conf.L3socket,
                )
            except Exception as exc:  # pragma: no cover - host permissions
                print(f"Scapy capture unavailable ({exc}); using simulated flows.")
                self._simulate(duration)
            finally:
                self.sniffing = False

        self.thread = threading.Thread(target=_worker, daemon=True)
        self.thread.start()

    def _simulate(self, duration: int) -> None:
        rng = np.random.default_rng()
        deadline = time.time() + duration
        while time.time() < deadline and self.sniffing:
            self.packets_buffer.append(self._simulated_row(rng))
            time.sleep(0.1)
        self.sniffing = False

    def _packet_callback(self, packet: Any) -> None:
        if not self.sniffing:
            return
        if IP in packet:
            row = self._simulated_row()
            try:
                row["src_bytes"] = int(len(packet))
                if TCP in packet:
                    row["protocol_type"] = "tcp"
                    row["flag"] = "SF" if "S" in str(packet[TCP].flags) else "S0"
                elif UDP in packet:
                    row["protocol_type"] = "udp"
                row["service"] = str(packet[TCP].dport) if TCP in packet else "other"
            except Exception:
                pass
            self.packets_buffer.append(row)

    def get_sniffed_data(self) -> pd.DataFrame | None:
        if not self.packets_buffer:
            return None
        return pd.DataFrame(self.packets_buffer)

    def is_sniffing(self) -> bool:
        return self.sniffing
