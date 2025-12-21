from enum import Enum
from datetime import time, datetime


class TCPFlag(Enum):
    SYN = "S"
    ACK = "A"
    FIN = "F"
    RST = "R"
    PSH = "P"
    URG = "U"

    @staticmethod
    def from_tcpdump(flag_str: str) -> list["TCPFlag"]:
        flag_str = flag_str.replace(".", "A")
        flags = []
        for flg_char in flag_str:
            for flag in TCPFlag:
                if flag.value == flg_char:
                    flags.append(flag)
        return flags


class Packet(object):
    def __init__(self, timestamp: time, src_ip: str, src_port: int, dst_ip: str, dst_port: int, protocol: str,
                 flags: list[TCPFlag]):
        self.timestamp = timestamp
        self.src_ip = src_ip
        self.src_port = src_port
        self.dst_ip = dst_ip
        self.dst_port = dst_port
        self.protocol = protocol
        self.flags = flags

    def has_same_flags(self, given_flags: list[TCPFlag]) -> bool:
        return set(self.flags) == set(given_flags)

    def is_same_flags(self, given_flag: TCPFlag) -> bool:
        return len(self.flags) == 1 and self.flags[0] == given_flag

    def __repr__(self):
        return (
            f"\n"
            f"timestamp: {self.timestamp}\n"
            f"source IP: {self.src_ip}\n"
            f"source port: {self.src_port}\n"
            f"destination IP: {self.dst_ip}\n"
            f"destination port: {self.dst_port}\n"
            f"protocol: {self.protocol}\n"
            f"flags: {[flag.name for flag in self.flags]}\n"
        )

    def to_json(self) -> dict:
        return {
            "timestamp": self.timestamp.isoformat() if self.timestamp else None,
            "src_ip": self.src_ip,
            "src_port": self.src_port,
            "dst_ip": self.dst_ip,
            "dst_port": self.dst_port,
            "protocol": self.protocol,
            "flags": [flag.name for flag in self.flags],
        }


class IPProfile(object):
    def __init__(self, ip: str):
        self.ip = ip
        self.ports_src = set()
        self.ports_dst = set()
        self.timestamps = []
        self.src_packets = []
        self.dst_packets = []

    def add_src_data(self, pack: Packet):
        if pack.src_port:
            self.ports_src.add(pack.src_port)
        self.timestamps.append(pack.timestamp)
        self.src_packets.append(pack)

    def add_dst_data(self, pack: Packet):
        if pack.dst_port:
            self.ports_dst.add(pack.dst_port)
        self.timestamps.append(pack.timestamp)
        self.dst_packets.append(pack)

    def get_ip_count(self) -> int:
        return len(self.src_packets) + len(self.dst_packets)

    def __repr__(self):
        return (
            f"IP: {self.ip}\n"
            f"  total packets: {self.get_ip_count()}\n"
            f"  as source: {len(self.src_packets)}\n"
            f"  as destination: {len(self.dst_packets)}\n"
            f"  source ports used: {sorted(p for p in self.ports_src if p is not None)}\n"
            f"  destination ports targeted: {sorted(p for p in self.ports_dst if p is not None)}\n"
        )

    def to_json(self) -> dict:
        return {
            "IP": self.ip,
            "TotalPackets": self.get_ip_count(),
            "SrcPackets": len(self.src_packets),
            "DstPackets": len(self.dst_packets),
            "SourcePortsUsed": sorted(p for p in self.ports_src if p is not None and p != ""),
            "DestinationPortsTargeted": sorted(p for p in self.ports_dst if p is not None and p != ""),
        }

