from enum import Enum
from datetime import time, datetime


class TCPFlag(Enum):
    SYN = "S"
    ACK = "A"
    SYN_ACK = "SA"
    FIN = "F"
    RST = "R"
    PSH = "P"
    URG = "U"
    NONE = ""

    @staticmethod
    def from_tcpdump(flag_str: str) -> "TCPFlag":
        if flag_str == ".":
            return TCPFlag.ACK
        for flag in TCPFlag:
            if flag.value == flag_str:
                return flag
        return TCPFlag.NONE


class Packet(object):
    def __init__(self, timestamp: time, src_ip: str, src_port: int, dst_ip: str, dst_port: int, protocol: str,
                 flags: TCPFlag):
        self.timestamp = timestamp
        self.src_ip = src_ip
        self.src_port = src_port
        self.dst_ip = dst_ip
        self.dst_port = dst_port
        self.protocol = protocol
        self.flags = flags

    def is_syn_only(self) -> bool:
        return self.flags == TCPFlag.SYN

    def is_ack_only(self) -> bool:
        return self.flags == TCPFlag.ACK

    def __repr__(self):
        return (
            f"\n"
            f"timestamp: {self.timestamp}\n"
            f"source IP: {self.src_ip}\n"
            f"source port: {self.src_port}\n"
            f"destination IP: {self.dst_ip}\n"
            f"destination port: {self.dst_port}\n"
            f"protocol: {self.protocol}\n"
            f"flags: {self.flags.name}\n"
        )

    def to_json(self) -> dict:
        return {
            "timestamp": self.timestamp.isoformat() if self.timestamp else None,
            "src_ip": self.src_ip,
            "src_port": self.src_port,
            "dst_ip": self.dst_ip,
            "dst_port": self.dst_port,
            "protocol": self.protocol,
            "flags": self.flags.name,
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

