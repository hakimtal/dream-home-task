from datetime import time, datetime
from collections.abc import Callable
import json
import argparse
import os
from enum import Enum


# 1. test with new data for pingsweep and portscan
# 2. make class for anomaly and inherit for missing line / more (?)
# 3. enum for flags
# TODO: 4. test for syn DOS
# 5. what to do with missing data - report or collect data?
# 5.5. Add port data to the portscan anomaly
# 6. make report
# TODO: 7. missing data per protocol + make class per protocol (future work)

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


class TrafficAnomaly(object):
    def __init__(self, anomaly_type: str, message: str | None = None):
        self.anomaly_type = anomaly_type
        self.message = message or ""

    def __repr__(self):
        msg = f" {self.message}" if self.message else ""
        return f"[{self.anomaly_type.upper()}]{msg}"

    def to_json(self) -> dict:
        return {
            "Type": self.anomaly_type,
            "Message": self.message,
        }


class FormatAnomaly(TrafficAnomaly):
    def __init__(self, message: str, line_num: int):
        super().__init__("format", message)
        self.line_num = line_num

    def __repr__(self):
        return f"[WRONG FORMAT] \n" \
               f"Line {self.line_num}: {self.message}"

    def to_json(self) -> dict:
        return {
            "Type": self.anomaly_type,
            "Line": self.line_num,
            "Message": self.message,
        }


class PortscanAnomaly(TrafficAnomaly):
    def __init__(self, targeted_ip: str, src_to_ports: dict[str, list[str]], scan_flag: TCPFlag):
        sus_ips = sorted(src_to_ports.keys())
        message = f"{len(sus_ips)} source IP(s) scanned multiple ports on {targeted_ip}"
        super().__init__("portscan", message)
        self.scan_flag = scan_flag

        self.targeted_ip = targeted_ip
        self.src_to_ports = src_to_ports  # src_ip -> sorted unique ports (as strings)
        self.sus_ips = sus_ips

    def __repr__(self):
        lines = [
            f"[{self.scan_flag.name} PORTSCAN DETECTED]",
            f"  Target IP : {self.targeted_ip}",
            f"  Sources   : {', '.join(self.sus_ips) if self.sus_ips else '(none)'}",
            f"  Count     : {len(self.sus_ips)}",
            "  Ports per source:",
        ]
        for src_ip in self.sus_ips:
            ports = ", ".join(self.src_to_ports.get(src_ip, []))
            lines.append(f"    {src_ip}: {ports}")
        return "\n".join(lines)

    def to_json(self) -> dict:
        return {
            "Type": self.anomaly_type,
            "TargetIP": self.targeted_ip,
            "SourceCount": len(self.sus_ips),
            "SourceIPs": self.sus_ips,
            "PortsBySourceIP": self.src_to_ports,
            "Flag": self.scan_flag.name,
            "Message": self.message,
        }


class PingSweepAnomaly(TrafficAnomaly):
    def __init__(self, source_ip: str, targeted_ips: set[str]):
        targets = sorted(targeted_ips)
        message = f"{source_ip} pinged {len(targets)} distinct IP(s) in short time window"
        super().__init__("pingsweep", message)
        self.source_ip = source_ip
        self.targeted_ips = targets

    def __repr__(self):
        targets = ", ".join(self.targeted_ips) if self.targeted_ips else "(none)"
        return (
            f"[PINGSWEEP DETECTED]\n"
            f"  Source IP : {self.source_ip}\n"
            f"  Targets   : {targets}\n"
            f"  Count     : {len(self.targeted_ips)}"
        )

    def to_json(self) -> dict:
        return {
            "Type": self.anomaly_type,
            "SourceIP": self.source_ip,
            "TargetIPs": self.targeted_ips,
            "TargetCount": len(self.targeted_ips),
            "Message": self.message,
        }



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


class PacketAnalyzer(object):
    def __init__(self, input_file: str, output_folder: str = None, ports_per_minute: int = 5,
                 pings_per_minute: int = 5, scan_flags: list[TCPFlag] = [TCPFlag.SYN]):
        self.anomaly_list: list[TrafficAnomaly] = []
        self.ip_data = {}
        self.packets = []
        self.traffic_file: str = input_file
        self.output_folder = output_folder
        self.ports_per_minute = ports_per_minute
        self.pings_per_minute = pings_per_minute
        self.portscan_flags = scan_flags

    def run(self):
        self.parse()
        self.analyze_and_report()
        self.detect_anomalies()

    def parse(self):
        with open(self.traffic_file) as fp:
            line_num = 1
            for line in fp:
                parsed_pack = self.parse_packet(line, line_num)
                if parsed_pack:
                    self.packets.append(parsed_pack)
                line_num += 1

        self.export_packets()
        print("======= PACKETS =======")
        self.print_packets()

    def print_packets(self):
        for packet in self.packets:
            print(packet)

    def print_profiles(self):
        for ip, profile in self.ip_data.items():
            print(profile)

    def analyze_and_report(self):
        for packet in self.packets:
            self.add_ips_data(packet)
        self.export_profiles()
        print("======= REPORT =======")
        self.print_profiles()

    def exceeds_threshold(self, packets: list[Packet], max_packets: int, window_seconds: int, key: Callable) -> bool:
        packets_sorted = sorted(packets, key=lambda p: time_to_sec(p.timestamp))
        times = [time_to_sec(p.timestamp) for p in packets_sorted]

        start = 0
        for end in range(len(times)):
            while times[end] - times[start] > window_seconds:
                start += 1

            window = packets_sorted[start:end + 1]

            if len(window) > max_packets:
                unique_vals = {key(p) for p in window}
                if len(unique_vals) > max_packets:
                    return True

        return False

    def detect_portscan(self):
        for flag in self.portscan_flags:
            for ip in self.ip_data:
                sus_src_to_ports = self.detect_portscan_on_ip(ip, flag)
                if sus_src_to_ports:
                    self.anomaly_list.append(PortscanAnomaly(ip, sus_src_to_ports, flag))

    def detect_pingsweep(self):
        for ip in self.ip_data:
            targeted_ips = self.detect_pingsweep_from_ip(ip)
            if targeted_ips:
                self.anomaly_list.append(PingSweepAnomaly(ip, targeted_ips))

    def detect_portscan_on_ip(self, targeted_ip: str, scan_flag) -> dict[str, list[str]]:
        ip_profile = self.ip_data[targeted_ip]
        src_ips_to_packets = {}
        for pack in ip_profile.dst_packets:
            if pack.src_ip not in src_ips_to_packets:
                src_ips_to_packets[pack.src_ip] = []

            if pack.flags == scan_flag:
                src_ips_to_packets[pack.src_ip].append(pack)

        sus_src_to_ports = {}

        for src_ip, packs in src_ips_to_packets.items():
            if self.exceeds_threshold(packs, self.ports_per_minute, 60, lambda p: p.dst_port):
                ports = sorted({p.dst_port for p in packs if p.dst_port is not None and p.dst_port != ""})
                sus_src_to_ports[src_ip] = ports

        return sus_src_to_ports if sus_src_to_ports else None

    def detect_pingsweep_from_ip(self, ip: str) -> set:
        ip_profile = self.ip_data[ip]
        ips_pinged = set()
        ping_packets = []
        for pack in ip_profile.src_packets:
            ips_pinged.add(pack.dst_ip)
            ping_packets.append(pack)

        if self.exceeds_threshold(ping_packets, self.pings_per_minute, 60, lambda p: p.dst_ip):
            return ips_pinged
        return None

    def detect_anomalies(self):
        self.detect_pingsweep()
        self.detect_portscan()
        print("======= ANOMALY DETECTION =======")
        self.print_anomalies()
        self.export_anomalies()

    def _get_or_create_ip(self, ip_addr: str) -> IPProfile:
        if ip_addr not in self.ip_data:
            self.ip_data[ip_addr] = IPProfile(ip_addr)
        return self.ip_data[ip_addr]

    def add_ips_data(self, pack: Packet):
        self._get_or_create_ip(pack.src_ip).add_src_data(pack)
        self._get_or_create_ip(pack.dst_ip).add_dst_data(pack)

    def get_ip_port(self, addr: str) -> (str, str):
        num_splits = len(addr.split("."))
        if num_splits == 4:
            return addr, ""
        if num_splits == 5:
            return addr.rsplit(".", 1)
        return None

    def parse_packet(self, packet_line: str, line_num: int) -> Packet:
        tokens = iter(packet_line.split())
        timestamp_token = next(tokens)
        try:
            timestamp = time.fromisoformat(timestamp_token)  # datetime.strptime(timestamp_token, "%H:%M:%S.%f").time()

        except ValueError:
            self.anomaly_list.append(FormatAnomaly(f"'{timestamp_token}' token did not match timestamp format", line_num))
            return None

        ip_keyword = next(tokens)
        if ip_keyword != "IP" and ip_keyword != "IP6":
            self.anomaly_list.append(FormatAnomaly(f"'{ip_keyword}' token did not match 'IP'", line_num))
            return None
        src_data = next(tokens)

        src_data_split = self.get_ip_port(src_data)
        if not src_data_split:
            self.anomaly_list.append(FormatAnomaly(f"'{src_data}' token did not match ip.port / ip format", line_num))
            return None

        src_ip, src_port = src_data_split
        separator = next(tokens)

        if separator != ">":
            self.anomaly_list.append(FormatAnomaly(f"'{separator}' token did not match '>'", line_num))
            return None
        dst_data = next(tokens)

        if dst_data[-1] != ":":
            self.anomaly_list.append(FormatAnomaly(f"expected ':' at the end of '{dst_data}'", line_num))
            return None
        dst_data = dst_data[:-1]
        dst_data_split = self.get_ip_port(dst_data)
        if not dst_data_split:
            self.anomaly_list.append(FormatAnomaly(f"'{dst_data}' token did not match ip.port / ip format", line_num))
            return None
        dst_ip, dst_port = dst_data_split
        protocol = next(tokens)

        if protocol == "Flags":
            protocol = "TCP"
            raw_flags = next(tokens).strip("[],")
            flags = TCPFlag.from_tcpdump(raw_flags)
        else:
            flags = TCPFlag.NONE
            protocol = protocol.strip(",")

        return Packet(timestamp, src_ip, src_port, dst_ip, dst_port, protocol, flags)

    def print_anomalies(self):
        for anom in self.anomaly_list:
            print(anom)

    def export_packets(self):
        if not self.output_folder:
            return

        with open(f"{self.output_folder}\\packets.json", "w", encoding="utf-8") as f:
            json.dump(
                [p.to_json() for p in self.packets],
                f,
                indent=2
            )

    def export_profiles(self):
        if not self.output_folder:
            return

        with open(f"{self.output_folder}\\traffic_report.json", "w", encoding="utf-8") as f:
            json.dump(
                [profile.to_json() for profile in self.ip_data.values()],
                f,
                indent=2
            )

    def export_anomalies(self):
        if not self.output_folder:
            return

        with open(f"{self.output_folder}\\anomalies_report.json", "w", encoding="utf-8") as f:
            json.dump(
                [a.to_json() for a in self.anomaly_list],
                f,
                indent=2
            )


def time_to_sec(t: time) -> float:
    return t.hour * 3600 + t.minute * 60 + t.second + t.microsecond / 1_000_000


def parse_tcpflag(value: str) -> TCPFlag:
    try:
        return TCPFlag[value.upper()]
    except KeyError:
        valid = ", ".join(f.name for f in TCPFlag)
        raise argparse.ArgumentTypeError(
            f"Invalid TCP flag '{value}'. Valid values: {valid}"
        )


def build_arg_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description="Analyze tcpdump-like traffic logs and detect anomalies (pingsweep, portscan)."
    )
    p.add_argument(
        "input_file",
        help="Path to input traffic text file (tcpdump output)."
    )
    p.add_argument(
        "-o", "--output",
        dest="output_folder",
        default=None,
        help="Output folder to write JSON reports (packets, profiles, anomalies). If omitted, no files are written."
    )
    p.add_argument(
        "--ports-per-minute",
        type=int,
        default=5,
        help="Threshold for unique destination ports per 60 seconds to flag portscan (default: 5)."
    )
    p.add_argument(
        "--pings-per-minute",
        type=int,
        default=5,
        help="Threshold for unique destination IPs per 60 seconds to flag pingsweep (default: 5)."
    )
    p.add_argument(
        "--portscan-flags",
        type=parse_tcpflag,
        nargs="+",
        default=[TCPFlag.SYN],
        help=(
            "TCP flags to treat as portscan attempts. "
            "Examples: SYN | SYN FIN | SYN ACK. "
            "Default: SYN"
        ),
    )
    return p


if __name__ == '__main__':
    parser = build_arg_parser()
    args = parser.parse_args()

    if args.output_folder:
        os.makedirs(args.output_folder, exist_ok=True)

    analyzer = PacketAnalyzer(
        input_file=args.input_file,
        output_folder=args.output_folder,
        ports_per_minute=args.ports_per_minute,
        pings_per_minute=args.pings_per_minute,
        scan_flags=args.portscan_flags
    )
    analyzer.run()
