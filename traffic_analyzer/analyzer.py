import json
from datetime import time, datetime
from .models import TCPFlag, Packet, IPProfile
from .anomalies import TrafficAnomaly, FormatAnomaly, PortscanAnomaly, PingSweepAnomaly
from collections.abc import Callable


def time_to_sec(t: time) -> float:
    return t.hour * 3600 + t.minute * 60 + t.second + t.microsecond / 1_000_000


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
