from datetime import time
from collections.abc import Callable, Iterable
import json

PORT_NUM_THRESHOLD = 10


class Packet(object):
    # TODO: maybe class per protocol?
    def __init__(self, timestamp: time, src_ip: str, src_port: int, dst_ip: str, dst_port: int, protocol: str,
                 flags: str):
        self.timestamp = timestamp
        self.src_ip = src_ip
        self.src_port = src_port
        self.dst_ip = dst_ip
        self.dst_port = dst_port
        self.protocol = protocol
        self.flags = flags

    def is_syn_only(self):
        return self.flags == "S"

    def __repr__(self):
        return (
            f"\n"
            f"timestamp: {self.timestamp}\n"
            f"source IP: {self.src_ip}\n"
            f"source port: {self.src_port}\n"
            f"destination IP: {self.dst_ip}\n"
            f"destination port: {self.dst_port}\n"
            f"protocol: {self.protocol}\n"
            f"flags: {self.flags}\n"
        )

    def to_json(self):
        return {
            "timestamp": self.timestamp.isoformat() if self.timestamp else None,
            "src_ip": self.src_ip,
            "src_port": self.src_port,
            "dst_ip": self.dst_ip,
            "dst_port": self.dst_port,
            "protocol": self.protocol,
            "flags": self.flags,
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
        self.ports_src.add(pack.src_port)
        self.timestamps.append(pack.timestamp)
        self.src_packets.append(pack)

    def add_dst_data(self, pack: Packet):
        self.ports_dst.add(pack.dst_port)
        self.timestamps.append(pack.timestamp)
        self.dst_packets.append(pack)

    def get_ip_count(self):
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


class PacketAnalyzer(object):
    def __init__(self, input_file: str, output_folder: str = None):
        self.err_list = []
        self.ip_data = {}
        self.packets = []
        self.traffic_file: str = input_file
        self.output_folder = output_folder

    def parse(self):
        with open(self.traffic_file) as fp:
            line_num = 1
            for line in fp:
                try:
                    self.packets.append(self.parse_packet(line, line_num))
                except:
                    self.err_list.append(f"Unmatched pattern on line {line_num}")
                line_num += 1

        if self.output_folder:
            with open(f"{self.output_folder}\\parsing_output.json", "w", encoding="utf-8") as f:
                json.dump([p.to_json() for p in self.packets], f, indent=2)

        self.print_packets()

    def print_packets(self):
        for packet in self.packets:
            print(packet)

    def analyze(self):
        for packet in self.packets:
            self.add_ips_data(packet)

    def exceeds_threshold(self, packets, max_packets, window_seconds):
        timestamps = sorted(p.timestamp for p in packets)

        start = 0
        for end in range(len(timestamps)):
            while timestamps[end] - timestamps[start] > window_seconds:
                start += 1

            if (end - start + 1) > max_packets:
                return True

        return False

    def detect_portscan_on_ip(self, targeted_ip: str):
        # TODO make sure diff ports
        ip_profile = self.ip_data[targeted_ip]
        src_ips_to_packets = {}
        for pack in ip_profile.dst_packets:
            if pack.src_ip not in src_ips_to_packets:
                src_ips_to_packets[pack.src_ip] = []

            if pack.is_syn_only():
                src_ips_to_packets[pack.src_ip].append(pack)

        sus_ips = []
        for ip in src_ips_to_packets:
            if self.exceeds_threshold(src_ips_to_packets[ip], 5, 1):
                sus_ips.append(ip)
        return sus_ips

    def detect_pingsweep_from_ip(self, ip: str):
        # TODO make sure diff dsts
        ip_profile = self.ip_data[ip]
        ips_pinged = set()
        ping_packets = []
        for pack in ip_profile.src_packets:
            ips_pinged.add(pack.dst_ip)
            ping_packets.append(pack)

        if self.exceeds_threshold(ping_packets, 5, 1):
            return ips_pinged
        return None

    def report(self, output=None):
        pass

    def detect_anomalies(self):
        pass

    def _get_or_create_ip(self, ip_addr):
        if ip_addr not in self.ip_data:
            self.ip_data[ip_addr] = IPProfile(ip_addr)
        return self.ip_data[ip_addr]

    def add_ips_data(self, pack: Packet):
        self._get_or_create_ip(pack.src_ip).add_src_data(pack)
        self._get_or_create_ip(pack.dst_ip).add_dst_data(pack)

    def get_ip_port(self, addr: str):
        num_splits = len(addr.split("."))
        if num_splits == 4:
            return addr, None
        return addr.rsplit(".", 1)

    def parse_packet(self, packet_line: str, line_num: int):
        # TODO: deal with broken lines, i.e. no IP
        header = packet_line.split(": ")[0]
        info = " ".join(packet_line.split(": ")[1:])
        if " IP6 " in header:
            timestamp, addr_data = header.split(" IP6 ")
        elif " IP " in header:
            timestamp, addr_data = header.split(" IP ")
        else:
            timestamp = header.split(" ")[0]
            addr_data = " ".join(header.split(" ")[1:])
            self.err_list.append((line_num, "IP keyword missing"))

        src, dst = addr_data.split(" > ")

        src_ip, src_port = self.get_ip_port(src)
        dst_ip, dst_port = self.get_ip_port(dst)

        protocol, flags = self.get_protocol(info)
        return Packet(time.fromisoformat(timestamp), src_ip, src_port, dst_ip, dst_port, protocol, flags)

    def get_protocol(self, info: str):
        protocol = info.split(" ")[0]
        if protocol == "Flags":
            return "TCP", info.split(" ")[1].strip("[],")
        return protocol.strip("[],"), None

    # def get_protocol(self, info: str, line_num: int):
    #     # TODO: clean the parse
    #     head = info.lstrip()
    #
    #     explicit = (
    #         "UDP",
    #         "ICMP",
    #         "ICMP6",
    #         "GRE",
    #         "ESP",
    #         "AH",
    #         "IGMP",
    #         "ARP",
    #     )
    #
    #     for proto in explicit:
    #         if head.startswith(proto):
    #             return proto, None
    #
    #     tcp_markers = (
    #         "Flags [",
    #         "seq ",
    #         "ack ",
    #         "win ",
    #         "options [",
    #     )
    #
    #     is_tcp = any(m in info for m in tcp_markers)
    #
    #     if is_tcp:
    #         flags = None
    #         start = info.find("Flags [")
    #         if start != -1:
    #             start += len("Flags [")
    #             end = info.find("]", start)
    #             if end != -1:
    #                 flags = info[start:end]
    #
    #         if not flags:
    #             self.err_list.append((line_num, "TCP missing flags"))
    #         return "TCP", flags
    #
    #     self.err_list.append((line_num, "Unidentified Protocol"))
    #     return "UNIDENTIFIED", None


if __name__ == '__main__':
    analyzer = PacketAnalyzer('input.txt', "output")
    analyzer.parse()
    analyzer.analyze()
    print(analyzer.err_list)
