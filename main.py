import typing
from datetime import time, datetime
from collections.abc import Callable
import json

PORT_NUM_THRESHOLD = 10

# TODO: 1. test with new data for pingsweep and portscan
# TODO: 2. make class for anomaly and inherit for missing line / more (?)
# TODO: 3. enum for flags
# TODO: 4. test for syn DOS
# TODO: 5. what to do with missing data - report or collect data?
# TODO: 6. make report
# TODO: 7. missing data per protocol (future work)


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

    def is_syn_only(self) -> bool:
        return self.flags == "S"

    def is_ack_only(self) -> bool:
        return self.flags == "." or self.flags == "A"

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

    def to_json(self) -> dict:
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
                self.packets.append(self.parse_packet(line, line_num))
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

    def exceeds_threshold(self, packets: list[Packet], max_packets: int, window_seconds: int, key: Callable) -> bool:
        timestamps = sorted(p.timestamp for p in packets)

        start = 0
        for end in range(len(timestamps)):
            while timestamps[end] - timestamps[start] > window_seconds:
                start += 1

            if (end - start + 1) > max_packets:
                if len(list({key(x): x for x in packets[start:end+1]}.values())) > max_packets:
                    return True

        return False

    def detect_portscan_on_ip(self, targeted_ip: str) -> list:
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
            if self.exceeds_threshold(src_ips_to_packets[ip], 5, 1, lambda p: p.dst_port):
                sus_ips.append(ip)
        return sus_ips

    def detect_pingsweep_from_ip(self, ip: str) -> set:
        # TODO make sure diff dsts
        ip_profile = self.ip_data[ip]
        ips_pinged = set()
        ping_packets = []
        for pack in ip_profile.src_packets:
            ips_pinged.add(pack.dst_ip)
            ping_packets.append(pack)

        if self.exceeds_threshold(ping_packets, 5, 1, lambda p: p.dst_ip):
            return ips_pinged
        return None

    def report(self, output=None):
        pass

    def detect_anomalies(self):
        pass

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
        print(timestamp_token)
        try:
            timestamp = datetime.strptime(timestamp_token, "%H:%M:%S.%f").time()
            ip_keyword = next(tokens)
        except ValueError:
            self.err_list.append((line_num, f"{timestamp_token} token did not match timestamp format"))
            timestamp = None
            ip_keyword = timestamp_token

        print(ip_keyword)
        if ip_keyword != "IP" and ip_keyword != "IP6":
            self.err_list.append((line_num, f"{ip_keyword} token did not match 'IP'"))
            src_data = ip_keyword
        else:
            src_data = next(tokens)
        print(src_data)
        src_data_split = self.get_ip_port(src_data)
        if not src_data_split:
            self.err_list.append((line_num, f"{src_data} token did not match ip.port / ip format"))
            src_ip, src_port = "", ""
            separator = src_data
        else:
            src_ip, src_port = src_data_split
            separator = next(tokens)

        if separator != ">":
            self.err_list.append((line_num, f"{separator} token did not match '>'"))
            dst_data = separator
        else:
            dst_data = next(tokens)

        print(f"line_num: {line_num}, dst_data: {dst_data}")
        if dst_data[-1] != ":":
            self.err_list.append((line_num, f"expected ':' at the end"))
        else:
            dst_data = dst_data[:-1]
        dst_data_split = self.get_ip_port(dst_data)
        if not dst_data_split:
            self.err_list.append((line_num, f"{dst_data} token did not match ip.port / ip format"))
            dst_ip, dst_port = "", ""
            protocol = dst_data
        else:
            dst_ip, dst_port = dst_data_split
            protocol = next(tokens)

        if protocol == "Flags":
            protocol = "TCP"
            flags = next(tokens).strip("[],")
        else:
            flags = ""
            protocol = protocol.strip(",")

        return Packet(timestamp, src_ip, src_port, dst_ip, dst_port, protocol, flags)



    # def parse_packet(self, packet_line: str, line_num: int) -> Packet:
    #     # TODO: deal with broken lines, i.e. no IP
    #     header = packet_line.split(": ")[0]
    #     info = " ".join(packet_line.split(": ")[1:])
    #     if " IP6 " in header:
    #         timestamp, addr_data = header.split(" IP6 ")
    #     elif " IP " in header:
    #         timestamp, addr_data = header.split(" IP ")
    #     else:
    #         timestamp = header.split(" ")[0]
    #         addr_data = " ".join(header.split(" ")[1:])
    #         self.err_list.append((line_num, "IP keyword missing"))
    #
    #     src, dst = addr_data.split(" > ")
    #
    #     src_ip, src_port = self.get_ip_port(src)
    #     dst_ip, dst_port = self.get_ip_port(dst)
    #
    #     protocol, flags = self.get_protocol(info)
    #     return Packet(time.fromisoformat(timestamp), src_ip, src_port, dst_ip, dst_port, protocol, flags)

    def get_protocol(self, info: str) -> (str, str):
        protocol = info.split(" ")[0]
        if protocol == "Flags":
            return "TCP", info.split(" ")[1].strip("[],")
        return protocol.strip("[],"), None


def time_to_sec(t: time) -> float:
    return t.hour * 3600 + t.minute * 60 + t.second + t.microsecond / 1_000_000


if __name__ == '__main__':
    analyzer = PacketAnalyzer('input.txt', "output")
    analyzer.parse()
    analyzer.analyze()
    print(analyzer.err_list)
