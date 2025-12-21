from traffic_analyzer.models import TCPFlag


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
        self.src_to_ports = src_to_ports  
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