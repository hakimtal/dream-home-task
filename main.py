from traffic_analyzer.analyzer import PacketAnalyzer
from traffic_analyzer.models import TCPFlag
import argparse
import os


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
