# dream-home-task
## Usage

This tool analyzes **tcpdump-style traffic logs** to detect network anomalies.

Basic usage:

```bash
python main.py input.txt
```

With optional thresholds and JSON output:

```bash
python main.py input.txt \
  -o output \
  --ports-per-minute 5 \
  --pings-per-minute 5 \
  --portscan-flags SYN ACK
```

### Arguments

* **`input.txt`**
  Path to a tcpdump-style text file containing captured network traffic.

* **`-o / --output`**
  Output directory for JSON reports (`packets.json`, `traffic_report.json`, `anomalies_report.json`).
  If omitted, results are printed to stdout only.

* **`--ports-per-minute`**
  Number of unique destination ports contacted within 60 seconds to flag a **port scan**.

* **`--pings-per-minute`**
  Number of unique destination IPs contacted within 60 seconds to flag a **ping sweep**.

  ### Example Outputs
  Json outputs for the cases of the given input, portscan xas and pingsweep case are in the folders: output, portscan_output and pingsweep output respectively.

* **`--portscan-flags`**
  TCP flags to consider as scan attempts (e.g. `SYN`).
  Defaults to `SYN`.

