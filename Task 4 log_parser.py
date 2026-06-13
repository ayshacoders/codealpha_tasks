import re
from collections import Counter

def generate_mock_traffic_log():
    """Generates a dummy log file to parse if you don't pass a live file path."""
    log_file = "network_traffic.log"
    mock_entries = [
        "[12:01:05] TCP | 192.168.1.5 -> 104.244.42.1 | Size: 512B\n",
        "[12:01:06] UDP | 192.168.1.5 -> 8.8.8.8 | Size: 64B\n",
        "[12:01:08] TCP | 104.244.42.1 -> 192.168.1.5 | Size: 1024B\n",
        "[12:01:10] TCP | 192.168.1.12 -> 142.250.190.46 | Size: 256B\n",
        "[12:01:12] TCP | 192.168.1.5 -> 104.244.42.1 | Size: 128B\n"
    ]
    with open(log_file, "w") as f:
        f.writelines(mock_entries)
    return log_file

def parse_network_logs():
    print("=" * 60)
    print("         CODEALPHA TRAFFIC LOG PARSER ENGINE: TASK 4       ")
    print("=" * 60)
    
    log_path = generate_mock_traffic_log()
    print(f"[+] Opening packet source log file target: {log_path}\n")

    ip_counter = Counter()
    total_packets = 0

    # Regular expression pattern to pull out IP structures
    ip_pattern = r'(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})'

    with open(log_path, "r") as file:
        for line in file:
            total_packets += 1
            # Extract all IPs found in the log line (Source and Destination)
            found_ips = re.findall(ip_pattern, line)
            
            if found_ips:
                source_ip = found_ips[0]
                # Increment connection count tracker for this IP
                ip_counter[source_ip] += 1

    # Print a structured analysis report
    print(f"--- PARSING REPORT SUMMARY ---")
    print(f"Total Logged Packets Analyzed: {total_packets}")
    print(f"Unique Active Communicators:   {len(ip_counter)}")
    print("\n--- TRAFFIC VOLUME BY SOURCE IP (Top Talkers) ---")
    
    for ip, count in ip_counter.most_common():
        print(f" [->] Host IP: {ip:<18} | Packets Sent: {count}")
    print("=" * 60)

if __name__ == "__main__":
    parse_network_logs()