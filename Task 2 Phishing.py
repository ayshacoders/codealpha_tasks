import tkinter as tk
from tkinter import ttk, scrolledtext, messagebox
import threading
import datetime
from scapy.all import sniff, IP, TCP, UDP, conf

class NetworkSnifferApp:
    def __init__(self, root):
        self.root = root
        self.root.title("CodeAlpha Network Sniffer Engine")
        self.root.geometry("850x600")
        self.root.configure(bg="#1e1e2e")
        
        # State variables
        self.is_sniffing = False
        self.sniffer_thread = None
        
        # Configure Scapy for Windows Layer 3 socket access
        conf.L3socket = conf.L3socket6

        self.setup_ui()

    def setup_ui(self):
        """Builds a modern, clean graphical interface frame."""
        # Custom Styling
        style = ttk.Style()
        style.theme_use("clam")
        style.configure("TButton", font=("Segoe UI", 10, "bold"), padding=6)
        
        # Top Control Panel
        control_frame = tk.Frame(self.root, bg="#252538", height=60)
        control_frame.pack(fill=tk.X, side=tk.TOP, padx=10, pady=10)
        
        self.start_btn = tk.Button(control_frame, text="▶ START SNIFFER", bg="#a6e3a1", fg="#11111b", 
                                   font=("Segoe UI", 10, "bold"), command=self.start_sniffing_thread)
        self.start_btn.pack(side=tk.LEFT, padx=15, pady=10)
        
        self.stop_btn = tk.Button(control_frame, text="■ STOP SNIFFER", bg="#f38ba8", fg="#11111b", 
                                  font=("Segoe UI", 10, "bold"), state=tk.DISABLED, command=self.stop_sniffing)
        self.stop_btn.pack(side=tk.LEFT, padx=5, pady=10)
        
        self.status_label = tk.Label(control_frame, text="STATUS: IDLE", bg="#252538", fg="#cdd6f4", 
                                     font=("Segoe UI", 10, "bold"))
        self.status_label.pack(side=tk.RIGHT, padx=20)

        # Real-time Telemetry Data Window
        display_frame = tk.Frame(self.root, bg="#1e1e2e")
        display_frame.pack(fill=tk.BOTH, expand=True, padx=10, pady=5)
        
        log_label = tk.Label(display_frame, text="Captured Packets Live Stream:", bg="#1e1e2e", fg="#cdd6f4", font=("Segoe UI", 11, "bold"))
        log_label.pack(anchor=tk.W, pady=2)
        
        self.text_area = scrolledtext.ScrolledText(display_frame, bg="#11111b", fg="#a6e3a1", 
                                                   insertbackground="white", font=("Consolas", 10), state=tk.DISABLED)
        self.text_area.pack(fill=tk.BOTH, expand=True)

    def packet_callback(self, packet):
        """Callback engine executed automatically for each captured packet."""
        if not self.is_sniffing:
            return

        if packet.haslayer(IP):
            ip_layer = packet[IP]
            src_ip = ip_layer.src
            dst_ip = ip_layer.dst
            
            # Determine Protocol and Details
            proto = "OTHER"
            ports = ""
            if packet.haslayer(TCP):
                proto = "TCP"
                ports = f" | Ports: {packet[TCP].sport} -> {packet[TCP].dport}"
            elif packet.haslayer(UDP):
                proto = "UDP"
                ports = f" | Ports: {packet[UDP].sport} -> {packet[UDP].dport}"
                
            # Preview plain-text string payloads cleanly
            payload_preview = "None"
            raw_payload = bytes(packet.lastlayer())
            if raw_payload:
                payload_preview = ''.join(chr(b) if 32 <= b < 127 else '.' for b in raw_payload[:50])

            # Format entry
            timestamp = datetime.datetime.now().strftime("%H:%M:%S")
            log_entry = f"[{timestamp}] {proto:5} | {src_ip} -> {dst_ip}{ports} | Size: {len(packet)}B | Data: {payload_preview}\n"
            
            # Insert safely back to main GUI display loop
            self.root.after(0, self.update_display, log_entry)

    def update_display(self, log_entry):
        """Safely updates the text view container component."""
        self.text_area.config(state=tk.NORMAL)
        self.text_area.insert(tk.END, log_entry)
        self.text_area.see(tk.END)  # Auto-scroll to bottom
        self.text_area.config(state=tk.DISABLED)

    def sniffer_loop(self):
        """Background thread worker loop execution."""
        try:
            sniff(prn=self.packet_callback, store=0)
        except PermissionError:
            self.root.after(0, self.handle_error, "Permission Denied. Please run terminal as Administrator.")
        except Exception as e:
            self.root.after(0, self.handle_error, f"Sniffer Error: {str(e)}")

    def start_sniffing_thread(self):
        """Spawns background capture task without blocking interface frames."""
        self.is_sniffing = True
        self.start_btn.config(state=tk.DISABLED)
        self.stop_btn.config(state=tk.NORMAL)
        self.status_label.config(text="STATUS: SNIFFING ACTIVE...", fg="#a6e3a1")
        
        # Launch tracking loop as a background daemon worker thread
        self.sniffer_thread = threading.Thread(target=self.sniffer_loop, daemon=True)
        self.sniffer_thread.start()

    def stop_sniffing(self):
        """Halts telemetry captures gracefully."""
        self.is_sniffing = False
        self.start_btn.config(state=tk.NORMAL)
        self.stop_btn.config(state=tk.DISABLED)
        self.status_label.config(text="STATUS: STOPPED/IDLE", fg="#f38ba8")

    def handle_error(self, message):
        self.stop_sniffing()
        messagebox.showerror("System Guard Notice", message)

if __name__ == "__main__":
    root = tk.Tk()
    app = NetworkSnifferApp(root)
    root.mainloop()