import pandas as pd
import numpy as np
import pyshark 
import time

# Initialize packet capture on the specified network interface
cap = pyshark.LiveCapture(interface='Wi-Fi') 

# Prepare a list to accumulate relevant packet data
packet_list = []
url = "https://www.abc.net.au"
url_name = "abc.net.au"

# Set capture duration in seconds
capture_duration = 10  # <-- Change this value as needed
start_time = time.time()

# Begin continuous packet sniffing
for packet in cap.sniff_continuously():
    # Break loop if capture duration has passed
    if time.time() - start_time > capture_duration:
        break

    # Verify the packet contains an IP layer
    if 'ip' in packet:

        packet_dict = {}

        # Retrieve IP layer information
        ip_layer = packet['ip']
        packet_dict['ip.src'] = ip_layer.src
        packet_dict['ip.dst'] = ip_layer.dst
        packet_dict['ip.proto'] = ip_layer.proto

        packet_dict['highest_layer'] = packet.highest_layer
        packet_dict['length'] = packet.length
        packet_dict['number'] = packet.number
        packet_dict['sniff_time'] = packet.sniff_time
        packet_dict['sniff_timestamp'] = packet.sniff_timestamp

        if 'dns' in packet:
            # Extract DNS details if available
            dns_layer = packet['dns']
            packet_dict['dns.id'] = dns_layer.id
            packet_dict['dns.flags.response'] = dns_layer.flags_response
            packet_dict['dns.qry.name'] = dns_layer.qry_name
            try: 
                packet_dict['dns.resp.name'] = dns_layer.resp_name
            except:
                packet_dict['dns.resp.name'] = ""
            packet_dict['dns.qry.type'] = dns_layer.qry_type
            packet_dict['dns.qry.class'] = dns_layer.qry_class
            packet_dict['dns.count.queries'] = dns_layer.count_queries
            packet_dict['dns.count.answers'] = dns_layer.count_answers
            packet_dict['dns.count.authority'] = dns_layer.count_auth_rr
            packet_list.append(packet_dict)
            df = pd.DataFrame(packet_list)
            df.to_csv(f"Sniff_{url_name}_2.csv")
            continue

        if 'tcp' in packet:
            # Retrieve TCP-specific attributes
            tcp_layer = packet['tcp']
            packet_dict['tcp.srcport'] = tcp_layer.srcport
            packet_dict['tcp.dstport'] = tcp_layer.dstport
            packet_dict['tcp.flags'] = tcp_layer.flags
            packet_dict['tcp.seq'] = tcp_layer.seq
            packet_dict['tcp.ack'] = tcp_layer.ack

        if 'tls' in packet:
            # Store TLS layer as string for reference
            tls_layer = packet['tls']
            packet_dict['tls'] = str(tls_layer)

            packet_list.append(packet_dict)
            df = pd.DataFrame(packet_list)
            df.to_csv(f"Sniff_{url_name}_2.csv")

# Terminate capture session
cap.close()