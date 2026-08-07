from scapy.all import ARP, Ether, srp
import socket
import sys

def get_hostname(ip):
    try:
        # socket.gethostbyaddr returns (hostname, aliaslist, ipaddrlist)
        hostname = socket.gethostbyaddr(ip)[0]
        return hostname
    except (socket.herror, socket.gaierror):
        return "Unknown"

def scan_network(ip_range):
    print(f"Scanning IP Range: {ip_range}...\n")
    
    # Create an ARP request packet targeting the IP range
    arp_request = ARP(pdst=ip_range)
    
    # Create an Ethernet broadcast frame (destination: ff:ff:ff:ff:ff:ff)
    ether_broadcast = Ether(dst="ff:ff:ff:ff:ff:ff")
    
    # Combine them: Stack the Ethernet frame on top of the ARP request
    packet = ether_broadcast / arp_request
    
    # Send the packet and wait for responses
    answered_list = srp(packet, timeout=2, verbose=False)[0]
    
    # Parse and print the replies
    print(f"{'IP Address':<20} | {'MAC Address':<20} | {'Hostname':<25}")
    print("-" * 75)
    
    for element in answered_list:
        ip = element[1].psrc      # IP of the responding device
        mac = element[1].hwsrc     # MAC of the responding device
        hostname = get_hostname(ip)
        print(f"{ip:<20} | {mac:<20} | {hostname:<25}")

if __name__ == "__main__":
    target_range = "Your Target IP Range Here"  # Replace with your desired IP range"
    
    try:
        scan_network(target_range)
    except PermissionError:
        print("[!] Error: You must run this script with sudo privileges to send raw packets.")
        sys.exit()
