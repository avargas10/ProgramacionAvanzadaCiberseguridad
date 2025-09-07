#!/usr/bin/env python3
"""
Ejemplos de Análisis de Red con Scapy
=====================================

Este archivo demuestra diferentes técnicas de análisis de red usando Scapy
para pentesting, monitoreo y análisis de seguridad.

Propósito: Enseñar análisis de red y detección de vulnerabilidades
Entrada esperada: Direcciones IP y puertos objetivo
Salida esperada: Información de red, paquetes capturados y análisis de seguridad

Autor: Profesor de Ciberseguridad
Fecha: 2024

Requisitos: pip install scapy
Nota: Requiere permisos de administrador para capturar paquetes
"""

import time
import socket
from typing import List, Dict, Tuple, Optional
from scapy.all import *
from scapy.layers.inet import IP, ICMP, TCP, UDP
from scapy.layers.l2 import Ether, ARP

class NetworkScanner:
    """
    Clase para realizar análisis de red con Scapy
    """
    
    def __init__(self):
        self.results = []
        self.verbose = True
    
    def ping_sweep(self, network: str) -> List[str]:
        """
        Realiza un ping sweep para descubrir hosts activos
        
        Entrada esperada: network="192.168.1.0/24"
        Salida esperada: Lista de IPs que responden al ping
        """
        print(f"🔍 Realizando ping sweep en {network}...")
        
        # Crear paquete ICMP
        packet = IP(dst=network)/ICMP()
        
        # Enviar paquetes y capturar respuestas
        answered, unanswered = sr(packet, timeout=2, verbose=False)
        
        active_hosts = []
        for sent, received in answered:
            host_ip = received[IP].src
            active_hosts.append(host_ip)
            if self.verbose:
                print(f"✅ Host activo: {host_ip}")
        
        print(f"📊 Total de hosts activos: {len(active_hosts)}")
        return active_hosts
    
    def port_scan(self, target_ip: str, ports: List[int]) -> Dict[int, str]:
        """
        Escanea puertos en un host específico
        
        Entrada esperada: target_ip="192.168.1.1", ports=[22, 80, 443, 8080]
        Salida esperada: Diccionario con puertos abiertos y su estado
        """
        print(f"🔍 Escaneando puertos en {target_ip}...")
        
        open_ports = {}
        
        for port in ports:
            # Crear paquete SYN
            packet = IP(dst=target_ip)/TCP(dport=port, flags="S")
            
            # Enviar paquete y esperar respuesta
            response = sr1(packet, timeout=1, verbose=False)
            
            if response is None:
                open_ports[port] = "Filtrado/Cerrado"
            elif response.haslayer(TCP):
                if response[TCP].flags == 18:  # SYN-ACK
                    open_ports[port] = "Abierto"
                    if self.verbose:
                        print(f"✅ Puerto {port} abierto")
                elif response[TCP].flags == 4:  # RST
                    open_ports[port] = "Cerrado"
                else:
                    open_ports[port] = "Filtrado"
        
        return open_ports
    
    def arp_scan(self, network: str) -> Dict[str, str]:
        """
        Realiza un escaneo ARP para descubrir hosts en la red local
        
        Entrada esperada: network="192.168.1.0/24"
        Salida esperada: Diccionario con IPs y MACs de hosts activos
        """
        print(f"🔍 Realizando escaneo ARP en {network}...")
        
        # Crear paquete ARP
        packet = Ether(dst="ff:ff:ff:ff:ff:ff")/ARP(pdst=network)
        
        # Enviar paquetes y capturar respuestas
        answered, unanswered = srp(packet, timeout=2, verbose=False)
        
        hosts = {}
        for sent, received in answered:
            ip = received[ARP].psrc
            mac = received[ARP].hwsrc
            hosts[ip] = mac
            if self.verbose:
                print(f"✅ {ip} -> {mac}")
        
        print(f"📊 Total de hosts encontrados: {len(hosts)}")
        return hosts
    
    def detect_os_fingerprint(self, target_ip: str) -> Optional[str]:
        """
        Intenta detectar el sistema operativo del host objetivo
        
        Entrada esperada: target_ip="192.168.1.1"
        Salida esperada: Sistema operativo detectado o None
        """
        print(f"🔍 Detectando OS de {target_ip}...")
        
        # Enviar diferentes tipos de paquetes para análisis
        packets = [
            IP(dst=target_ip)/ICMP(),
            IP(dst=target_ip)/TCP(dport=80, flags="S"),
            IP(dst=target_ip)/TCP(dport=443, flags="S"),
            IP(dst=target_ip)/UDP(dport=53)
        ]
        
        responses = []
        for packet in packets:
            response = sr1(packet, timeout=2, verbose=False)
            if response:
                responses.append(response)
        
        # Análisis básico de fingerprinting
        if responses:
            # Analizar TTL
            ttl = responses[0][IP].ttl
            if ttl <= 64:
                os_guess = "Linux/Unix"
            elif ttl <= 128:
                os_guess = "Windows"
            else:
                os_guess = "Router/Cisco"
            
            print(f"🎯 OS detectado (TTL={ttl}): {os_guess}")
            return os_guess
        
        return None
    
    def capture_packets(self, interface: str, count: int = 10) -> List[Packet]:
        """
        Captura paquetes de red en una interfaz específica
        
        Entrada esperada: interface="eth0", count=10
        Salida esperada: Lista de paquetes capturados
        """
        print(f"📡 Capturando {count} paquetes en {interface}...")
        
        try:
            # Capturar paquetes
            packets = sniff(iface=interface, count=count)
            
            print(f"✅ Capturados {len(packets)} paquetes")
            return packets
            
        except Exception as e:
            print(f"❌ Error capturando paquetes: {e}")
            return []
    
    def analyze_traffic(self, packets: List[Packet]) -> Dict[str, int]:
        """
        Analiza el tráfico capturado y genera estadísticas
        
        Entrada esperada: Lista de paquetes capturados
        Salida esperada: Diccionario con estadísticas de tráfico
        """
        print("📊 Analizando tráfico capturado...")
        
        stats = {
            'total_packets': len(packets),
            'tcp_packets': 0,
            'udp_packets': 0,
            'icmp_packets': 0,
            'http_packets': 0,
            'https_packets': 0,
            'unique_ips': set()
        }
        
        for packet in packets:
            # Contar por protocolo
            if packet.haslayer(TCP):
                stats['tcp_packets'] += 1
                # Detectar HTTP/HTTPS
                if packet.haslayer(Raw):
                    payload = packet[Raw].load.decode('utf-8', errors='ignore').lower()
                    if 'http' in payload:
                        stats['http_packets'] += 1
            elif packet.haslayer(UDP):
                stats['udp_packets'] += 1
            elif packet.haslayer(ICMP):
                stats['icmp_packets'] += 1
            
            # Contar IPs únicas
            if packet.haslayer(IP):
                stats['unique_ips'].add(packet[IP].src)
                stats['unique_ips'].add(packet[IP].dst)
        
        # Convertir set a int
        stats['unique_ips'] = len(stats['unique_ips'])
        
        # Mostrar estadísticas
        print(f"📈 Estadísticas de tráfico:")
        print(f"  Total de paquetes: {stats['total_packets']}")
        print(f"  Paquetes TCP: {stats['tcp_packets']}")
        print(f"  Paquetes UDP: {stats['udp_packets']}")
        print(f"  Paquetes ICMP: {stats['icmp_packets']}")
        print(f"  Paquetes HTTP: {stats['http_packets']}")
        print(f"  IPs únicas: {stats['unique_ips']}")
        
        return stats
    
    def detect_port_scans(self, packets: List[Packet]) -> List[Dict[str, any]]:
        """
        Detecta posibles escaneos de puertos en el tráfico
        
        Entrada esperada: Lista de paquetes capturados
        Salida esperada: Lista de posibles escaneos detectados
        """
        print("🔍 Detectando posibles escaneos de puertos...")
        
        # Agrupar paquetes por IP origen
        ip_packets = {}
        for packet in packets:
            if packet.haslayer(IP) and packet.haslayer(TCP):
                src_ip = packet[IP].src
                dst_port = packet[TCP].dport
                
                if src_ip not in ip_packets:
                    ip_packets[src_ip] = []
                ip_packets[src_ip].append(dst_port)
        
        # Detectar escaneos (múltiples puertos desde la misma IP)
        scans = []
        for src_ip, ports in ip_packets.items():
            if len(set(ports)) > 5:  # Más de 5 puertos únicos
                scan_info = {
                    'source_ip': src_ip,
                    'ports_scanned': len(set(ports)),
                    'unique_ports': list(set(ports))[:10]  # Primeros 10 puertos
                }
                scans.append(scan_info)
                print(f"⚠️  Posible escaneo detectado desde {src_ip}: {len(set(ports))} puertos")
        
        return scans
    
    def create_custom_packet(self, target_ip: str, target_port: int) -> Packet:
        """
        Crea un paquete personalizado para pruebas
        
        Entrada esperada: target_ip="192.168.1.1", target_port=80
        Salida esperada: Paquete TCP personalizado
        """
        print(f"🔧 Creando paquete personalizado para {target_ip}:{target_port}...")
        
        # Crear paquete TCP con flags personalizados
        packet = IP(dst=target_ip)/TCP(
            dport=target_port,
            flags="S",  # SYN
            seq=1000,
            ack=0,
            window=8192
        )
        
        print(f"📦 Paquete creado: {packet.summary()}")
        return packet
    
    def send_custom_packet(self, packet: Packet) -> Optional[Packet]:
        """
        Envía un paquete personalizado y captura la respuesta
        
        Entrada esperada: Paquete personalizado
        Salida esperada: Respuesta del servidor o None
        """
        print("📤 Enviando paquete personalizado...")
        
        try:
            response = sr1(packet, timeout=3, verbose=False)
            if response:
                print(f"📥 Respuesta recibida: {response.summary()}")
                return response
            else:
                print("❌ No se recibió respuesta")
                return None
        except Exception as e:
            print(f"❌ Error enviando paquete: {e}")
            return None

def demonstrate_network_scanning():
    """
    Función principal para demostrar análisis de red
    
    Entrada esperada: Ninguna
    Salida esperada: Demostración completa de análisis de red
    """
    print("=" * 60)
    print("DEMOSTRACIÓN DE ANÁLISIS DE RED CON SCAPY")
    print("=" * 60)
    
    scanner = NetworkScanner()
    
    # Nota: Estos ejemplos usan IPs de ejemplo
    # En un entorno real, usar IPs de tu red local
    
    print("\n⚠️  NOTA: Estos ejemplos usan IPs de ejemplo.")
    print("En un entorno real, usar IPs de tu red local.")
    print("Requiere permisos de administrador para capturar paquetes.")
    
    # 1. Ping sweep
    print("\n1. PING SWEEP")
    print("-" * 40)
    # Usar red de ejemplo (no ejecutar en producción)
    # active_hosts = scanner.ping_sweep("127.0.0.1/32")
    
    # 2. Escaneo de puertos
    print("\n2. ESCANEO DE PUERTOS")
    print("-" * 40)
    # Ejemplo con localhost
    target_ip = "127.0.0.1"
    ports = [22, 80, 443, 8080, 3306]
    # open_ports = scanner.port_scan(target_ip, ports)
    
    # 3. Escaneo ARP
    print("\n3. ESCANEO ARP")
    print("-" * 40)
    # Ejemplo con red local
    # arp_hosts = scanner.arp_scan("192.168.1.0/24")
    
    # 4. Detección de OS
    print("\n4. DETECCIÓN DE OS")
    print("-" * 40)
    # os_detected = scanner.detect_os_fingerprint("127.0.0.1")
    
    # 5. Creación de paquetes personalizados
    print("\n5. PAQUETES PERSONALIZADOS")
    print("-" * 40)
    custom_packet = scanner.create_custom_packet("127.0.0.1", 80)
    # response = scanner.send_custom_packet(custom_packet)
    
    # 6. Captura de paquetes (comentado para evitar errores)
    print("\n6. CAPTURA DE PAQUETES")
    print("-" * 40)
    print("⚠️  Captura de paquetes requiere permisos de administrador")
    print("Descomenta las siguientes líneas para probar:")
    print("# packets = scanner.capture_packets('lo', 5)")
    print("# stats = scanner.analyze_traffic(packets)")
    print("# scans = scanner.detect_port_scans(packets)")
    
    print("\n" + "=" * 60)
    print("RECOMENDACIONES DE SEGURIDAD DE RED:")
    print("=" * 60)
    print("1. Siempre obtén autorización antes de escanear redes")
    print("2. Usa herramientas de red solo en entornos controlados")
    print("3. Implementa monitoreo de red para detectar escaneos")
    print("4. Configura firewalls para bloquear tráfico no autorizado")
    print("5. Usa IDS/IPS para detectar actividades sospechosas")
    print("6. Documenta todas las actividades de pentesting")
    print("7. Respeta las políticas de uso aceptable de la red")
    print("8. Considera el impacto en el rendimiento de la red")

if __name__ == "__main__":
    demonstrate_network_scanning()
