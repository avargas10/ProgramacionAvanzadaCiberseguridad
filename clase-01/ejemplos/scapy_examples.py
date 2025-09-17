#!/usr/bin/env python3
"""
Ejemplos de Clases con Scapy
============================

Este archivo contiene ejemplos de clases que utilizan Scapy para análisis de red,
pentesting y monitoreo de seguridad.

Propósito: Demostrar el uso de Scapy en ciberseguridad
Entrada esperada: Direcciones IP y puertos objetivo
Salida esperada: Análisis de red y paquetes capturados

Autor: Profesor de Ciberseguridad
Fecha: 2024
"""

from scapy.all import *
import time
from typing import List, Dict, Optional

class NetworkAnalyzer:
    """
    Clase para análisis de red usando Scapy
    
    Scapy es una biblioteca de Python para manipular paquetes de red a bajo nivel.
    Permite crear, enviar, capturar y analizar paquetes de red.
    
    Casos de uso en ciberseguridad:
    - Pentesting y pruebas de penetración
    - Análisis de tráfico de red
    - Detección de intrusiones
    - Pruebas de firewall e IDS
    """
    
    def __init__(self, interface: str = None):
        """
        Inicializa el analizador de red
        
        Args:
            interface: Interfaz de red a usar (opcional)
        """
        self.interface = interface
        self.captured_packets = []
    
    def ping_host(self, target_ip: str) -> bool:
        """
        Realiza un ping a un host específico
        
        Entrada esperada: target_ip="192.168.1.1"
        Salida esperada: True si el host responde, False en caso contrario
        
        Ejemplo:
            analyzer = NetworkAnalyzer()
            is_alive = analyzer.ping_host("8.8.8.8")
        """
        print(f"🔍 Haciendo ping a {target_ip}...")
        
        # Crear paquete ICMP
        packet = IP(dst=target_ip)/ICMP()
        
        # Enviar paquete y esperar respuesta
        response = sr1(packet, timeout=2, verbose=False)
        
        if response:
            print(f"✅ Host {target_ip} está activo")
            return True
        else:
            print(f"❌ Host {target_ip} no responde")
            return False
    
    def scan_ports(self, target_ip: str, ports: List[int]) -> Dict[int, str]:
        """
        Escanea puertos en un host específico
        
        Entrada esperada: target_ip="192.168.1.1", ports=[22, 80, 443, 8080]
        Salida esperada: Diccionario con estado de cada puerto
        
        Ejemplo:
            analyzer = NetworkAnalyzer()
            results = analyzer.scan_ports("192.168.1.1", [22, 80, 443])
        """
        print(f"🔍 Escaneando puertos en {target_ip}...")
        
        results = {}
        
        for port in ports:
            # Crear paquete SYN
            packet = IP(dst=target_ip)/TCP(dport=port, flags="S")
            
            # Enviar paquete y esperar respuesta
            response = sr1(packet, timeout=1, verbose=False)
            
            if response is None:
                results[port] = "Filtrado/Cerrado"
            elif response.haslayer(TCP):
                if response[TCP].flags == 18:  # SYN-ACK
                    results[port] = "Abierto"
                    print(f"✅ Puerto {port} abierto")
                elif response[TCP].flags == 4:  # RST
                    results[port] = "Cerrado"
                else:
                    results[port] = "Filtrado"
        
        return results
    
    def capture_traffic(self, count: int = 10) -> List[Packet]:
        """
        Captura tráfico de red
        
        Entrada esperada: count=10 (número de paquetes a capturar)
        Salida esperada: Lista de paquetes capturados
        
        Ejemplo:
            analyzer = NetworkAnalyzer()
            packets = analyzer.capture_traffic(5)
        """
        print(f"📡 Capturando {count} paquetes...")
        
        try:
            # Capturar paquetes
            packets = sniff(count=count, iface=self.interface)
            self.captured_packets.extend(packets)
            
            print(f"✅ Capturados {len(packets)} paquetes")
            return packets
            
        except Exception as e:
            print(f"❌ Error capturando paquetes: {e}")
            return []

class PacketCrafting:
    """
    Clase para crear paquetes personalizados con Scapy
    
    Útil para:
    - Pruebas de penetración
    - Simulación de ataques
    - Pruebas de firewall
    - Análisis de protocolos
    """
    
    def __init__(self):
        self.created_packets = []
    
    def create_icmp_packet(self, target_ip: str, message: str = "Hello") -> Packet:
        """
        Crea un paquete ICMP personalizado
        
        Entrada esperada: target_ip="192.168.1.1", message="Test"
        Salida esperada: Paquete ICMP creado
        
        Ejemplo:
            crafter = PacketCrafting()
            packet = crafter.create_icmp_packet("8.8.8.8", "Test message")
        """
        print(f"🔧 Creando paquete ICMP para {target_ip}...")
        
        # Crear paquete ICMP con payload personalizado
        packet = IP(dst=target_ip)/ICMP()/Raw(load=message.encode())
        
        self.created_packets.append(packet)
        print(f"✅ Paquete ICMP creado: {packet.summary()}")
        return packet
    
    def create_tcp_syn_flood(self, target_ip: str, target_port: int, count: int = 10) -> List[Packet]:
        """
        Crea múltiples paquetes SYN (para pruebas de laboratorio)
        
        Entrada esperada: target_ip="192.168.1.1", target_port=80, count=5
        Salida esperada: Lista de paquetes SYN creados
        
        Ejemplo:
            crafter = PacketCrafting()
            packets = crafter.create_tcp_syn_flood("192.168.1.1", 80, 5)
        """
        print(f"🔧 Creando {count} paquetes SYN para {target_ip}:{target_port}...")
        
        packets = []
        for i in range(count):
            # Crear paquete SYN con secuencia aleatoria
            packet = IP(dst=target_ip)/TCP(dport=target_port, flags="S", seq=1000+i)
            packets.append(packet)
        
        self.created_packets.extend(packets)
        print(f"✅ {len(packets)} paquetes SYN creados")
        return packets
    
    def send_packets(self, packets: List[Packet]) -> None:
        """
        Envía una lista de paquetes
        
        Entrada esperada: Lista de paquetes
        Salida esperada: Paquetes enviados
        
        Ejemplo:
            crafter = PacketCrafting()
            packets = crafter.create_tcp_syn_flood("192.168.1.1", 80, 3)
            crafter.send_packets(packets)
        """
        print(f"📤 Enviando {len(packets)} paquetes...")
        
        try:
            send(packets, verbose=False)
            print("✅ Paquetes enviados exitosamente")
        except Exception as e:
            print(f"❌ Error enviando paquetes: {e}")

def demonstrate_scapy_examples():
    """
    Función para demostrar los ejemplos de Scapy
    
    Entrada esperada: Ninguna
    Salida esperada: Demostración de funcionalidades de Scapy
    """
    print("=" * 60)
    print("DEMOSTRACIÓN DE SCAPY - ANÁLISIS DE RED")
    print("=" * 60)
    
    # Ejemplo 1: Análisis de red básico
    print("\n1. ANÁLISIS DE RED BÁSICO")
    print("-" * 40)
    
    analyzer = NetworkAnalyzer()
    
    # Ping a Google DNS
    is_alive = analyzer.ping_host("8.8.8.8")
    
    # Escaneo de puertos (ejemplo con localhost)
    ports = [22, 80, 443, 8080]
    results = analyzer.scan_ports("127.0.0.1", ports)
    
    print("\nResultados del escaneo:")
    for port, status in results.items():
        print(f"  Puerto {port}: {status}")
    
    # Ejemplo 2: Creación de paquetes personalizados
    print("\n2. CREACIÓN DE PAQUETES PERSONALIZADOS")
    print("-" * 40)
    
    crafter = PacketCrafting()
    
    # Crear paquete ICMP personalizado
    icmp_packet = crafter.create_icmp_packet("8.8.8.8", "Mensaje de prueba")
    
    # Crear paquetes SYN (para pruebas)
    syn_packets = crafter.create_tcp_syn_flood("127.0.0.1", 80, 3)
    
    print("\n" + "=" * 60)
    print("INFORMACIÓN SOBRE SCAPY:")
    print("=" * 60)
    print("📚 Scapy es una biblioteca poderosa para análisis de red")
    print("🔧 Permite crear, enviar y analizar paquetes de red")
    print("🛡️  Útil para pentesting y análisis de seguridad")
    print("⚠️  Requiere permisos de administrador para capturar paquetes")
    print("🎯 Ideal para pruebas de firewall e IDS")

if __name__ == "__main__":
    demonstrate_scapy_examples()
