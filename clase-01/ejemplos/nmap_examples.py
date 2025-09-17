#!/usr/bin/env python3
"""
Ejemplos de Clases con Nmap
===========================

Este archivo contiene ejemplos de clases que utilizan python-nmap para
descubrimiento de red, análisis de puertos y monitoreo de servicios.

Propósito: Demostrar el uso de Nmap en ciberseguridad
Entrada esperada: Rangos de IP y puertos objetivo
Salida esperada: Reportes de red y análisis de servicios

Autor: Profesor de Ciberseguridad
Fecha: 2024
"""

import nmap
import json
import time
from typing import List, Dict, Optional, Any
from datetime import datetime

class NetworkScanner:
    """
    Clase para escaneo de red usando python-nmap
    
    python-nmap es un wrapper de Python para la herramienta Nmap,
    permitiendo control programático de escaneos de red.
    
    Casos de uso en ciberseguridad:
    - Descubrimiento de hosts y servicios
    - Análisis de vulnerabilidades
    - Monitoreo de cambios en la red
    - Inventarios de infraestructura
    """
    
    def __init__(self):
        """
        Inicializa el escáner de red
        """
        self.nm = nmap.PortScanner()
        self.scan_results = {}
        self.scan_history = []
    
    def discover_hosts(self, network: str) -> List[str]:
        """
        Descubre hosts activos en una red
        
        Entrada esperada: network="192.168.1.0/24"
        Salida esperada: Lista de IPs de hosts activos
        
        Ejemplo:
            scanner = NetworkScanner()
            hosts = scanner.discover_hosts("192.168.1.0/24")
        """
        print(f"🔍 Descubriendo hosts en {network}...")
        
        try:
            # Escaneo de descubrimiento de hosts
            self.nm.scan(hosts=network, arguments='-sn')
            
            active_hosts = []
            for host in self.nm.all_hosts():
                if self.nm[host].state() == 'up':
                    active_hosts.append(host)
                    print(f"✅ Host activo: {host}")
            
            print(f"📊 Total de hosts activos: {len(active_hosts)}")
            return active_hosts
            
        except Exception as e:
            print(f"❌ Error en descubrimiento: {e}")
            return []
    
    def scan_ports(self, target: str, ports: str = "1-1000") -> Dict[str, Any]:
        """
        Escanea puertos en un host específico
        
        Entrada esperada: target="192.168.1.1", ports="22,80,443,8080"
        Salida esperada: Diccionario con información de puertos
        
        Ejemplo:
            scanner = NetworkScanner()
            result = scanner.scan_ports("192.168.1.1", "22,80,443")
        """
        print(f"🔍 Escaneando puertos en {target}...")
        
        try:
            # Escaneo de puertos
            self.nm.scan(hosts=target, ports=ports, arguments='-sS -O -sV')
            
            if target in self.nm.all_hosts():
                host_info = self.nm[target]
                
                print(f"📊 Estado del host: {host_info.state()}")
                
                # Información de puertos
                open_ports = []
                for port in host_info['tcp']:
                    port_info = host_info['tcp'][port]
                    if port_info['state'] == 'open':
                        open_ports.append({
                            'port': port,
                            'state': port_info['state'],
                            'service': port_info['name'],
                            'version': port_info['version'],
                            'product': port_info['product']
                        })
                        print(f"✅ Puerto {port}: {port_info['name']} - {port_info['product']}")
                
                # Información del OS
                os_info = host_info.get('osmatch', [])
                if os_info:
                    print(f"🖥️  OS detectado: {os_info[0]['name']}")
                
                result = {
                    'host': target,
                    'state': host_info.state(),
                    'open_ports': open_ports,
                    'os_info': os_info,
                    'scan_time': datetime.now().isoformat()
                }
                
                self.scan_results[target] = result
                return result
            else:
                print(f"❌ Host {target} no encontrado")
                return {}
                
        except Exception as e:
            print(f"❌ Error en escaneo de puertos: {e}")
            return {}
    
    def scan_services(self, target: str, ports: str = "1-1000") -> Dict[str, Any]:
        """
        Escanea servicios y versiones en un host
        
        Entrada esperada: target="192.168.1.1", ports="22,80,443"
        Salida esperada: Información detallada de servicios
        
        Ejemplo:
            scanner = NetworkScanner()
            result = scanner.scan_services("192.168.1.1", "22,80,443")
        """
        print(f"🔍 Escaneando servicios en {target}...")
        
        try:
            # Escaneo de servicios con detección de versiones
            self.nm.scan(hosts=target, ports=ports, arguments='-sV -sC --script vuln')
            
            if target in self.nm.all_hosts():
                host_info = self.nm[target]
                services = []
                
                for port in host_info['tcp']:
                    port_info = host_info['tcp'][port]
                    if port_info['state'] == 'open':
                        service_info = {
                            'port': port,
                            'service': port_info['name'],
                            'version': port_info['version'],
                            'product': port_info['product'],
                            'extrainfo': port_info['extrainfo'],
                            'cpe': port_info['cpe']
                        }
                        services.append(service_info)
                        print(f"🔧 Puerto {port}: {port_info['name']} {port_info['version']}")
                
                result = {
                    'host': target,
                    'services': services,
                    'scan_time': datetime.now().isoformat()
                }
                
                return result
            else:
                return {}
                
        except Exception as e:
            print(f"❌ Error en escaneo de servicios: {e}")
            return {}
    
    def scan_vulnerabilities(self, target: str) -> Dict[str, Any]:
        """
        Escanea vulnerabilidades conocidas en un host
        
        Entrada esperada: target="192.168.1.1"
        Salida esperada: Lista de vulnerabilidades detectadas
        
        Ejemplo:
            scanner = NetworkScanner()
            result = scanner.scan_vulnerabilities("192.168.1.1")
        """
        print(f"🔍 Escaneando vulnerabilidades en {target}...")
        
        try:
            # Escaneo de vulnerabilidades
            self.nm.scan(hosts=target, arguments='--script vuln')
            
            if target in self.nm.all_hosts():
                host_info = self.nm[target]
                vulnerabilities = []
                
                # Buscar scripts de vulnerabilidades
                for port in host_info['tcp']:
                    port_info = host_info['tcp'][port]
                    if 'script' in port_info:
                        for script_name, script_output in port_info['script'].items():
                            if 'vuln' in script_name.lower():
                                vulnerabilities.append({
                                    'port': port,
                                    'script': script_name,
                                    'output': script_output
                                })
                                print(f"⚠️  Vulnerabilidad en puerto {port}: {script_name}")
                
                result = {
                    'host': target,
                    'vulnerabilities': vulnerabilities,
                    'scan_time': datetime.now().isoformat()
                }
                
                return result
            else:
                return {}
                
        except Exception as e:
            print(f"❌ Error en escaneo de vulnerabilidades: {e}")
            return {}
    
    def create_network_inventory(self, network: str) -> Dict[str, Any]:
        """
        Crea un inventario completo de la red
        
        Entrada esperada: network="192.168.1.0/24"
        Salida esperada: Inventario completo de la red
        
        Ejemplo:
            scanner = NetworkScanner()
            inventory = scanner.create_network_inventory("192.168.1.0/24")
        """
        print(f"📋 Creando inventario de red {network}...")
        
        inventory = {
            'network': network,
            'scan_time': datetime.now().isoformat(),
            'hosts': []
        }
        
        # Descubrir hosts
        active_hosts = self.discover_hosts(network)
        
        for host in active_hosts:
            print(f"🔍 Analizando host {host}...")
            
            # Escanear puertos y servicios
            port_info = self.scan_ports(host)
            service_info = self.scan_services(host)
            
            host_data = {
                'ip': host,
                'ports': port_info.get('open_ports', []),
                'services': service_info.get('services', []),
                'os': port_info.get('os_info', [])
            }
            
            inventory['hosts'].append(host_data)
        
        print(f"📊 Inventario completado: {len(inventory['hosts'])} hosts")
        return inventory
    
    def export_results(self, data: Dict[str, Any], filename: str) -> None:
        """
        Exporta resultados a archivo JSON
        
        Entrada esperada: data=resultados_del_escaneo, filename="resultados.json"
        Salida esperada: Archivo JSON con los resultados
        
        Ejemplo:
            scanner = NetworkScanner()
            scanner.export_results(inventory, "inventario.json")
        """
        print(f"💾 Exportando resultados a {filename}...")
        
        try:
            with open(filename, 'w', encoding='utf-8') as f:
                json.dump(data, f, indent=2, ensure_ascii=False)
            print(f"✅ Resultados exportados a {filename}")
        except Exception as e:
            print(f"❌ Error exportando JSON: {e}")
    
    def monitor_network_changes(self, network: str, baseline_file: str) -> Dict[str, Any]:
        """
        Monitorea cambios en la red comparando con una línea base
        
        Entrada esperada: network="192.168.1.0/24", baseline_file="baseline.json"
        Salida esperada: Reporte de cambios detectados
        
        Ejemplo:
            scanner = NetworkScanner()
            changes = scanner.monitor_network_changes("192.168.1.0/24", "baseline.json")
        """
        print(f"📊 Monitoreando cambios en {network}...")
        
        # Crear inventario actual
        current_inventory = self.create_network_inventory(network)
        
        # Cargar línea base
        try:
            with open(baseline_file, 'r', encoding='utf-8') as f:
                baseline_inventory = json.load(f)
        except FileNotFoundError:
            print(f"⚠️  Archivo de línea base no encontrado: {baseline_file}")
            print("Creando nueva línea base...")
            self.export_results(current_inventory, baseline_file)
            return {'status': 'baseline_created', 'inventory': current_inventory}
        
        # Comparar inventarios
        changes = {
            'new_hosts': [],
            'removed_hosts': [],
            'new_services': [],
            'removed_services': [],
            'scan_time': datetime.now().isoformat()
        }
        
        # Encontrar hosts nuevos y removidos
        current_ips = {host['ip'] for host in current_inventory['hosts']}
        baseline_ips = {host['ip'] for host in baseline_inventory['hosts']}
        
        changes['new_hosts'] = list(current_ips - baseline_ips)
        changes['removed_hosts'] = list(baseline_ips - current_ips)
        
        # Mostrar cambios
        if changes['new_hosts']:
            print(f"🆕 Nuevos hosts: {changes['new_hosts']}")
        if changes['removed_hosts']:
            print(f"❌ Hosts removidos: {changes['removed_hosts']}")
        
        return changes

def demonstrate_nmap_examples():
    """
    Función para demostrar los ejemplos de Nmap
    
    Entrada esperada: Ninguna
    Salida esperada: Demostración de funcionalidades de Nmap
    """
    print("=" * 60)
    print("DEMOSTRACIÓN DE NMAP - DESCUBRIMIENTO DE RED")
    print("=" * 60)
    
    # Verificar que Nmap esté disponible
    try:
        scanner = NetworkScanner()
        version = scanner.nm.nmap_version()
        print(f"✅ Nmap versión: {version}")
    except Exception as e:
        print(f"❌ Error: Nmap no está disponible: {e}")
        print("Instala Nmap desde: https://nmap.org/download.html")
        return
    
    print("\n⚠️  NOTA: Estos ejemplos usan IPs de ejemplo.")
    print("En un entorno real, usar IPs de tu red local.")
    
    # Ejemplo 1: Descubrimiento de hosts
    print("\n1. DESCUBRIMIENTO DE HOSTS")
    print("-" * 40)
    print("Ejemplo de comandos que se ejecutarían:")
    print("  - nmap -sn 192.168.1.0/24")
    print("  - Descubrir hosts activos en la red")
    print("  - Identificar dispositivos conectados")
    
    # Ejemplo 2: Escaneo de puertos
    print("\n2. ESCANEO DE PUERTOS")
    print("-" * 40)
    print("Ejemplo de comandos que se ejecutarían:")
    print("  - nmap -sS -O -sV 192.168.1.1")
    print("  - Escanear puertos TCP")
    print("  - Detectar sistema operativo")
    print("  - Identificar versiones de servicios")
    
    # Ejemplo 3: Escaneo de servicios
    print("\n3. ESCANEO DE SERVICIOS")
    print("-" * 40)
    print("Ejemplo de comandos que se ejecutarían:")
    print("  - nmap -sV -sC 192.168.1.1")
    print("  - Detectar versiones de servicios")
    print("  - Ejecutar scripts de NSE")
    print("  - Obtener información detallada")
    
    # Ejemplo 4: Escaneo de vulnerabilidades
    print("\n4. ESCANEO DE VULNERABILIDADES")
    print("-" * 40)
    print("Ejemplo de comandos que se ejecutarían:")
    print("  - nmap --script vuln 192.168.1.1")
    print("  - Buscar vulnerabilidades conocidas")
    print("  - Identificar configuraciones inseguras")
    print("  - Generar reportes de seguridad")
    
    # Ejemplo 5: Inventario de red
    print("\n5. INVENTARIO DE RED")
    print("-" * 40)
    print("Ejemplo de funcionalidades:")
    print("  - Crear inventario completo de la red")
    print("  - Documentar todos los servicios")
    print("  - Exportar resultados a JSON")
    print("  - Monitorear cambios en el tiempo")
    
    print("\n" + "=" * 60)
    print("INFORMACIÓN SOBRE NMAP:")
    print("=" * 60)
    print("🔍 Nmap es la herramienta estándar para escaneo de red")
    print("🛡️  Permite descubrir hosts, puertos y servicios")
    print("🔧 Útil para análisis de vulnerabilidades")
    print("⚠️  Siempre obtén autorización antes de escanear")
    print("🎯 Ideal para inventarios y monitoreo de red")

if __name__ == "__main__":
    demonstrate_nmap_examples()
