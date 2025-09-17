#!/usr/bin/env python3
"""
Ejemplos de Clases con Paramiko
===============================

Este archivo contiene ejemplos de clases que utilizan Paramiko para
conexiones SSH seguras, automatización remota y gestión de servidores.

Propósito: Demostrar el uso de Paramiko en ciberseguridad
Entrada esperada: Credenciales SSH y comandos remotos
Salida esperada: Ejecución remota de comandos y transferencia de archivos

Autor: Profesor de Ciberseguridad
Fecha: 2024
"""

import paramiko
import os
import time
from typing import List, Dict, Optional, Tuple
from io import StringIO

class SSHManager:
    """
    Clase para gestión de conexiones SSH usando Paramiko
    
    Paramiko es una implementación de SSH2 para Python que permite
    conexiones seguras a servidores remotos.
    
    Casos de uso en ciberseguridad:
    - Automatización de administración remota
    - Recopilación de logs distribuidos
    - Ejecución de comandos de diagnóstico
    - Creación de túneles seguros
    """
    
    def __init__(self, hostname: str, username: str, password: str = None, key_file: str = None):
        """
        Inicializa el gestor SSH
        
        Args:
            hostname: Dirección IP o hostname del servidor
            username: Nombre de usuario
            password: Contraseña (opcional si se usa clave)
            key_file: Ruta al archivo de clave privada (opcional)
        """
        self.hostname = hostname
        self.username = username
        self.password = password
        self.key_file = key_file
        self.client = None
        self.sftp = None
    
    def connect(self) -> bool:
        """
        Establece conexión SSH con el servidor
        
        Entrada esperada: Ninguna (usa credenciales del constructor)
        Salida esperada: True si la conexión es exitosa
        
        Ejemplo:
            ssh = SSHManager("192.168.1.100", "admin", "password")
            if ssh.connect():
                print("Conexión exitosa")
        """
        print(f"🔌 Conectando a {self.hostname}...")
        
        try:
            # Crear cliente SSH
            self.client = paramiko.SSHClient()
            self.client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
            
            # Conectar usando contraseña o clave
            if self.key_file and os.path.exists(self.key_file):
                # Usar clave privada
                key = paramiko.RSAKey.from_private_key_file(self.key_file)
                self.client.connect(
                    hostname=self.hostname,
                    username=self.username,
                    pkey=key,
                    timeout=10
                )
                print("✅ Conectado usando clave privada")
            else:
                # Usar contraseña
                self.client.connect(
                    hostname=self.hostname,
                    username=self.username,
                    password=self.password,
                    timeout=10
                )
                print("✅ Conectado usando contraseña")
            
            return True
            
        except paramiko.AuthenticationException:
            print("❌ Error de autenticación")
            return False
        except paramiko.SSHException as e:
            print(f"❌ Error SSH: {e}")
            return False
        except Exception as e:
            print(f"❌ Error de conexión: {e}")
            return False
    
    def execute_command(self, command: str) -> Tuple[int, str, str]:
        """
        Ejecuta un comando en el servidor remoto
        
        Entrada esperada: command="ls -la"
        Salida esperada: (código_salida, stdout, stderr)
        
        Ejemplo:
            ssh = SSHManager("192.168.1.100", "admin", "password")
            if ssh.connect():
                code, stdout, stderr = ssh.execute_command("whoami")
        """
        if not self.client:
            print("❌ No hay conexión SSH activa")
            return -1, "", "No hay conexión SSH activa"
        
        print(f"💻 Ejecutando comando: {command}")
        
        try:
            # Ejecutar comando
            stdin, stdout, stderr = self.client.exec_command(command)
            
            # Leer salida
            stdout_text = stdout.read().decode('utf-8')
            stderr_text = stderr.read().decode('utf-8')
            exit_code = stdout.channel.recv_exit_status()
            
            print(f"✅ Comando ejecutado (código: {exit_code})")
            if stdout_text:
                print(f"Salida: {stdout_text[:200]}...")
            
            return exit_code, stdout_text, stderr_text
            
        except Exception as e:
            print(f"❌ Error ejecutando comando: {e}")
            return -1, "", str(e)
    
    def get_system_info(self) -> Dict[str, str]:
        """
        Obtiene información del sistema remoto
        
        Entrada esperada: Ninguna
        Salida esperada: Diccionario con información del sistema
        
        Ejemplo:
            ssh = SSHManager("192.168.1.100", "admin", "password")
            if ssh.connect():
                info = ssh.get_system_info()
        """
        print("📊 Obteniendo información del sistema...")
        
        info = {}
        commands = {
            'hostname': 'hostname',
            'os': 'uname -a',
            'uptime': 'uptime',
            'memory': 'free -h',
            'disk': 'df -h',
            'processes': 'ps aux | head -10',
            'network': 'netstat -tuln',
            'users': 'who'
        }
        
        for key, command in commands.items():
            code, stdout, stderr = self.execute_command(command)
            if code == 0:
                info[key] = stdout.strip()
            else:
                info[key] = f"Error: {stderr.strip()}"
        
        return info
    
    def transfer_file(self, local_path: str, remote_path: str) -> bool:
        """
        Transfiere un archivo al servidor remoto
        
        Entrada esperada: local_path="archivo.txt", remote_path="/tmp/archivo.txt"
        Salida esperada: True si la transferencia es exitosa
        
        Ejemplo:
            ssh = SSHManager("192.168.1.100", "admin", "password")
            if ssh.connect():
                success = ssh.transfer_file("local.txt", "/tmp/remote.txt")
        """
        if not self.client:
            print("❌ No hay conexión SSH activa")
            return False
        
        print(f"📤 Transfiriendo archivo: {local_path} -> {remote_path}")
        
        try:
            # Crear cliente SFTP
            if not self.sftp:
                self.sftp = self.client.open_sftp()
            
            # Transferir archivo
            self.sftp.put(local_path, remote_path)
            print("✅ Archivo transferido exitosamente")
            return True
            
        except Exception as e:
            print(f"❌ Error transfiriendo archivo: {e}")
            return False
    
    def download_file(self, remote_path: str, local_path: str) -> bool:
        """
        Descarga un archivo del servidor remoto
        
        Entrada esperada: remote_path="/var/log/syslog", local_path="syslog.txt"
        Salida esperada: True si la descarga es exitosa
        
        Ejemplo:
            ssh = SSHManager("192.168.1.100", "admin", "password")
            if ssh.connect():
                success = ssh.download_file("/var/log/syslog", "syslog.txt")
        """
        if not self.client:
            print("❌ No hay conexión SSH activa")
            return False
        
        print(f"📥 Descargando archivo: {remote_path} -> {local_path}")
        
        try:
            # Crear cliente SFTP
            if not self.sftp:
                self.sftp = self.client.open_sftp()
            
            # Descargar archivo
            self.sftp.get(remote_path, local_path)
            print("✅ Archivo descargado exitosamente")
            return True
            
        except Exception as e:
            print(f"❌ Error descargando archivo: {e}")
            return False
    
    def close(self):
        """
        Cierra la conexión SSH
        
        Entrada esperada: Ninguna
        Salida esperada: Conexión cerrada
        """
        if self.sftp:
            self.sftp.close()
            self.sftp = None
        
        if self.client:
            self.client.close()
            self.client = None
        
        print("🔌 Conexión SSH cerrada")

class SSHScanner:
    """
    Clase para escaneo de servicios SSH en la red
    
    Útil para:
    - Descubrir servidores SSH
    - Probar credenciales
    - Análisis de configuración SSH
    """
    
    def __init__(self):
        self.results = []
    
    def scan_ssh_ports(self, ip_range: str, ports: List[int] = [22]) -> List[Dict]:
        """
        Escanea puertos SSH en un rango de IPs
        
        Entrada esperada: ip_range="192.168.1.0/24", ports=[22, 2222]
        Salida esperada: Lista de servidores SSH encontrados
        
        Ejemplo:
            scanner = SSHScanner()
            results = scanner.scan_ssh_ports("192.168.1.0/24")
        """
        print(f"🔍 Escaneando puertos SSH en {ip_range}...")
        
        # Nota: En un entorno real, usar nmap o scapy para el escaneo
        # Este es un ejemplo simplificado
        results = []
        
        # Simular escaneo (en producción usar herramientas reales)
        test_ips = ["192.168.1.1", "192.168.1.100", "192.168.1.200"]
        
        for ip in test_ips:
            for port in ports:
                print(f"  Probando {ip}:{port}...")
                
                # Simular resultado
                result = {
                    'ip': ip,
                    'port': port,
                    'ssh_version': 'OpenSSH_8.2p1',
                    'banner': 'SSH-2.0-OpenSSH_8.2p1 Ubuntu-4ubuntu0.2',
                    'status': 'open'
                }
                results.append(result)
        
        print(f"✅ Escaneo completado: {len(results)} servicios SSH encontrados")
        return results
    
    def test_credentials(self, host: str, port: int, credentials: List[Tuple[str, str]]) -> List[Dict]:
        """
        Prueba credenciales SSH en un servidor
        
        Entrada esperada: host="192.168.1.100", port=22, credentials=[("admin", "password")]
        Salida esperada: Lista de credenciales válidas
        
        Ejemplo:
            scanner = SSHScanner()
            results = scanner.test_credentials("192.168.1.100", 22, [("admin", "password")])
        """
        print(f"🔐 Probando credenciales en {host}:{port}...")
        
        results = []
        
        for username, password in credentials:
            print(f"  Probando {username}...")
            
            try:
                # Crear conexión SSH
                client = paramiko.SSHClient()
                client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
                
                # Intentar conectar
                client.connect(
                    hostname=host,
                    port=port,
                    username=username,
                    password=password,
                    timeout=5
                )
                
                # Si llegamos aquí, las credenciales son válidas
                result = {
                    'host': host,
                    'port': port,
                    'username': username,
                    'password': password,
                    'status': 'valid'
                }
                results.append(result)
                print(f"    ✅ Credenciales válidas: {username}")
                
                client.close()
                
            except paramiko.AuthenticationException:
                print(f"    ❌ Credenciales inválidas: {username}")
            except Exception as e:
                print(f"    ❌ Error: {e}")
        
        return results

def demonstrate_paramiko_examples():
    """
    Función para demostrar los ejemplos de Paramiko
    
    Entrada esperada: Ninguna
    Salida esperada: Demostración de funcionalidades de Paramiko
    """
    print("=" * 60)
    print("DEMOSTRACIÓN DE PARAMIKO - CONEXIONES SSH")
    print("=" * 60)
    
    # Ejemplo 1: Conexión SSH básica
    print("\n1. CONEXIÓN SSH BÁSICA")
    print("-" * 40)
    
    # Nota: Estos ejemplos usan credenciales de ejemplo
    # En un entorno real, usar credenciales válidas
    print("⚠️  NOTA: Estos ejemplos usan credenciales de ejemplo")
    print("En un entorno real, usar credenciales válidas de un servidor SSH")
    
    # Simular conexión (comentado para evitar errores)
    # ssh = SSHManager("192.168.1.100", "admin", "password")
    # if ssh.connect():
    #     code, stdout, stderr = ssh.execute_command("whoami")
    #     print(f"Usuario actual: {stdout.strip()}")
    #     ssh.close()
    
    # Ejemplo 2: Obtención de información del sistema
    print("\n2. INFORMACIÓN DEL SISTEMA")
    print("-" * 40)
    print("Ejemplo de comandos que se ejecutarían:")
    print("  - hostname: Obtener nombre del host")
    print("  - uname -a: Información del sistema operativo")
    print("  - uptime: Tiempo de actividad")
    print("  - free -h: Información de memoria")
    print("  - df -h: Información de disco")
    
    # Ejemplo 3: Transferencia de archivos
    print("\n3. TRANSFERENCIA DE ARCHIVOS")
    print("-" * 40)
    print("Ejemplo de operaciones SFTP:")
    print("  - Subir archivo local al servidor remoto")
    print("  - Descargar archivo del servidor remoto")
    print("  - Listar archivos en directorio remoto")
    
    # Ejemplo 4: Escaneo SSH
    print("\n4. ESCANEO SSH")
    print("-" * 40)
    
    scanner = SSHScanner()
    
    # Simular escaneo
    print("Ejemplo de escaneo SSH:")
    print("  - Descubrir servidores SSH en la red")
    print("  - Identificar versiones de SSH")
    print("  - Probar credenciales comunes")
    
    print("\n" + "=" * 60)
    print("INFORMACIÓN SOBRE PARAMIKO:")
    print("=" * 60)
    print("🔐 Paramiko implementa SSH2 para Python")
    print("🛡️  Permite conexiones seguras a servidores remotos")
    print("🔧 Útil para automatización y administración remota")
    print("⚠️  Siempre usa claves SSH en lugar de contraseñas")
    print("🎯 Ideal para scripts de monitoreo y mantenimiento")

if __name__ == "__main__":
    demonstrate_paramiko_examples()
