#!/usr/bin/env python3
"""
Índice de Ejemplos de Clases en Python para Ciberseguridad
==========================================================

Este archivo sirve como índice y guía para todos los ejemplos de clases
de Python utilizadas en ciberseguridad. Cada biblioteca tiene su propio
archivo con ejemplos detallados y documentados.

Propósito: Guía central para ejemplos de ciberseguridad con Python
Entrada esperada: Ninguna
Salida esperada: Información sobre todos los ejemplos disponibles

Autor: Profesor de Ciberseguridad
Fecha: 2024
"""

import os
import sys
from typing import List, Dict

class ExamplesIndex:
    """
    Clase para gestionar el índice de ejemplos de ciberseguridad
    
    Esta clase proporciona información sobre todos los ejemplos disponibles
    y facilita la navegación entre los diferentes archivos de ejemplos.
    """
    
    def __init__(self):
        """
        Inicializa el índice de ejemplos
        """
        self.examples = {
            'scapy': {
                'file': 'scapy_examples.py',
                'description': 'Análisis de red y manipulación de paquetes',
                'use_cases': [
                    'Pentesting y pruebas de penetración',
                    'Análisis de tráfico de red',
                    'Detección de intrusiones',
                    'Pruebas de firewall e IDS'
                ],
                'key_classes': ['NetworkAnalyzer', 'PacketCrafting']
            },
            'pycryptodome': {
                'file': 'pycryptodome_examples.py',
                'description': 'Criptografía y cifrado de datos',
                'use_cases': [
                    'Cifrado de archivos sensibles',
                    'Protección de datos en tránsito',
                    'Almacenamiento seguro de contraseñas',
                    'Implementación de protocolos seguros'
                ],
                'key_classes': ['FileEncryptor', 'PasswordManager', 'DigitalSignature']
            },
            'requests': {
                'file': 'requests_examples.py',
                'description': 'Pruebas de seguridad web y APIs',
                'use_cases': [
                    'Testing de APIs y endpoints',
                    'Análisis de respuestas HTTP',
                    'Fuzzing de parámetros',
                    'Automatización de pruebas de penetración'
                ],
                'key_classes': ['WebSecurityTester']
            },
            'paramiko': {
                'file': 'paramiko_examples.py',
                'description': 'Conexiones SSH y automatización remota',
                'use_cases': [
                    'Automatización de administración remota',
                    'Recopilación de logs distribuidos',
                    'Ejecución de comandos de diagnóstico',
                    'Creación de túneles seguros'
                ],
                'key_classes': ['SSHManager', 'SSHScanner']
            },
            'nmap': {
                'file': 'nmap_examples.py',
                'description': 'Descubrimiento de red y análisis de servicios',
                'use_cases': [
                    'Descubrimiento de hosts y servicios',
                    'Análisis de vulnerabilidades',
                    'Monitoreo de cambios en la red',
                    'Inventarios de infraestructura'
                ],
                'key_classes': ['NetworkScanner']
            },
            'beautifulsoup': {
                'file': 'beautifulsoup_examples.py',
                'description': 'Análisis de sitios web y extracción de datos',
                'use_cases': [
                    'Análisis de formularios web vulnerables',
                    'Extracción de enlaces sospechosos',
                    'Análisis de contenido de phishing',
                    'Recopilación de inteligencia de fuentes abiertas'
                ],
                'key_classes': ['WebAnalyzer']
            },
            'regex': {
                'file': 'regex_examples.py',
                'description': 'Validación de patrones y análisis de seguridad',
                'use_cases': [
                    'Validación de formatos de datos',
                    'Detección de patrones de ataque',
                    'Análisis de logs de seguridad',
                    'Sanitización de entrada de usuario'
                ],
                'key_classes': ['PatternValidator', 'LogAnalyzer', 'DataSanitizer']
            }
        }
    
    def list_examples(self) -> None:
        """
        Lista todos los ejemplos disponibles
        
        Entrada esperada: Ninguna
        Salida esperada: Lista de ejemplos con descripciones
        """
        print("=" * 80)
        print("ÍNDICE DE EJEMPLOS DE CIBERSEGURIDAD CON PYTHON")
        print("=" * 80)
        
        for library, info in self.examples.items():
            print(f"\n📚 {library.upper()}")
            print(f"   Archivo: {info['file']}")
            print(f"   Descripción: {info['description']}")
            print(f"   Clases principales: {', '.join(info['key_classes'])}")
            print(f"   Casos de uso:")
            for use_case in info['use_cases']:
                print(f"     • {use_case}")
    
    def get_example_info(self, library: str) -> Dict:
        """
        Obtiene información detallada de un ejemplo específico
        
        Entrada esperada: library="scapy"
        Salida esperada: Información detallada del ejemplo
        
        Ejemplo:
            index = ExamplesIndex()
            info = index.get_example_info("scapy")
        """
        if library.lower() in self.examples:
            return self.examples[library.lower()]
        else:
            return {"error": f"Biblioteca '{library}' no encontrada"}
    
    def check_files_exist(self) -> Dict[str, bool]:
        """
        Verifica que todos los archivos de ejemplos existan
        
        Entrada esperada: Ninguna
        Salida esperada: Diccionario con estado de cada archivo
        
        Ejemplo:
            index = ExamplesIndex()
            status = index.check_files_exist()
        """
        print("🔍 Verificando archivos de ejemplos...")
        
        status = {}
        for library, info in self.examples.items():
            file_path = info['file']
            exists = os.path.exists(file_path)
            status[library] = exists
            
            if exists:
                print(f"✅ {file_path} - Encontrado")
            else:
                print(f"❌ {file_path} - No encontrado")
        
        return status
    
    def run_example(self, library: str) -> bool:
        """
        Ejecuta un ejemplo específico
        
        Entrada esperada: library="scapy"
        Salida esperada: True si se ejecutó exitosamente
        
        Ejemplo:
            index = ExamplesIndex()
            success = index.run_example("scapy")
        """
        if library.lower() not in self.examples:
            print(f"❌ Biblioteca '{library}' no encontrada")
            return False
        
        file_path = self.examples[library.lower()]['file']
        
        if not os.path.exists(file_path):
            print(f"❌ Archivo {file_path} no encontrado")
            return False
        
        print(f"🚀 Ejecutando ejemplo de {library}...")
        
        try:
            # Ejecutar el archivo
            exec(open(file_path).read())
            print(f"✅ Ejemplo de {library} ejecutado exitosamente")
            return True
        except Exception as e:
            print(f"❌ Error ejecutando ejemplo de {library}: {e}")
            return False
    
    def show_requirements(self) -> None:
        """
        Muestra las dependencias necesarias para ejecutar los ejemplos
        
        Entrada esperada: Ninguna
        Salida esperada: Lista de dependencias
        """
        print("📦 DEPENDENCIAS NECESARIAS")
        print("=" * 40)
        print("Para ejecutar todos los ejemplos, instala las dependencias:")
        print("\npip install -r requirements.txt")
        print("\nO instala individualmente:")
        print("• pip install scapy")
        print("• pip install pycryptodome")
        print("• pip install requests")
        print("• pip install paramiko")
        print("• pip install python-nmap")
        print("• pip install beautifulsoup4")
        print("• pip install regex")
        print("\nNota: Nmap debe estar instalado en el sistema para los ejemplos de nmap")

def demonstrate_examples_index():
    """
    Función para demostrar el índice de ejemplos
    
    Entrada esperada: Ninguna
    Salida esperada: Demostración del índice de ejemplos
    """
    print("=" * 80)
    print("DEMOSTRACIÓN DEL ÍNDICE DE EJEMPLOS")
    print("=" * 80)
    
    # Crear índice
    index = ExamplesIndex()
    
    # Listar ejemplos
    index.list_examples()
    
    # Verificar archivos
    print("\n" + "=" * 80)
    print("VERIFICACIÓN DE ARCHIVOS")
    print("=" * 80)
    status = index.check_files_exist()
    
    # Mostrar dependencias
    print("\n" + "=" * 80)
    print("DEPENDENCIAS")
    print("=" * 80)
    index.show_requirements()
    
    # Ejemplo de uso
    print("\n" + "=" * 80)
    print("EJEMPLO DE USO")
    print("=" * 80)
    print("Para ejecutar un ejemplo específico:")
    print("  python class_examples.py --run scapy")
    print("  python class_examples.py --run pycryptodome")
    print("  python class_examples.py --run requests")
    print("\nPara ver información de una biblioteca:")
    print("  python class_examples.py --info scapy")
    print("  python class_examples.py --info pycryptodome")

if __name__ == "__main__":
    # Manejar argumentos de línea de comandos
    if len(sys.argv) > 1:
        command = sys.argv[1]
        library = sys.argv[2] if len(sys.argv) > 2 else None
        
        index = ExamplesIndex()
        
        if command == "--run" and library:
            index.run_example(library)
        elif command == "--info" and library:
            info = index.get_example_info(library)
            print(f"Información de {library}:")
            print(info)
        elif command == "--list":
            index.list_examples()
        elif command == "--check":
            index.check_files_exist()
        else:
            print("Uso: python class_examples.py [--run|--info|--list|--check] [library]")
    else:
        # Ejecutar demostración por defecto
        demonstrate_examples_index()