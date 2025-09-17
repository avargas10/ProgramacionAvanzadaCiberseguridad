#!/usr/bin/env python3
"""
Ejemplos de Clases con Requests
===============================

Este archivo contiene ejemplos de clases que utilizan Requests para
pruebas de seguridad web, análisis de APIs y automatización.

Propósito: Demostrar el uso de Requests en ciberseguridad
Entrada esperada: URLs y endpoints para probar
Salida esperada: Análisis de respuestas HTTP y pruebas de seguridad

Autor: Profesor de Ciberseguridad
Fecha: 2024
"""

import requests
import time
import json
from typing import Dict, List, Optional, Tuple
from urllib.parse import urljoin, urlparse

class WebSecurityTester:
    """
    Clase para pruebas de seguridad web usando Requests
    
    Requests es la biblioteca estándar de facto para hacer peticiones HTTP
    en Python de forma simple y elegante.
    
    Casos de uso en ciberseguridad:
    - Testing de APIs y endpoints
    - Análisis de respuestas HTTP
    - Fuzzing de parámetros
    - Automatización de pruebas de penetración
    """
    
    def __init__(self, timeout: int = 10):
        """
        Inicializa el tester de seguridad web
        
        Args:
            timeout: Tiempo de espera para las peticiones en segundos
        """
        self.timeout = timeout
        self.session = requests.Session()
        self.results = []
    
    def test_endpoint(self, url: str, method: str = "GET", **kwargs) -> Dict:
        """
        Prueba un endpoint específico
        
        Entrada esperada: url="https://api.ejemplo.com/users", method="GET"
        Salida esperada: Diccionario con información de la respuesta
        
        Ejemplo:
            tester = WebSecurityTester()
            result = tester.test_endpoint("https://httpbin.org/get")
        """
        print(f"🔍 Probando {method} {url}...")
        
        try:
            # Realizar petición
            response = self.session.request(
                method=method,
                url=url,
                timeout=self.timeout,
                **kwargs
            )
            
            # Analizar respuesta
            result = {
                'url': url,
                'method': method,
                'status_code': response.status_code,
                'headers': dict(response.headers),
                'content_length': len(response.content),
                'response_time': response.elapsed.total_seconds(),
                'cookies': dict(response.cookies),
                'is_secure': response.url.startswith('https://')
            }
            
            # Detectar tecnologías
            result['technologies'] = self._detect_technologies(response)
            
            # Detectar vulnerabilidades básicas
            result['vulnerabilities'] = self._detect_basic_vulnerabilities(response)
            
            print(f"✅ Respuesta: {response.status_code} ({result['response_time']:.2f}s)")
            self.results.append(result)
            return result
            
        except requests.exceptions.RequestException as e:
            print(f"❌ Error en petición: {e}")
            return {'url': url, 'error': str(e)}
    
    def _detect_technologies(self, response: requests.Response) -> List[str]:
        """
        Detecta tecnologías usadas en el servidor
        
        Entrada esperada: Objeto Response de requests
        Salida esperada: Lista de tecnologías detectadas
        """
        technologies = []
        headers = response.headers
        
        # Detectar servidor web
        if 'Server' in headers:
            technologies.append(f"Server: {headers['Server']}")
        
        # Detectar framework
        if 'X-Powered-By' in headers:
            technologies.append(f"Framework: {headers['X-Powered-By']}")
        
        # Detectar CMS
        if 'X-Generator' in headers:
            technologies.append(f"CMS: {headers['X-Generator']}")
        
        # Detectar por cookies
        for cookie in response.cookies:
            if 'wordpress' in cookie.name.lower():
                technologies.append("WordPress")
            elif 'drupal' in cookie.name.lower():
                technologies.append("Drupal")
        
        return technologies
    
    def _detect_basic_vulnerabilities(self, response: requests.Response) -> List[str]:
        """
        Detecta vulnerabilidades básicas en la respuesta
        
        Entrada esperada: Objeto Response de requests
        Salida esperada: Lista de vulnerabilidades detectadas
        """
        vulnerabilities = []
        headers = response.headers
        
        # Verificar headers de seguridad
        security_headers = {
            'X-Content-Type-Options': 'nosniff',
            'X-Frame-Options': 'DENY',
            'X-XSS-Protection': '1; mode=block',
            'Strict-Transport-Security': 'max-age=31536000',
            'Content-Security-Policy': 'default-src \'self\''
        }
        
        for header, expected in security_headers.items():
            if header not in headers:
                vulnerabilities.append(f"Missing security header: {header}")
            elif expected not in headers[header]:
                vulnerabilities.append(f"Weak security header: {header}")
        
        # Verificar información sensible en headers
        sensitive_headers = ['Server', 'X-Powered-By', 'X-AspNet-Version']
        for header in sensitive_headers:
            if header in headers:
                vulnerabilities.append(f"Information disclosure: {header}")
        
        return vulnerabilities
    
    def fuzz_parameters(self, base_url: str, parameters: List[str]) -> List[Dict]:
        """
        Realiza fuzzing de parámetros en una URL
        
        Entrada esperada: base_url="https://api.ejemplo.com/search", parameters=["q", "id", "user"]
        Salida esperada: Lista de resultados del fuzzing
        
        Ejemplo:
            tester = WebSecurityTester()
            results = tester.fuzz_parameters("https://httpbin.org/get", ["q", "id"])
        """
        print(f"🔍 Fuzzing parámetros en {base_url}...")
        
        fuzz_results = []
        payloads = [
            "' OR '1'='1",  # SQL injection
            "<script>alert('XSS')</script>",  # XSS
            "../../etc/passwd",  # Path traversal
            "{{7*7}}",  # Template injection
            "admin'--",  # SQL injection
            "'; DROP TABLE users; --"  # SQL injection
        ]
        
        for param in parameters:
            for payload in payloads:
                # Construir URL con parámetro fuzzeado
                test_url = f"{base_url}?{param}={payload}"
                
                # Probar la URL
                result = self.test_endpoint(test_url)
                result['parameter'] = param
                result['payload'] = payload
                
                # Analizar respuesta para detectar vulnerabilidades
                if self._analyze_fuzz_response(result):
                    result['vulnerability_detected'] = True
                    print(f"⚠️  Posible vulnerabilidad en {param} con payload: {payload}")
                
                fuzz_results.append(result)
                time.sleep(0.1)  # Evitar sobrecargar el servidor
        
        print(f"✅ Fuzzing completado: {len(fuzz_results)} pruebas realizadas")
        return fuzz_results
    
    def _analyze_fuzz_response(self, result: Dict) -> bool:
        """
        Analiza la respuesta del fuzzing para detectar vulnerabilidades
        
        Entrada esperada: Resultado del fuzzing
        Salida esperada: True si se detecta posible vulnerabilidad
        """
        if 'error' in result:
            return False
        
        # Detectar errores de base de datos
        db_errors = [
            'mysql_fetch_array',
            'ORA-01756',
            'Microsoft OLE DB Provider',
            'SQLServer JDBC Driver',
            'PostgreSQL query failed',
            'Warning: mysql_',
            'valid MySQL result',
            'MySqlClient\.',
            'SQL syntax.*MySQL',
            'Warning.*mysql_.*',
            'valid MySQL result',
            'check the manual that corresponds to your MySQL server version',
            'Warning.*\Wmysql_.*',
            'MySQLSyntaxErrorException',
            'valid MySQL result',
            'check the manual that corresponds to your MySQL server version',
            'Warning.*\Wmysql_.*',
            'MySQLSyntaxErrorException'
        ]
        
        # Detectar ejecución de código
        code_execution = [
            '49',  # Resultado de {{7*7}}
            'eval(',
            'exec(',
            'system(',
            'shell_exec('
        ]
        
        # Buscar en el contenido de la respuesta
        content = str(result.get('content', '')).lower()
        
        for error in db_errors:
            if error.lower() in content:
                return True
        
        for code in code_execution:
            if code in content:
                return True
        
        return False
    
    def test_authentication(self, login_url: str, username: str, password: str) -> Dict:
        """
        Prueba la autenticación en un endpoint
        
        Entrada esperada: login_url, username, password
        Salida esperada: Resultado de la autenticación
        
        Ejemplo:
            tester = WebSecurityTester()
            result = tester.test_authentication("https://api.ejemplo.com/login", "admin", "password")
        """
        print(f"🔐 Probando autenticación en {login_url}...")
        
        # Datos de login
        login_data = {
            'username': username,
            'password': password
        }
        
        # Intentar login
        result = self.test_endpoint(login_url, method="POST", data=login_data)
        
        # Analizar resultado
        if result.get('status_code') == 200:
            print("✅ Login exitoso")
            result['authentication_successful'] = True
        else:
            print("❌ Login fallido")
            result['authentication_successful'] = False
        
        return result
    
    def generate_report(self) -> str:
        """
        Genera un reporte de las pruebas realizadas
        
        Entrada esperada: Ninguna
        Salida esperada: Reporte en formato JSON
        """
        print("📊 Generando reporte de seguridad...")
        
        report = {
            'total_tests': len(self.results),
            'vulnerabilities_found': len([r for r in self.results if r.get('vulnerabilities')]),
            'tests': self.results,
            'summary': self._generate_summary()
        }
        
        # Guardar reporte
        with open('security_report.json', 'w') as f:
            json.dump(report, f, indent=2)
        
        print("✅ Reporte guardado como security_report.json")
        return json.dumps(report, indent=2)
    
    def _generate_summary(self) -> Dict:
        """
        Genera un resumen de las pruebas
        
        Entrada esperada: Ninguna
        Salida esperada: Resumen de las pruebas
        """
        total_tests = len(self.results)
        successful_tests = len([r for r in self.results if 'error' not in r])
        vulnerable_tests = len([r for r in self.results if r.get('vulnerabilities')])
        
        return {
            'total_tests': total_tests,
            'successful_tests': successful_tests,
            'failed_tests': total_tests - successful_tests,
            'vulnerable_tests': vulnerable_tests,
            'success_rate': (successful_tests / total_tests * 100) if total_tests > 0 else 0
        }

def demonstrate_requests_examples():
    """
    Función para demostrar los ejemplos de Requests
    
    Entrada esperada: Ninguna
    Salida esperada: Demostración de funcionalidades de Requests
    """
    print("=" * 60)
    print("DEMOSTRACIÓN DE REQUESTS - SEGURIDAD WEB")
    print("=" * 60)
    
    # Ejemplo 1: Pruebas básicas de endpoints
    print("\n1. PRUEBAS BÁSICAS DE ENDPOINTS")
    print("-" * 40)
    
    tester = WebSecurityTester()
    
    # Probar diferentes endpoints
    endpoints = [
        "https://httpbin.org/get",
        "https://httpbin.org/post",
        "https://httpbin.org/status/200",
        "https://httpbin.org/status/404"
    ]
    
    for endpoint in endpoints:
        result = tester.test_endpoint(endpoint)
        if 'error' not in result:
            print(f"  {endpoint}: {result['status_code']} - {result['technologies']}")
    
    # Ejemplo 2: Fuzzing de parámetros
    print("\n2. FUZZING DE PARÁMETROS")
    print("-" * 40)
    
    # Fuzzing en httpbin (solo para demostración)
    fuzz_results = tester.fuzz_parameters("https://httpbin.org/get", ["q", "id", "user"])
    
    # Mostrar resultados con vulnerabilidades
    vulnerable_results = [r for r in fuzz_results if r.get('vulnerability_detected')]
    print(f"  Pruebas realizadas: {len(fuzz_results)}")
    print(f"  Posibles vulnerabilidades: {len(vulnerable_results)}")
    
    # Ejemplo 3: Generación de reporte
    print("\n3. GENERACIÓN DE REPORTE")
    print("-" * 40)
    
    report = tester.generate_report()
    print("  Reporte generado exitosamente")
    
    print("\n" + "=" * 60)
    print("INFORMACIÓN SOBRE REQUESTS:")
    print("=" * 60)
    print("🌐 Requests es la biblioteca estándar para HTTP en Python")
    print("🔍 Útil para pruebas de seguridad web y APIs")
    print("🛡️  Permite automatizar pruebas de penetración")
    print("⚠️  Siempre respeta los términos de servicio de los sitios")
    print("🎯 Ideal para fuzzing y análisis de respuestas HTTP")

if __name__ == "__main__":
    demonstrate_requests_examples()
