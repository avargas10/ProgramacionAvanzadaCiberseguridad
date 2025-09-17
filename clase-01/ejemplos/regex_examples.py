#!/usr/bin/env python3
"""
Ejemplos de Clases con Regex
============================

Este archivo contiene ejemplos de clases que utilizan expresiones regulares
para validación, detección de patrones y análisis de seguridad.

Propósito: Demostrar el uso de Regex en ciberseguridad
Entrada esperada: Texto y patrones para validar
Salida esperada: Validaciones y detección de patrones

Autor: Profesor de Ciberseguridad
Fecha: 2024
"""

import re
from typing import List, Dict, Optional, Tuple, Set
from datetime import datetime

class PatternValidator:
    """
    Clase para validación de patrones usando expresiones regulares
    
    El módulo re de Python proporciona operaciones de expresiones regulares
    para coincidencia de patrones en texto.
    
    Casos de uso en ciberseguridad:
    - Validación de formatos de datos
    - Detección de patrones de ataque
    - Análisis de logs de seguridad
    - Sanitización de entrada de usuario
    """
    
    def __init__(self):
        """
        Inicializa el validador de patrones
        """
        self.patterns = {
            'ipv4': re.compile(r'^(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)$'),
            'ipv6': re.compile(r'^(?:[0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}$'),
            'email': re.compile(r'^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$'),
            'url': re.compile(r'^https?://(?:[-\w.])+(?:\:[0-9]+)?(?:/(?:[\w/_.])*(?:\?(?:[\w&=%.])*)?(?:\#(?:[\w.])*)?)?$'),
            'phone': re.compile(r'^(\+?1[-.\s]?)?\(?([0-9]{3})\)?[-.\s]?([0-9]{3})[-.\s]?([0-9]{4})$'),
            'credit_card': re.compile(r'^(?:4[0-9]{12}(?:[0-9]{3})?|5[1-5][0-9]{14}|3[47][0-9]{13}|3[0-9]{13}|6(?:011|5[0-9]{2})[0-9]{12})$'),
            'ssn': re.compile(r'^\d{3}-\d{2}-\d{4}$'),
            'password': re.compile(r'^(?=.*[a-z])(?=.*[A-Z])(?=.*\d)(?=.*[@$!%*?&])[A-Za-z\d@$!%*?&]{8,}$')
        }
    
    def validate_ipv4(self, ip: str) -> bool:
        """
        Valida una dirección IPv4
        
        Entrada esperada: ip="192.168.1.1"
        Salida esperada: True si es una IPv4 válida
        
        Ejemplo:
            validator = PatternValidator()
            is_valid = validator.validate_ipv4("192.168.1.1")
        """
        print(f"🔍 Validando IPv4: {ip}")
        
        is_valid = bool(self.patterns['ipv4'].match(ip))
        
        if is_valid:
            print("✅ IPv4 válida")
        else:
            print("❌ IPv4 inválida")
        
        return is_valid
    
    def validate_email(self, email: str) -> bool:
        """
        Valida una dirección de email
        
        Entrada esperada: email="usuario@ejemplo.com"
        Salida esperada: True si es un email válido
        
        Ejemplo:
            validator = PatternValidator()
            is_valid = validator.validate_email("usuario@ejemplo.com")
        """
        print(f"🔍 Validando email: {email}")
        
        is_valid = bool(self.patterns['email'].match(email))
        
        if is_valid:
            print("✅ Email válido")
        else:
            print("❌ Email inválido")
        
        return is_valid
    
    def validate_password_strength(self, password: str) -> Dict[str, bool]:
        """
        Valida la fortaleza de una contraseña
        
        Entrada esperada: password="MiContraseña123!"
        Salida esperada: Diccionario con criterios de validación
        
        Ejemplo:
            validator = PatternValidator()
            criteria = validator.validate_password_strength("MiContraseña123!")
        """
        print(f"🔍 Validando fortaleza de contraseña...")
        
        criteria = {
            'length': len(password) >= 8,
            'has_lowercase': bool(re.search(r'[a-z]', password)),
            'has_uppercase': bool(re.search(r'[A-Z]', password)),
            'has_digit': bool(re.search(r'\d', password)),
            'has_special': bool(re.search(r'[@$!%*?&]', password)),
            'no_spaces': not bool(re.search(r'\s', password))
        }
        
        # Mostrar criterios
        for criterion, passed in criteria.items():
            status = "✅" if passed else "❌"
            print(f"  {status} {criterion.replace('_', ' ').title()}")
        
        return criteria
    
    def extract_ips_from_text(self, text: str) -> List[str]:
        """
        Extrae direcciones IP de un texto
        
        Entrada esperada: text="Conectando a 192.168.1.1 y 10.0.0.1"
        Salida esperada: Lista de IPs encontradas
        
        Ejemplo:
            validator = PatternValidator()
            ips = validator.extract_ips_from_text("Conectando a 192.168.1.1")
        """
        print("🔍 Extrayendo IPs del texto...")
        
        # Patrón para IPv4
        ip_pattern = re.compile(r'\b(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\b')
        
        ips = ip_pattern.findall(text)
        
        print(f"✅ {len(ips)} IPs encontradas")
        return ips
    
    def extract_emails_from_text(self, text: str) -> List[str]:
        """
        Extrae direcciones de email de un texto
        
        Entrada esperada: text="Contactar a admin@ejemplo.com o soporte@test.com"
        Salida esperada: Lista de emails encontrados
        
        Ejemplo:
            validator = PatternValidator()
            emails = validator.extract_emails_from_text("Contactar a admin@ejemplo.com")
        """
        print("🔍 Extrayendo emails del texto...")
        
        # Patrón para emails
        email_pattern = re.compile(r'\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b')
        
        emails = email_pattern.findall(text)
        
        print(f"✅ {len(emails)} emails encontrados")
        return emails

class LogAnalyzer:
    """
    Clase para análisis de logs de seguridad usando expresiones regulares
    
    Útil para:
    - Detectar patrones de ataque en logs
    - Extraer información relevante
    - Monitoreo de seguridad
    - Análisis forense
    """
    
    def __init__(self):
        """
        Inicializa el analizador de logs
        """
        self.attack_patterns = {
            'sql_injection': re.compile(r'(union\s+select|drop\s+table|insert\s+into|delete\s+from|update\s+set)', re.IGNORECASE),
            'xss': re.compile(r'<script[^>]*>.*?</script>|<img[^>]*onerror\s*=', re.IGNORECASE),
            'path_traversal': re.compile(r'\.\./|\.\.\\|\.\.%2f|\.\.%5c', re.IGNORECASE),
            'command_injection': re.compile(r'[;&|`$(){}]', re.IGNORECASE),
            'brute_force': re.compile(r'(failed|denied|invalid|unauthorized)', re.IGNORECASE),
            'port_scan': re.compile(r'(connection\s+refused|port\s+closed|timeout)', re.IGNORECASE)
        }
    
    def analyze_log_entry(self, log_entry: str) -> Dict[str, any]:
        """
        Analiza una entrada de log en busca de patrones de ataque
        
        Entrada esperada: log_entry="2024-01-01 10:00:00 [ERROR] SQL injection attempt detected"
        Salida esperada: Diccionario con análisis de la entrada
        
        Ejemplo:
            analyzer = LogAnalyzer()
            result = analyzer.analyze_log_entry("2024-01-01 10:00:00 [ERROR] SQL injection attempt")
        """
        print(f"🔍 Analizando entrada de log...")
        
        analysis = {
            'timestamp': self._extract_timestamp(log_entry),
            'ip_address': self._extract_ip(log_entry),
            'attack_types': [],
            'severity': 'low',
            'raw_entry': log_entry
        }
        
        # Detectar patrones de ataque
        for attack_type, pattern in self.attack_patterns.items():
            if pattern.search(log_entry):
                analysis['attack_types'].append(attack_type)
                print(f"⚠️  Patrón de ataque detectado: {attack_type}")
        
        # Determinar severidad
        if len(analysis['attack_types']) > 2:
            analysis['severity'] = 'high'
        elif len(analysis['attack_types']) > 0:
            analysis['severity'] = 'medium'
        
        return analysis
    
    def _extract_timestamp(self, log_entry: str) -> Optional[str]:
        """
        Extrae timestamp de una entrada de log
        
        Entrada esperada: log_entry="2024-01-01 10:00:00 [ERROR] message"
        Salida esperada: Timestamp extraído o None
        """
        timestamp_pattern = re.compile(r'\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}')
        match = timestamp_pattern.search(log_entry)
        return match.group() if match else None
    
    def _extract_ip(self, log_entry: str) -> Optional[str]:
        """
        Extrae dirección IP de una entrada de log
        
        Entrada esperada: log_entry="192.168.1.1 - - [01/Jan/2024:10:00:00]"
        Salida esperada: IP extraída o None
        """
        ip_pattern = re.compile(r'\b(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\b')
        match = ip_pattern.search(log_entry)
        return match.group() if match else None
    
    def analyze_log_file(self, log_file_path: str) -> List[Dict[str, any]]:
        """
        Analiza un archivo de log completo
        
        Entrada esperada: log_file_path="access.log"
        Salida esperada: Lista de análisis de todas las entradas
        
        Ejemplo:
            analyzer = LogAnalyzer()
            results = analyzer.analyze_log_file("access.log")
        """
        print(f"🔍 Analizando archivo de log: {log_file_path}")
        
        results = []
        
        try:
            with open(log_file_path, 'r', encoding='utf-8') as f:
                for line_num, line in enumerate(f, 1):
                    if line.strip():  # Ignorar líneas vacías
                        analysis = self.analyze_log_entry(line.strip())
                        analysis['line_number'] = line_num
                        results.append(analysis)
            
            print(f"✅ {len(results)} entradas analizadas")
            return results
            
        except FileNotFoundError:
            print(f"❌ Archivo no encontrado: {log_file_path}")
            return []
        except Exception as e:
            print(f"❌ Error analizando archivo: {e}")
            return []

class DataSanitizer:
    """
    Clase para sanitización de datos usando expresiones regulares
    
    Útil para:
    - Limpiar entrada de usuario
    - Remover caracteres peligrosos
    - Validar formatos de datos
    - Prevenir inyecciones
    """
    
    def __init__(self):
        """
        Inicializa el sanitizador de datos
        """
        self.dangerous_patterns = {
            'sql_injection': re.compile(r"('|(\\')|(;)|(\-\-)|(/\*)|(\*/)|(\|)|(\&)|(\$)|(\()|(\))|(\{)|(\})|(\[)|(\])|(\^)|(\~)|(\`)|(\!)", re.IGNORECASE),
            'xss': re.compile(r'<script[^>]*>.*?</script>|<iframe[^>]*>.*?</iframe>|<object[^>]*>.*?</object>|<embed[^>]*>.*?</embed>', re.IGNORECASE),
            'path_traversal': re.compile(r'\.\./|\.\.\\|\.\.%2f|\.\.%5c', re.IGNORECASE),
            'command_injection': re.compile(r'[;&|`$(){}]', re.IGNORECASE)
        }
    
    def sanitize_input(self, input_text: str) -> str:
        """
        Sanitiza entrada de usuario removiendo caracteres peligrosos
        
        Entrada esperada: input_text="'; DROP TABLE users; --"
        Salida esperada: Texto sanitizado
        
        Ejemplo:
            sanitizer = DataSanitizer()
            clean_text = sanitizer.sanitize_input("'; DROP TABLE users; --")
        """
        print(f"🧹 Sanitizando entrada...")
        
        sanitized = input_text
        
        # Remover patrones peligrosos
        for pattern_name, pattern in self.dangerous_patterns.items():
            if pattern.search(sanitized):
                print(f"⚠️  Patrón peligroso detectado: {pattern_name}")
                sanitized = pattern.sub('', sanitized)
        
        # Escapar caracteres especiales
        sanitized = re.sub(r'[<>"\'&]', lambda m: {
            '<': '&lt;',
            '>': '&gt;',
            '"': '&quot;',
            "'": '&#x27;',
            '&': '&amp;'
        }[m.group()], sanitized)
        
        print(f"✅ Entrada sanitizada")
        return sanitized
    
    def validate_and_sanitize(self, input_text: str, input_type: str) -> Tuple[bool, str]:
        """
        Valida y sanitiza entrada según el tipo especificado
        
        Entrada esperada: input_text="usuario@ejemplo.com", input_type="email"
        Salida esperada: (es_válido, texto_sanitizado)
        
        Ejemplo:
            sanitizer = DataSanitizer()
            is_valid, clean_text = sanitizer.validate_and_sanitize("usuario@ejemplo.com", "email")
        """
        print(f"🔍 Validando y sanitizando {input_type}...")
        
        # Sanitizar entrada
        sanitized = self.sanitize_input(input_text)
        
        # Validar según el tipo
        validator = PatternValidator()
        is_valid = False
        
        if input_type == 'email':
            is_valid = validator.validate_email(sanitized)
        elif input_type == 'ipv4':
            is_valid = validator.validate_ipv4(sanitized)
        elif input_type == 'url':
            is_valid = bool(validator.patterns['url'].match(sanitized))
        else:
            # Validación básica: no vacío y sin caracteres peligrosos
            is_valid = bool(sanitized.strip()) and not any(pattern.search(sanitized) for pattern in self.dangerous_patterns.values())
        
        status = "✅ Válido" if is_valid else "❌ Inválido"
        print(f"{status} {input_type}")
        
        return is_valid, sanitized

def demonstrate_regex_examples():
    """
    Función para demostrar los ejemplos de Regex
    
    Entrada esperada: Ninguna
    Salida esperada: Demostración de funcionalidades de Regex
    """
    print("=" * 60)
    print("DEMOSTRACIÓN DE REGEX - ANÁLISIS DE PATRONES")
    print("=" * 60)
    
    # Ejemplo 1: Validación de patrones
    print("\n1. VALIDACIÓN DE PATRONES")
    print("-" * 40)
    
    validator = PatternValidator()
    
    # Validar IPv4
    test_ips = ["192.168.1.1", "255.255.255.0", "300.1.1.1", "fidelitas.com"]
    for ip in test_ips:
        validator.validate_ipv4(ip)
    
    # Validar emails
    test_emails = ["usuario@ejemplo.com", "admin@test.org", "invalid-email", "test@"]
    for email in test_emails:
        validator.validate_email(email)
    
    # Validar fortaleza de contraseña
    test_passwords = ["password123", "MiContraseña123!", "weak", "StrongPass123!"]
    for password in test_passwords:
        print(f"\nProbando contraseña: {password}")
        validator.validate_password_strength(password)
    
    # Ejemplo 2: Extracción de datos
    print("\n2. EXTRACCIÓN DE DATOS")
    print("-" * 40)
    
    sample_text = """
    Conectando a 192.168.1.1 y 10.0.0.1
    Contactar a admin@ejemplo.com o soporte@test.com
    Servidor en 172.16.0.1
    """
    
    ips = validator.extract_ips_from_text(sample_text)
    emails = validator.extract_emails_from_text(sample_text)
    
    print(f"IPs encontradas: {ips}")
    print(f"Emails encontrados: {emails}")
    
    # Ejemplo 3: Análisis de logs
    print("\n3. ANÁLISIS DE LOGS")
    print("-" * 40)
    
    analyzer = LogAnalyzer()
    
    sample_logs = [
        "2024-01-01 10:00:00 [ERROR] SQL injection attempt: ' UNION SELECT * FROM users",
        "2024-01-01 10:01:00 [WARN] XSS attempt: <script>alert('xss')</script>",
        "2024-01-01 10:02:00 [INFO] Normal request: GET /index.html",
        "2024-01-01 10:03:00 [ERROR] Path traversal: ../../../etc/passwd"
    ]
    
    for log_entry in sample_logs:
        analysis = analyzer.analyze_log_entry(log_entry)
        print(f"Log: {log_entry[:50]}...")
        print(f"  Ataques detectados: {analysis['attack_types']}")
        print(f"  Severidad: {analysis['severity']}")
    
    # Ejemplo 4: Sanitización de datos
    print("\n4. SANITIZACIÓN DE DATOS")
    print("-" * 40)
    
    sanitizer = DataSanitizer()
    
    test_inputs = [
        "'; DROP TABLE users; --",
        "<script>alert('xss')</script>",
        "../../../etc/passwd",
        "usuario@ejemplo.com",
        "192.168.1.1"
    ]
    
    for input_text in test_inputs:
        print(f"\nEntrada original: {input_text}")
        sanitized = sanitizer.sanitize_input(input_text)
        print(f"Entrada sanitizada: {sanitized}")
    
    print("\n" + "=" * 60)
    print("INFORMACIÓN SOBRE REGEX:")
    print("=" * 60)
    print("🔍 Regex es poderoso para validación y extracción de patrones")
    print("🛡️  Útil para detección de ataques y sanitización de datos")
    print("⚠️  Siempre valida y sanitiza entrada del usuario")
    print("🎯 Ideal para análisis de logs y validación de formatos")

if __name__ == "__main__":
    demonstrate_regex_examples()
