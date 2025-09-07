#!/usr/bin/env python3
"""
Ejemplos de Inyección SQL en Python
===================================

Este archivo demuestra diferentes tipos de inyección SQL y cómo protegerse
contra ellos usando Python.

Propósito: Enseñar las vulnerabilidades de inyección SQL y sus mitigaciones
Entrada esperada: Consultas SQL con entrada de usuario
Salida esperada: Resultados de base de datos o error controlado

Autor: Profesor de Ciberseguridad
Fecha: 2024
"""

import sqlite3
import hashlib
import re
from typing import List, Dict, Any, Optional

class SQLInjectionDemo:
    """
    Clase para demostrar diferentes tipos de inyección SQL
    """
    
    def __init__(self, db_path: str = "demo.db"):
        self.db_path = db_path
        self.init_database()
    
    def init_database(self):
        """
        Inicializa la base de datos de demostración
        
        Entrada esperada: Ninguna
        Salida esperada: Base de datos SQLite con datos de prueba
        """
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        # Crear tabla de usuarios
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS usuarios (
                id INTEGER PRIMARY KEY,
                username TEXT UNIQUE,
                password TEXT,
                email TEXT,
                role TEXT DEFAULT 'user'
            )
        ''')
        
        # Crear tabla de productos
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS productos (
                id INTEGER PRIMARY KEY,
                nombre TEXT,
                precio REAL,
                categoria TEXT
            )
        ''')
        
        # Insertar datos de prueba
        usuarios_test = [
            ('admin', 'admin123', 'admin@empresa.com', 'admin'),
            ('juan', 'password123', 'juan@email.com', 'user'),
            ('maria', 'maria456', 'maria@email.com', 'user'),
            ('pedro', 'pedro789', 'pedro@email.com', 'user')
        ]
        
        productos_test = [
            ('Laptop', 999.99, 'Electrónicos'),
            ('Mouse', 25.50, 'Accesorios'),
            ('Teclado', 75.00, 'Accesorios'),
            ('Monitor', 299.99, 'Electrónicos')
        ]
        
        # Limpiar datos existentes
        cursor.execute('DELETE FROM usuarios')
        cursor.execute('DELETE FROM productos')
        
        # Insertar usuarios
        for username, password, email, role in usuarios_test:
            hashed_password = hashlib.sha256(password.encode()).hexdigest()
            cursor.execute(
                'INSERT INTO usuarios (username, password, email, role) VALUES (?, ?, ?, ?)',
                (username, hashed_password, email, role)
            )
        
        # Insertar productos
        for nombre, precio, categoria in productos_test:
            cursor.execute(
                'INSERT INTO productos (nombre, precio, categoria) VALUES (?, ?, ?)',
                (nombre, precio, categoria)
            )
        
        conn.commit()
        conn.close()
        print("✅ Base de datos inicializada con datos de prueba")
    
    def vulnerable_login_example(self, username: str, password: str) -> bool:
        """
        EJEMPLO VULNERABLE - NUNCA USAR EN PRODUCCIÓN
        
        Demuestra inyección SQL en autenticación
        
        Entrada esperada: username="admin", password="admin123"
        Entrada maliciosa: username="admin' OR '1'='1' --", password="cualquiera"
        Salida esperada: True/False o bypass de autenticación
        """
        print("⚠️  EJEMPLO VULNERABLE - Concatenación directa")
        print(f"Username: {username}")
        print(f"Password: {password}")
        
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        try:
            # ¡MUY PELIGROSO! - Concatenación directa permite inyección SQL
            query = f"SELECT * FROM usuarios WHERE username='{username}' AND password='{password}'"
            print(f"Query ejecutada: {query}")
            
            cursor.execute(query)
            result = cursor.fetchone()
            
            if result:
                print("✅ Login exitoso")
                return True
            else:
                print("❌ Login fallido")
                return False
                
        except Exception as e:
            print(f"Error: {e}")
            return False
        finally:
            conn.close()
    
    def vulnerable_search_example(self, search_term: str) -> List[Dict[str, Any]]:
        """
        EJEMPLO VULNERABLE - Búsqueda con inyección SQL
        
        Demuestra inyección SQL en búsquedas
        
        Entrada esperada: search_term="Laptop"
        Entrada maliciosa: search_term="' UNION SELECT username, password, email, role FROM usuarios --"
        Salida esperada: Lista de productos o datos sensibles
        """
        print("⚠️  EJEMPLO VULNERABLE - Búsqueda con concatenación")
        print(f"Término de búsqueda: {search_term}")
        
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        try:
            # ¡PELIGROSO! - Permite inyección SQL
            query = f"SELECT * FROM productos WHERE nombre LIKE '%{search_term}%'"
            print(f"Query ejecutada: {query}")
            
            cursor.execute(query)
            results = cursor.fetchall()
            
            # Convertir a lista de diccionarios
            columns = [description[0] for description in cursor.description]
            products = [dict(zip(columns, row)) for row in results]
            
            print(f"Resultados encontrados: {len(products)}")
            for product in products:
                print(f"  - {product}")
            
            return products
            
        except Exception as e:
            print(f"Error: {e}")
            return []
        finally:
            conn.close()
    
    def safe_login_example(self, username: str, password: str) -> bool:
        """
        EJEMPLO SEGURO - Usar consultas parametrizadas
        
        Demuestra autenticación segura
        
        Entrada esperada: username="admin", password="admin123"
        Salida esperada: True/False basado en credenciales válidas
        """
        print("✅ EJEMPLO SEGURO - Consultas parametrizadas")
        print(f"Username: {username}")
        print(f"Password: {password}")
        
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        try:
            # Seguro - Consulta parametrizada
            query = "SELECT * FROM usuarios WHERE username=? AND password=?"
            hashed_password = hashlib.sha256(password.encode()).hexdigest()
            
            print(f"Query: {query}")
            print(f"Parámetros: username='{username}', password='[HASHED]'")
            
            cursor.execute(query, (username, hashed_password))
            result = cursor.fetchone()
            
            if result:
                print("✅ Login exitoso")
                return True
            else:
                print("❌ Login fallido")
                return False
                
        except Exception as e:
            print(f"Error: {e}")
            return False
        finally:
            conn.close()
    
    def safe_search_example(self, search_term: str) -> List[Dict[str, Any]]:
        """
        EJEMPLO SEGURO - Búsqueda con validación y consultas parametrizadas
        
        Demuestra búsqueda segura
        
        Entrada esperada: search_term="Laptop"
        Salida esperada: Lista de productos que coinciden con el término
        """
        print("✅ EJEMPLO SEGURO - Búsqueda con validación")
        print(f"Término de búsqueda: {search_term}")
        
        # Validar entrada
        if not self.validate_search_term(search_term):
            print("❌ Término de búsqueda inválido")
            return []
        
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        try:
            # Seguro - Consulta parametrizada
            query = "SELECT * FROM productos WHERE nombre LIKE ?"
            search_pattern = f"%{search_term}%"
            
            print(f"Query: {query}")
            print(f"Parámetros: search_pattern='{search_pattern}'")
            
            cursor.execute(query, (search_pattern,))
            results = cursor.fetchall()
            
            # Convertir a lista de diccionarios
            columns = [description[0] for description in cursor.description]
            products = [dict(zip(columns, row)) for row in results]
            
            print(f"Resultados encontrados: {len(products)}")
            for product in products:
                print(f"  - {product}")
            
            return products
            
        except Exception as e:
            print(f"Error: {e}")
            return []
        finally:
            conn.close()
    
    def validate_search_term(self, term: str) -> bool:
        """
        Valida el término de búsqueda
        
        Entrada esperada: "Laptop" o "Mouse"
        Salida esperada: True si es válido, False si contiene caracteres peligrosos
        """
        # Lista de caracteres peligrosos
        dangerous_chars = ["'", '"', ";", "--", "/*", "*/", "UNION", "SELECT", "INSERT", "UPDATE", "DELETE", "DROP"]
        
        term_upper = term.upper()
        for char in dangerous_chars:
            if char in term_upper:
                print(f"❌ Carácter peligroso detectado: {char}")
                return False
        
        # Validar longitud
        if len(term) > 50:
            print("❌ Término de búsqueda muy largo")
            return False
        
        return True
    
    def safe_orm_example(self, username: str) -> Optional[Dict[str, Any]]:
        """
        EJEMPLO SEGURO - Usar ORM (Object-Relational Mapping)
        
        Demuestra cómo usar un ORM simple para mayor seguridad
        
        Entrada esperada: username="admin"
        Salida esperada: Datos del usuario o None
        """
        print("✅ EJEMPLO SEGURO - ORM simple")
        print(f"Username: {username}")
        
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        try:
            # ORM simple - consulta parametrizada con validación
            if not self.validate_username(username):
                return None
            
            query = "SELECT id, username, email, role FROM usuarios WHERE username = ?"
            cursor.execute(query, (username,))
            result = cursor.fetchone()
            
            if result:
                user_data = {
                    'id': result[0],
                    'username': result[1],
                    'email': result[2],
                    'role': result[3]
                }
                print(f"Usuario encontrado: {user_data}")
                return user_data
            else:
                print("Usuario no encontrado")
                return None
                
        except Exception as e:
            print(f"Error: {e}")
            return None
        finally:
            conn.close()
    
    def validate_username(self, username: str) -> bool:
        """
        Valida el nombre de usuario
        
        Entrada esperada: "admin" o "juan"
        Salida esperada: True si es válido, False si contiene caracteres peligrosos
        """
        # Solo permitir caracteres alfanuméricos y guiones bajos
        if not re.match(r'^[a-zA-Z0-9_]+$', username):
            print("❌ Nombre de usuario contiene caracteres inválidos")
            return False
        
        # Validar longitud
        if len(username) < 3 or len(username) > 20:
            print("❌ Nombre de usuario debe tener entre 3 y 20 caracteres")
            return False
        
        return True

def demonstrate_sql_injection():
    """
    Función principal para demostrar las vulnerabilidades SQL
    
    Entrada esperada: Ninguna
    Salida esperada: Demostración de vulnerabilidades y mitigaciones
    """
    print("=" * 60)
    print("DEMOSTRACIÓN DE INYECCIÓN SQL EN PYTHON")
    print("=" * 60)
    
    demo = SQLInjectionDemo()
    
    # 1. Demostrar login vulnerable
    print("\n1. VULNERABILIDAD EN LOGIN")
    print("-" * 40)
    demo.vulnerable_login_example("admin", "admin123")  # Login legítimo
    demo.vulnerable_login_example("admin' OR '1'='1' --", "cualquiera")  # Bypass de autenticación
    
    # 2. Demostrar búsqueda vulnerable
    print("\n2. VULNERABILIDAD EN BÚSQUEDA")
    print("-" * 40)
    demo.vulnerable_search_example("Laptop")  # Búsqueda legítima
    demo.vulnerable_search_example("' UNION SELECT username, password, email, role FROM usuarios --")  # Extracción de datos
    
    # 3. Demostrar soluciones seguras
    print("\n3. SOLUCIONES SEGURAS")
    print("-" * 40)
    
    # Login seguro
    demo.safe_login_example("admin", "admin123")
    demo.safe_login_example("admin' OR '1'='1' --", "cualquiera")  # Debería fallar
    
    # Búsqueda segura
    demo.safe_search_example("Laptop")
    demo.safe_search_example("' UNION SELECT * FROM usuarios --")  # Debería ser rechazada
    
    # ORM seguro
    demo.safe_orm_example("admin")
    demo.safe_orm_example("admin'; DROP TABLE usuarios; --")  # Debería ser rechazada
    
    print("\n" + "=" * 60)
    print("RECOMENDACIONES DE SEGURIDAD:")
    print("=" * 60)
    print("1. SIEMPRE usa consultas parametrizadas (prepared statements)")
    print("2. Valida y sanitiza todas las entradas del usuario")
    print("3. Usa listas blancas de caracteres permitidos")
    print("4. Implementa el principio de mínimo privilegio en la BD")
    print("5. Usa ORMs que manejen automáticamente la parametrización")
    print("6. Escapa caracteres especiales en consultas dinámicas")
    print("7. Implementa logging y monitoreo de consultas SQL")
    print("8. Usa WAF (Web Application Firewall) como capa adicional")

if __name__ == "__main__":
    demonstrate_sql_injection()
