#!/usr/bin/env python3
"""
Ejemplos de Inyección de Código en Python
==========================================

Este archivo demuestra diferentes tipos de inyección de código en Python
y cómo protegerse contra ellos.

Propósito: Enseñar las vulnerabilidades de inyección de código y sus mitigaciones
Entrada esperada: Código malicioso como entrada de usuario
Salida esperada: Ejecución no autorizada de código o error controlado

Autor: Profesor de Ciberseguridad
Fecha: 2024
"""

import os
import sys
import json
import pickle
import subprocess
from typing import Any, Dict, List

class CodeInjectionDemo:
    """
    Clase para demostrar diferentes tipos de inyección de código
    """
    
    def __init__(self):
        self.safe_operations = {
            'add': lambda x, y: x + y,
            'subtract': lambda x, y: x - y,
            'multiply': lambda x, y: x * y,
            'divide': lambda x, y: x / y if y != 0 else 0
        }
    
    def vulnerable_eval_example(self, user_input: str) -> Any:
        """
        EJEMPLO VULNERABLE - NUNCA USAR EN PRODUCCIÓN
        
        Demuestra cómo eval() puede ejecutar código arbitrario
        
        Entrada esperada: "2 + 2" o "__import__('os').system('ls')"
        Salida esperada: Resultado de la operación o ejecución de comando
        """
        print("⚠️  EJEMPLO VULNERABLE - eval()")
        print(f"Entrada del usuario: {user_input}")
        
        try:
            # ¡MUY PELIGROSO! - eval() ejecuta cualquier código Python
            result = eval(user_input)
            print(f"Resultado: {result}")
            return result
        except Exception as e:
            print(f"Error: {e}")
            return None
    
    def vulnerable_exec_example(self, user_input: str) -> None:
        """
        EJEMPLO VULNERABLE - NUNCA USAR EN PRODUCCIÓN
        
        Demuestra cómo exec() puede ejecutar código arbitrario
        
        Entrada esperada: "print('Hola mundo')" o "os.system('whoami')"
        Salida esperada: Ejecución del código o comando del sistema
        """
        print("⚠️  EJEMPLO VULNERABLE - exec()")
        print(f"Entrada del usuario: {user_input}")
        
        try:
            # ¡MUY PELIGROSO! - exec() ejecuta cualquier código Python
            exec(user_input)
        except Exception as e:
            print(f"Error: {e}")
    
    def vulnerable_pickle_example(self, malicious_data: bytes) -> Any:
        """
        EJEMPLO VULNERABLE - NUNCA USAR CON DATOS NO CONFIABLES
        
        Demuestra cómo pickle puede ejecutar código arbitrario
        
        Entrada esperada: Datos pickle maliciosos
        Salida esperada: Ejecución de código durante la deserialización
        """
        print("⚠️  EJEMPLO VULNERABLE - pickle.loads()")
        print("Deserializando datos pickle...")
        
        try:
            # ¡PELIGROSO! - pickle puede ejecutar código durante deserialización
            result = pickle.loads(malicious_data)
            print(f"Resultado: {result}")
            return result
        except Exception as e:
            print(f"Error: {e}")
            return None
    
    def safe_calculator_example(self, operation: str, x: float, y: float) -> float:
        """
        EJEMPLO SEGURO - Usar diccionario de operaciones permitidas
        
        Demuestra cómo implementar un calculador seguro
        
        Entrada esperada: operation="add", x=5, y=3
        Salida esperada: 8.0
        """
        print("✅ EJEMPLO SEGURO - Lista blanca de operaciones")
        print(f"Operación: {operation}, x: {x}, y: {y}")
        
        if operation not in self.safe_operations:
            raise ValueError(f"Operación no permitida: {operation}")
        
        try:
            result = self.safe_operations[operation](x, y)
            print(f"Resultado: {result}")
            return result
        except Exception as e:
            print(f"Error: {e}")
            return 0
    
    def safe_json_parser_example(self, json_string: str) -> Dict[str, Any]:
        """
        EJEMPLO SEGURO - Usar json en lugar de pickle
        
        Demuestra cómo deserializar datos de forma segura
        
        Entrada esperada: '{"name": "Juan", "age": 30}'
        Salida esperada: {"name": "Juan", "age": 30}
        """
        print("✅ EJEMPLO SEGURO - json.loads()")
        print(f"JSON string: {json_string}")
        
        try:
            # Seguro - json no ejecuta código
            result = json.loads(json_string)
            print(f"Resultado: {result}")
            return result
        except json.JSONDecodeError as e:
            print(f"Error de JSON: {e}")
            return {}
    
    def safe_command_execution_example(self, command: str) -> str:
        """
        EJEMPLO SEGURO - Validación y sanitización de comandos
        
        Demuestra cómo ejecutar comandos de forma segura
        
        Entrada esperada: "ls" o "date"
        Salida esperada: Salida del comando o error
        """
        print("✅ EJEMPLO SEGURO - Comandos validados")
        print(f"Comando: {command}")
        
        # Lista blanca de comandos permitidos
        allowed_commands = ['ls', 'date', 'whoami', 'pwd']
        
        if command not in allowed_commands:
            print(f"Comando no permitido: {command}")
            return ""
        
        try:
            # Usar subprocess con shell=False para mayor seguridad
            result = subprocess.run(
                [command], 
                capture_output=True, 
                text=True, 
                timeout=5
            )
            print(f"Salida: {result.stdout}")
            return result.stdout
        except subprocess.TimeoutExpired:
            print("Comando expiró")
            return ""
        except Exception as e:
            print(f"Error: {e}")
            return ""

def create_malicious_pickle():
    """
    Crea un archivo pickle malicioso para demostración
    
    Entrada esperada: Ninguna
    Salida esperada: Archivo pickle que ejecuta código al deserializarse
    """
    print("🔧 Creando archivo pickle malicioso...")
    
    # Código malicioso que se ejecutará al deserializar
    malicious_code = """
import os
print("¡Código malicioso ejecutado!")
os.system("echo 'Sistema comprometido'")
"""
    
    # Crear una clase maliciosa
    class MaliciousClass:
        def __reduce__(self):
            return (exec, (malicious_code,))
    
    # Serializar el objeto malicioso
    malicious_pickle = pickle.dumps(MaliciousClass())
    
    # Guardar en archivo
    with open('malicious.pickle', 'wb') as f:
        f.write(malicious_pickle)
    
    print("Archivo malicious.pickle creado")
    return malicious_pickle

def demonstrate_vulnerabilities():
    """
    Función principal para demostrar las vulnerabilidades
    
    Entrada esperada: Ninguna
    Salida esperada: Demostración de vulnerabilidades y mitigaciones
    """
    print("=" * 60)
    print("DEMOSTRACIÓN DE INYECCIÓN DE CÓDIGO EN PYTHON")
    print("=" * 60)
    
    demo = CodeInjectionDemo()
    
    # 1. Demostrar eval() vulnerable
    print("\n1. VULNERABILIDAD CON eval()")
    print("-" * 40)
    demo.vulnerable_eval_example("2 + 2")  # Entrada legítima
    demo.vulnerable_eval_example("__import__('os').system('echo Hola')")  # Entrada maliciosa
    
    # 2. Demostrar exec() vulnerable
    print("\n2. VULNERABILIDAD CON exec()")
    print("-" * 40)
    demo.vulnerable_exec_example("print('Hola desde exec')")  # Entrada legítima
    demo.vulnerable_exec_example("import os; os.system('whoami')")  # Entrada maliciosa
    
    # 3. Demostrar pickle vulnerable
    print("\n3. VULNERABILIDAD CON pickle")
    print("-" * 40)
    malicious_pickle = create_malicious_pickle()
    demo.vulnerable_pickle_example(malicious_pickle)
    
    # 4. Demostrar soluciones seguras
    print("\n4. SOLUCIONES SEGURAS")
    print("-" * 40)
    
    # Calculador seguro
    demo.safe_calculator_example("add", 5, 3)
    demo.safe_calculator_example("divide", 10, 2)
    
    # JSON seguro
    demo.safe_json_parser_example('{"name": "Juan", "age": 30}')
    
    # Comandos seguros
    demo.safe_command_execution_example("date")
    demo.safe_command_execution_example("ls")
    
    print("\n" + "=" * 60)
    print("RECOMENDACIONES DE SEGURIDAD:")
    print("=" * 60)
    print("1. NUNCA uses eval() o exec() con entrada del usuario")
    print("2. Usa listas blancas de operaciones permitidas")
    print("3. Prefiere json sobre pickle para datos no confiables")
    print("4. Valida y sanitiza todas las entradas")
    print("5. Usa subprocess con shell=False para comandos")
    print("6. Implementa timeouts para operaciones externas")

if __name__ == "__main__":
    demonstrate_vulnerabilities()
