#!/usr/bin/env python3
"""
Ejemplos de Clases con PyCryptodome
===================================

Este archivo contiene ejemplos de clases que utilizan PyCryptodome para
criptografía, cifrado de datos y protección de información sensible.

Propósito: Demostrar el uso de PyCryptodome en ciberseguridad
Entrada esperada: Datos sensibles y archivos para cifrar
Salida esperada: Datos cifrados y operaciones criptográficas seguras

Autor: Profesor de Ciberseguridad
Fecha: 2024
"""

from Crypto.Cipher import AES, ChaCha20_Poly1305
from Crypto.Random import get_random_bytes
from Crypto.Protocol.KDF import PBKDF2
from Crypto.Hash import SHA256, SHA3_256
from Crypto.Signature import pkcs1_15
from Crypto.PublicKey import RSA
import os
from typing import Tuple, Optional

class FileEncryptor:
    """
    Clase para cifrar y descifrar archivos usando PyCryptodome
    
    PyCryptodome es una biblioteca de criptografía para Python que implementa
    algoritmos criptográficos modernos y seguros.
    
    Casos de uso en ciberseguridad:
    - Cifrado de archivos sensibles
    - Protección de datos en tránsito
    - Almacenamiento seguro de contraseñas
    - Implementación de protocolos seguros
    """
    
    def __init__(self, key_size: int = 32):
        """
        Inicializa el cifrador de archivos
        
        Args:
            key_size: Tamaño de la clave en bytes (32 = 256 bits)
        """
        self.key_size = key_size
        self.iv_size = 16  # 128 bits para IV
    
    def generate_key(self) -> bytes:
        """
        Genera una clave aleatoria segura
        
        Entrada esperada: Ninguna
        Salida esperada: Clave de 32 bytes (256 bits)
        
        Ejemplo:
            encryptor = FileEncryptor()
            key = encryptor.generate_key()
        """
        print("🔑 Generando clave aleatoria...")
        key = get_random_bytes(self.key_size)
        print(f"✅ Clave generada: {key.hex()}")
        return key
    
    def derive_key_from_password(self, password: str, salt: bytes = None) -> Tuple[bytes, bytes]:
        """
        Deriva una clave criptográfica de una contraseña
        
        Entrada esperada: password="mi_contraseña_secreta"
        Salida esperada: (clave_derivada, salt_usado)
        
        Ejemplo:
            encryptor = FileEncryptor()
            key, salt = encryptor.derive_key_from_password("mi_password")
        """
        print("🔐 Derivando clave de contraseña...")
        
        if salt is None:
            salt = get_random_bytes(16)
        
        # PBKDF2 con 100,000 iteraciones (recomendación OWASP)
        key = PBKDF2(password, salt, self.key_size, count=100000, hmac_hash_module=SHA256)
        
        print(f"✅ Clave derivada con salt: {salt.hex()}")
        return key, salt
    
    def encrypt_file(self, file_path: str, key: bytes) -> str:
        """
        Cifra un archivo usando AES-256-GCM
        
        Entrada esperada: file_path="documento.txt", key=clave_de_32_bytes
        Salida esperada: Archivo cifrado con extensión .enc
        
        Ejemplo:
            encryptor = FileEncryptor()
            key = encryptor.generate_key()
            encrypted_file = encryptor.encrypt_file("secreto.txt", key)
        """
        print(f"🔒 Cifrando archivo: {file_path}")
        
        if not os.path.exists(file_path):
            print(f"❌ Archivo no encontrado: {file_path}")
            return ""
        
        # Generar IV aleatorio
        iv = get_random_bytes(self.iv_size)
        
        # Crear cifrador AES-GCM
        cipher = AES.new(key, AES.MODE_GCM, iv)
        
        # Leer archivo
        with open(file_path, 'rb') as f:
            plaintext = f.read()
        
        # Cifrar datos
        ciphertext, tag = cipher.encrypt_and_digest(plaintext)
        
        # Crear archivo cifrado
        encrypted_file = file_path + '.enc'
        with open(encrypted_file, 'wb') as f:
            f.write(iv)      # IV (16 bytes)
            f.write(tag)     # Tag de autenticación (16 bytes)
            f.write(ciphertext)  # Datos cifrados
        
        print(f"✅ Archivo cifrado guardado como: {encrypted_file}")
        return encrypted_file
    
    def decrypt_file(self, encrypted_file: str, key: bytes) -> str:
        """
        Descifra un archivo usando AES-256-GCM
        
        Entrada esperada: encrypted_file="documento.txt.enc", key=clave_de_32_bytes
        Salida esperada: Archivo descifrado
        
        Ejemplo:
            encryptor = FileEncryptor()
            decrypted_file = encryptor.decrypt_file("secreto.txt.enc", key)
        """
        print(f"🔓 Descifrando archivo: {encrypted_file}")
        
        if not os.path.exists(encrypted_file):
            print(f"❌ Archivo cifrado no encontrado: {encrypted_file}")
            return ""
        
        # Leer archivo cifrado
        with open(encrypted_file, 'rb') as f:
            iv = f.read(16)          # IV
            tag = f.read(16)         # Tag de autenticación
            ciphertext = f.read()    # Datos cifrados
        
        # Crear descifrador
        cipher = AES.new(key, AES.MODE_GCM, iv)
        
        try:
            # Descifrar y verificar autenticación
            plaintext = cipher.decrypt_and_verify(ciphertext, tag)
            
            # Guardar archivo descifrado
            decrypted_file = encrypted_file.replace('.enc', '.dec')
            with open(decrypted_file, 'wb') as f:
                f.write(plaintext)
            
            print(f"✅ Archivo descifrado guardado como: {decrypted_file}")
            return decrypted_file
            
        except ValueError as e:
            print(f"❌ Error de autenticación: {e}")
            return ""

class PasswordManager:
    """
    Clase para manejo seguro de contraseñas usando PyCryptodome
    
    Útil para:
    - Almacenamiento seguro de contraseñas
    - Verificación de credenciales
    - Generación de hashes seguros
    """
    
    def __init__(self):
        self.salt_size = 32  # 256 bits para salt
    
    def hash_password(self, password: str, salt: bytes = None) -> Tuple[str, bytes]:
        """
        Crea un hash seguro de contraseña usando SHA-3
        
        Entrada esperada: password="mi_contraseña"
        Salida esperada: (hash_hex, salt_usado)
        
        Ejemplo:
            manager = PasswordManager()
            hash_value, salt = manager.hash_password("mi_password")
        """
        print("🔐 Creando hash seguro de contraseña...")
        
        if salt is None:
            salt = get_random_bytes(self.salt_size)
        
        # Usar SHA-3 para mayor seguridad
        hash_obj = SHA3_256.new()
        hash_obj.update(salt + password.encode('utf-8'))
        password_hash = hash_obj.hexdigest()
        
        print(f"✅ Hash creado con salt: {salt.hex()}")
        return password_hash, salt
    
    def verify_password(self, password: str, stored_hash: str, salt: bytes) -> bool:
        """
        Verifica una contraseña contra su hash almacenado
        
        Entrada esperada: password, stored_hash, salt
        Salida esperada: True si la contraseña es correcta
        
        Ejemplo:
            manager = PasswordManager()
            is_valid = manager.verify_password("mi_password", hash_value, salt)
        """
        print("🔍 Verificando contraseña...")
        
        # Calcular hash de la contraseña proporcionada
        hash_obj = SHA3_256.new()
        hash_obj.update(salt + password.encode('utf-8'))
        calculated_hash = hash_obj.hexdigest()
        
        # Comparar hashes de forma segura
        is_valid = calculated_hash == stored_hash
        
        if is_valid:
            print("✅ Contraseña correcta")
        else:
            print("❌ Contraseña incorrecta")
        
        return is_valid

class DigitalSignature:
    """
    Clase para firmas digitales usando PyCryptodome
    
    Útil para:
    - Verificación de autenticidad
    - Integridad de datos
    - No repudio
    """
    
    def __init__(self, key_size: int = 2048):
        """
        Inicializa el sistema de firmas digitales
        
        Args:
            key_size: Tamaño de la clave RSA en bits
        """
        self.key_size = key_size
        self.private_key = None
        self.public_key = None
    
    def generate_keypair(self) -> Tuple[RSA.RsaKey, RSA.RsaKey]:
        """
        Genera un par de claves RSA
        
        Entrada esperada: Ninguna
        Salida esperada: (clave_privada, clave_publica)
        
        Ejemplo:
            signer = DigitalSignature()
            private_key, public_key = signer.generate_keypair()
        """
        print("🔑 Generando par de claves RSA...")
        
        # Generar par de claves RSA
        key = RSA.generate(self.key_size)
        self.private_key = key
        self.public_key = key.publickey()
        
        print(f"✅ Par de claves RSA de {self.key_size} bits generado")
        return self.private_key, self.public_key
    
    def sign_data(self, data: bytes) -> bytes:
        """
        Firma datos usando la clave privada
        
        Entrada esperada: data=b"datos_a_firmar"
        Salida esperada: Firma digital
        
        Ejemplo:
            signer = DigitalSignature()
            signature = signer.sign_data(b"Documento importante")
        """
        if not self.private_key:
            print("❌ No hay clave privada disponible")
            return b""
        
        print("✍️  Firmando datos...")
        
        # Crear hash de los datos
        hash_obj = SHA256.new(data)
        
        # Firmar con clave privada
        signature = pkcs1_15.new(self.private_key).sign(hash_obj)
        
        print(f"✅ Firma creada: {signature.hex()}")
        return signature
    
    def verify_signature(self, data: bytes, signature: bytes) -> bool:
        """
        Verifica una firma digital
        
        Entrada esperada: data, signature
        Salida esperada: True si la firma es válida
        
        Ejemplo:
            signer = DigitalSignature()
            is_valid = signer.verify_signature(data, signature)
        """
        if not self.public_key:
            print("❌ No hay clave pública disponible")
            return False
        
        print("🔍 Verificando firma digital...")
        
        try:
            # Crear hash de los datos
            hash_obj = SHA256.new(data)
            
            # Verificar firma
            pkcs1_15.new(self.public_key).verify(hash_obj, signature)
            print("✅ Firma válida")
            return True
            
        except ValueError:
            print("❌ Firma inválida")
            return False

def demonstrate_pycryptodome_examples():
    """
    Función para demostrar los ejemplos de PyCryptodome
    
    Entrada esperada: Ninguna
    Salida esperada: Demostración de funcionalidades criptográficas
    """
    print("=" * 60)
    print("DEMOSTRACIÓN DE PYCRYPTODOME - CRIPTOGRAFÍA")
    print("=" * 60)
    
    # Ejemplo 1: Cifrado de archivos
    print("\n1. CIFRADO DE ARCHIVOS")
    print("-" * 40)
    
    encryptor = FileEncryptor()
    
    # Generar clave
    key = encryptor.generate_key()
    
    # Crear archivo de prueba
    test_content = "Este es un documento confidencial que necesita protección."
    with open("test_document.txt", "w") as f:
        f.write(test_content)
    
    # Cifrar archivo
    encrypted_file = encryptor.encrypt_file("test_document.txt", key)
    
    # Descifrar archivo
    if encrypted_file:
        decrypted_file = encryptor.decrypt_file(encrypted_file, key)
    
    # Limpiar archivos de prueba
    for file in ["test_document.txt", encrypted_file, decrypted_file]:
        if file and os.path.exists(file):
            os.remove(file)
    
    # Ejemplo 2: Manejo de contraseñas
    print("\n2. MANEJO DE CONTRASEÑAS")
    print("-" * 40)
    
    manager = PasswordManager()
    
    # Crear hash de contraseña
    password = "mi_contraseña_secreta"
    hash_value, salt = manager.hash_password(password)
    
    # Verificar contraseña correcta
    is_valid = manager.verify_password(password, hash_value, salt)
    
    # Verificar contraseña incorrecta
    is_invalid = manager.verify_password("contraseña_incorrecta", hash_value, salt)
    
    # Ejemplo 3: Firmas digitales
    print("\n3. FIRMAS DIGITALES")
    print("-" * 40)
    
    signer = DigitalSignature()
    
    # Generar par de claves
    private_key, public_key = signer.generate_keypair()
    
    # Firmar datos
    data = b"Documento importante que necesita ser firmado"
    signature = signer.sign_data(data)
    
    # Verificar firma
    is_signature_valid = signer.verify_signature(data, signature)
    
    print("\n" + "=" * 60)
    print("INFORMACIÓN SOBRE PYCRYPTODOME:")
    print("=" * 60)
    print("🔐 PyCryptodome implementa algoritmos criptográficos modernos")
    print("🛡️  Soporta AES, RSA, SHA, y otros algoritmos seguros")
    print("🔑 Ideal para cifrado de datos y autenticación")
    print("⚠️  Siempre usa claves fuertes y almacena salt por separado")
    print("🎯 Recomendado para aplicaciones de producción")

if __name__ == "__main__":
    demonstrate_pycryptodome_examples()
