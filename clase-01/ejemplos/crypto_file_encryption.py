#!/usr/bin/env python3
"""
Ejemplos de Criptografía con PyCryptodome
==========================================

Este archivo demuestra diferentes técnicas de criptografía usando PyCryptodome
para proteger datos sensibles.

Propósito: Enseñar criptografía práctica para proteger archivos y datos
Entrada esperada: Archivos de texto y datos sensibles
Salida esperada: Archivos cifrados y operaciones criptográficas seguras

Autor: Profesor de Ciberseguridad
Fecha: 2024

Requisitos: pip install pycryptodome
"""

import os
import base64
import hashlib
from typing import Tuple, Optional
from Crypto.Cipher import AES, ChaCha20_Poly1305
from Crypto.Random import get_random_bytes
from Crypto.Protocol.KDF import PBKDF2
from Crypto.Hash import SHA256, SHA3_256
from Crypto.Signature import pkcs1_15
from Crypto.PublicKey import RSA

class CryptoDemo:
    """
    Clase para demostrar diferentes técnicas de criptografía
    """
    
    def __init__(self):
        self.key_size = 32  # 256 bits para AES-256
        self.iv_size = 16   # 128 bits para IV
    
    def generate_random_key(self) -> bytes:
        """
        Genera una clave aleatoria segura
        
        Entrada esperada: Ninguna
        Salida esperada: Clave de 32 bytes (256 bits)
        """
        print("🔑 Generando clave aleatoria...")
        key = get_random_bytes(self.key_size)
        print(f"Clave generada: {key.hex()}")
        return key
    
    def derive_key_from_password(self, password: str, salt: bytes = None) -> Tuple[bytes, bytes]:
        """
        Deriva una clave criptográfica de una contraseña usando PBKDF2
        
        Entrada esperada: password="mi_contraseña_secreta"
        Salida esperada: (clave_derivada, salt_usado)
        """
        print("🔐 Derivando clave de contraseña...")
        
        if salt is None:
            salt = get_random_bytes(16)
        
        # PBKDF2 con 100,000 iteraciones (recomendación OWASP)
        key = PBKDF2(password, salt, self.key_size, count=100000, hmac_hash_module=SHA256)
        
        print(f"Salt: {salt.hex()}")
        print(f"Clave derivada: {key.hex()}")
        return key, salt
    
    def aes_encrypt_file(self, file_path: str, key: bytes) -> str:
        """
        Cifra un archivo usando AES-256-GCM
        
        Entrada esperada: file_path="documento.txt", key=clave_de_32_bytes
        Salida esperada: Archivo cifrado con extensión .enc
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
    
    def aes_decrypt_file(self, encrypted_file: str, key: bytes) -> str:
        """
        Descifra un archivo usando AES-256-GCM
        
        Entrada esperada: encrypted_file="documento.txt.enc", key=clave_de_32_bytes
        Salida esperada: Archivo descifrado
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
    
    def chacha20_encrypt_text(self, text: str, key: bytes) -> Tuple[bytes, bytes]:
        """
        Cifra texto usando ChaCha20-Poly1305
        
        Entrada esperada: text="Mensaje secreto", key=clave_de_32_bytes
        Salida esperada: (datos_cifrados, nonce)
        """
        print("🔒 Cifrando texto con ChaCha20-Poly1305...")
        
        # Generar nonce aleatorio
        nonce = get_random_bytes(12)  # 96 bits para ChaCha20
        
        # Crear cifrador
        cipher = ChaCha20_Poly1305.new(key=key, nonce=nonce)
        
        # Cifrar texto
        ciphertext, tag = cipher.encrypt_and_digest(text.encode('utf-8'))
        
        print(f"Nonce: {nonce.hex()}")
        print(f"Tag: {tag.hex()}")
        print(f"Ciphertext: {ciphertext.hex()}")
        
        return ciphertext, nonce
    
    def chacha20_decrypt_text(self, ciphertext: bytes, key: bytes, nonce: bytes) -> Optional[str]:
        """
        Descifra texto usando ChaCha20-Poly1305
        
        Entrada esperada: ciphertext, key, nonce
        Salida esperada: Texto descifrado o None si falla
        """
        print("🔓 Descifrando texto con ChaCha20-Poly1305...")
        
        try:
            # Separar tag y ciphertext
            tag = ciphertext[-16:]
            ciphertext = ciphertext[:-16]
            
            # Crear descifrador
            cipher = ChaCha20_Poly1305.new(key=key, nonce=nonce)
            
            # Descifrar y verificar
            plaintext = cipher.decrypt_and_verify(ciphertext, tag)
            
            print(f"✅ Texto descifrado: {plaintext.decode('utf-8')}")
            return plaintext.decode('utf-8')
            
        except ValueError as e:
            print(f"❌ Error de autenticación: {e}")
            return None
    
    def generate_rsa_keypair(self) -> Tuple[RSA.RsaKey, RSA.RsaKey]:
        """
        Genera un par de claves RSA
        
        Entrada esperada: Ninguna
        Salida esperada: (clave_privada, clave_publica)
        """
        print("🔑 Generando par de claves RSA...")
        
        # Generar par de claves RSA de 2048 bits
        key = RSA.generate(2048)
        private_key = key
        public_key = key.publickey()
        
        print("✅ Par de claves RSA generado")
        return private_key, public_key
    
    def rsa_sign_data(self, data: bytes, private_key: RSA.RsaKey) -> bytes:
        """
        Firma datos usando RSA
        
        Entrada esperada: data=b"datos_a_firmar", private_key=clave_privada_rsa
        Salida esperada: Firma digital
        """
        print("✍️  Firmando datos con RSA...")
        
        # Crear hash de los datos
        hash_obj = SHA256.new(data)
        
        # Firmar con clave privada
        signature = pkcs1_15.new(private_key).sign(hash_obj)
        
        print(f"Firma: {signature.hex()}")
        return signature
    
    def rsa_verify_signature(self, data: bytes, signature: bytes, public_key: RSA.RsaKey) -> bool:
        """
        Verifica una firma RSA
        
        Entrada esperada: data, signature, public_key
        Salida esperada: True si la firma es válida, False en caso contrario
        """
        print("🔍 Verificando firma RSA...")
        
        try:
            # Crear hash de los datos
            hash_obj = SHA256.new(data)
            
            # Verificar firma
            pkcs1_15.new(public_key).verify(hash_obj, signature)
            print("✅ Firma válida")
            return True
            
        except ValueError:
            print("❌ Firma inválida")
            return False
    
    def hash_password_secure(self, password: str, salt: bytes = None) -> Tuple[str, bytes]:
        """
        Crea un hash seguro de contraseña usando SHA-3
        
        Entrada esperada: password="mi_contraseña"
        Salida esperada: (hash_hex, salt_usado)
        """
        print("🔐 Creando hash seguro de contraseña...")
        
        if salt is None:
            salt = get_random_bytes(32)
        
        # Usar SHA-3 para mayor seguridad
        hash_obj = SHA3_256.new()
        hash_obj.update(salt + password.encode('utf-8'))
        password_hash = hash_obj.hexdigest()
        
        print(f"Salt: {salt.hex()}")
        print(f"Hash: {password_hash}")
        return password_hash, salt
    
    def verify_password(self, password: str, stored_hash: str, salt: bytes) -> bool:
        """
        Verifica una contraseña contra su hash almacenado
        
        Entrada esperada: password, stored_hash, salt
        Salida esperada: True si la contraseña es correcta
        """
        print("🔍 Verificando contraseña...")
        
        # Calcular hash de la contraseña proporcionada
        hash_obj = SHA3_256.new()
        hash_obj.update(salt + password.encode('utf-8'))
        calculated_hash = hash_obj.hexdigest()
        
        # Comparar hashes de forma segura
        is_valid = hash_obj.digest() == bytes.fromhex(stored_hash)
        
        if is_valid:
            print("✅ Contraseña correcta")
        else:
            print("❌ Contraseña incorrecta")
        
        return is_valid

def create_sample_file():
    """
    Crea un archivo de muestra para las demostraciones
    
    Entrada esperada: Ninguna
    Salida esperada: Archivo de texto con contenido de muestra
    """
    sample_content = """
INFORMACIÓN CONFIDENCIAL
========================

Este es un documento de prueba que contiene información sensible.
Incluye datos personales, números de cuenta y otros secretos.

Datos de prueba:
- Usuario: admin
- Contraseña: secret123
- Cuenta bancaria: 1234-5678-9012-3456
- PIN: 1234

Este archivo será cifrado para demostrar la protección de datos.
"""
    
    with open('documento_confidencial.txt', 'w', encoding='utf-8') as f:
        f.write(sample_content)
    
    print("📄 Archivo de muestra creado: documento_confidencial.txt")
    return 'documento_confidencial.txt'

def demonstrate_cryptography():
    """
    Función principal para demostrar técnicas de criptografía
    
    Entrada esperada: Ninguna
    Salida esperada: Demostración completa de criptografía
    """
    print("=" * 60)
    print("DEMOSTRACIÓN DE CRIPTOGRAFÍA CON PYCRYPTODOME")
    print("=" * 60)
    
    demo = CryptoDemo()
    
    # 1. Generación de claves
    print("\n1. GENERACIÓN DE CLAVES")
    print("-" * 40)
    random_key = demo.generate_random_key()
    derived_key, salt = demo.derive_key_from_password("mi_contraseña_secreta")
    
    # 2. Cifrado de archivos
    print("\n2. CIFRADO DE ARCHIVOS")
    print("-" * 40)
    sample_file = create_sample_file()
    encrypted_file = demo.aes_encrypt_file(sample_file, random_key)
    decrypted_file = demo.aes_decrypt_file(encrypted_file, random_key)
    
    # 3. Cifrado de texto
    print("\n3. CIFRADO DE TEXTO")
    print("-" * 40)
    text = "Este es un mensaje secreto que necesita protección"
    ciphertext, nonce = demo.chacha20_encrypt_text(text, random_key)
    decrypted_text = demo.chacha20_decrypt_text(ciphertext + b'\x00' * 16, random_key, nonce)
    
    # 4. Firma digital
    print("\n4. FIRMA DIGITAL")
    print("-" * 40)
    private_key, public_key = demo.generate_rsa_keypair()
    data_to_sign = b"Documento importante que necesita ser firmado"
    signature = demo.rsa_sign_data(data_to_sign, private_key)
    is_valid = demo.rsa_verify_signature(data_to_sign, signature, public_key)
    
    # 5. Hash de contraseñas
    print("\n5. HASH DE CONTRASEÑAS")
    print("-" * 40)
    password = "mi_contraseña_super_secreta"
    password_hash, password_salt = demo.hash_password_secure(password)
    is_password_valid = demo.verify_password(password, password_hash, password_salt)
    is_wrong_password_valid = demo.verify_password("contraseña_incorrecta", password_hash, password_salt)
    
    # Limpiar archivos temporales
    print("\n🧹 Limpiando archivos temporales...")
    for file in [sample_file, encrypted_file, decrypted_file]:
        if os.path.exists(file):
            os.remove(file)
            print(f"Eliminado: {file}")
    
    print("\n" + "=" * 60)
    print("RECOMENDACIONES DE SEGURIDAD CRIPTOGRÁFICA:")
    print("=" * 60)
    print("1. Usa AES-256-GCM para cifrado simétrico")
    print("2. Usa ChaCha20-Poly1305 como alternativa moderna")
    print("3. Deriva claves de contraseñas con PBKDF2 (100,000+ iteraciones)")
    print("4. Genera IVs/nonces aleatorios para cada operación")
    print("5. Usa RSA-2048 o superior para cifrado asimétrico")
    print("6. Implementa autenticación de mensajes (HMAC, GCM, Poly1305)")
    print("7. Usa SHA-3 para hashing de contraseñas")
    print("8. Almacena hashes con salt único por usuario")
    print("9. Implementa rotación de claves regularmente")
    print("10. Usa bibliotecas criptográficas bien auditadas")

if __name__ == "__main__":
    demonstrate_cryptography()
