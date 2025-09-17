# Ejemplos de Ciberseguridad con Python

Este directorio contiene ejemplos prácticos de clases en Python para ciberseguridad, organizados por biblioteca y con documentación completa.

## 📁 Estructura de Archivos

```
ejemplos/
├── README.md                           # Este archivo
├── requirements.txt                    # Dependencias necesarias
├── class_examples.py                   # Índice principal de ejemplos
├── scapy_examples.py                   # Análisis de red con Scapy
├── pycryptodome_examples.py            # Criptografía con PyCryptodome
├── requests_examples.py                # Pruebas web con Requests
├── paramiko_examples.py                # Conexiones SSH con Paramiko
├── nmap_examples.py                    # Escaneo de red con Nmap
├── beautifulsoup_examples.py           # Análisis web con BeautifulSoup
└── regex_examples.py                   # Validación con Regex
```

## 🚀 Instalación

1. **Instalar dependencias:**
   ```bash
   pip install -r requirements.txt
   ```

2. **Instalar Nmap (requerido para ejemplos de nmap):**
   - **Windows:** Descargar desde [nmap.org](https://nmap.org/download.html)
   - **Linux:** `sudo apt-get install nmap`
   - **macOS:** `brew install nmap`

## 📚 Uso de los Ejemplos

### Ejecutar el índice principal
```bash
python class_examples.py
```

### Ejecutar un ejemplo específico
```bash
python class_examples.py --run scapy
python class_examples.py --run pycryptodome
python class_examples.py --run requests
```

### Ver información de una biblioteca
```bash
python class_examples.py --info scapy
python class_examples.py --info pycryptodome
```

### Verificar archivos
```bash
python class_examples.py --check
```

## 🔧 Bibliotecas Incluidas

### 1. Scapy (`scapy_examples.py`)
- **Propósito:** Análisis de red y manipulación de paquetes
- **Clases principales:** `NetworkAnalyzer`, `PacketCrafting`
- **Casos de uso:**
  - Pentesting y pruebas de penetración
  - Análisis de tráfico de red
  - Detección de intrusiones
  - Pruebas de firewall e IDS

### 2. PyCryptodome (`pycryptodome_examples.py`)
- **Propósito:** Criptografía y cifrado de datos
- **Clases principales:** `FileEncryptor`, `PasswordManager`, `DigitalSignature`
- **Casos de uso:**
  - Cifrado de archivos sensibles
  - Protección de datos en tránsito
  - Almacenamiento seguro de contraseñas
  - Implementación de protocolos seguros

### 3. Requests (`requests_examples.py`)
- **Propósito:** Pruebas de seguridad web y APIs
- **Clases principales:** `WebSecurityTester`
- **Casos de uso:**
  - Testing de APIs y endpoints
  - Análisis de respuestas HTTP
  - Fuzzing de parámetros
  - Automatización de pruebas de penetración

### 4. Paramiko (`paramiko_examples.py`)
- **Propósito:** Conexiones SSH y automatización remota
- **Clases principales:** `SSHManager`, `SSHScanner`
- **Casos de uso:**
  - Automatización de administración remota
  - Recopilación de logs distribuidos
  - Ejecución de comandos de diagnóstico
  - Creación de túneles seguros

### 5. Nmap (`nmap_examples.py`)
- **Propósito:** Descubrimiento de red y análisis de servicios
- **Clases principales:** `NetworkScanner`
- **Casos de uso:**
  - Descubrimiento de hosts y servicios
  - Análisis de vulnerabilidades
  - Monitoreo de cambios en la red
  - Inventarios de infraestructura

### 6. BeautifulSoup (`beautifulsoup_examples.py`)
- **Propósito:** Análisis de sitios web y extracción de datos
- **Clases principales:** `WebAnalyzer`
- **Casos de uso:**
  - Análisis de formularios web vulnerables
  - Extracción de enlaces sospechosos
  - Análisis de contenido de phishing
  - Recopilación de inteligencia de fuentes abiertas

### 7. Regex (`regex_examples.py`)
- **Propósito:** Validación de patrones y análisis de seguridad
- **Clases principales:** `PatternValidator`, `LogAnalyzer`, `DataSanitizer`
- **Casos de uso:**
  - Validación de formatos de datos
  - Detección de patrones de ataque
  - Análisis de logs de seguridad
  - Sanitización de entrada de usuario

## 📖 Características de los Ejemplos

### ✅ Documentación Completa
- Cada archivo incluye documentación detallada
- Ejemplos de entrada y salida esperada
- Casos de uso específicos para ciberseguridad
- Comentarios explicativos en el código

### 🔒 Enfoque en Seguridad
- Ejemplos de vulnerabilidades comunes
- Técnicas de mitigación
- Mejores prácticas de seguridad
- Casos de uso reales de la industria

### 🎯 Fácil de Usar
- Código bien estructurado y comentado
- Ejemplos ejecutables independientes
- Manejo de errores robusto
- Salida informativa y clara

## ⚠️ Consideraciones de Seguridad

1. **Solo para fines educativos:** Estos ejemplos están diseñados para aprendizaje
2. **Obtén autorización:** Siempre obtén permiso antes de probar en sistemas reales
3. **Entorno controlado:** Usa máquinas virtuales o laboratorios aislados
4. **Respeta las leyes:** Asegúrate de cumplir con las regulaciones locales

## 🛠️ Requisitos del Sistema

- Python 3.7 o superior
- Permisos de administrador (para algunos ejemplos de red)
- Conexión a Internet (para ejemplos web)
- Espacio en disco para archivos temporales

## 📞 Soporte

Para preguntas o problemas con los ejemplos:
1. Revisa la documentación en cada archivo
2. Verifica que todas las dependencias estén instaladas
3. Consulta los logs de error para más detalles
4. Contacta al profesor del curso

## 📝 Notas del Profesor

Estos ejemplos están diseñados para complementar el curso de Ciberseguridad con Python. Cada archivo incluye:
- Explicaciones detalladas de cada biblioteca
- Casos de uso específicos en ciberseguridad
- Ejemplos prácticos y ejecutables
- Mejores prácticas de seguridad
- Notas pedagógicas para la enseñanza

¡Disfruta aprendiendo ciberseguridad con Python! 🐍🔒
