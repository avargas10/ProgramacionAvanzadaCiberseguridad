# Apuntes de Ciberseguridad con Python

**Curso CY-302 Programación Avanzada**  
*Material de estudio docente*

## Tabla de Contenidos

- [Introducción a la Ciberseguridad](#introducción-a-la-ciberseguridad)
  - [Historia breve](#historia-breve)
  - [Triada CID](#triada-cid)
  - [Otros principios](#otros-principios)
  - [Actores de amenaza y motivaciones](#actores-de-amenaza-y-motivaciones)
  - [Marco mental de riesgo](#marco-mental-de-riesgo)
- [Principales Amenazas y Vectores de Ataque](#principales-amenazas-y-vectores-de-ataque)
  - [Malware](#malware)
  - [Phishing e Ingeniería Social](#phishing-e-ingeniería-social)
  - [DDoS](#ddos)
  - [Fuerza Bruta y Relleno de Credenciales](#fuerza-bruta-y-relleno-de-credenciales)
  - [Inyecciones](#inyecciones)
  - [Amenazas Internas](#amenazas-internas)
- [Problemas de Seguridad en Aplicaciones](#problemas-de-seguridad-en-aplicaciones)
  - [Inyección de código en Python](#inyección-de-código-en-python)
  - [Inyección SQL](#inyección-sql)
  - [Cross-Site Scripting (XSS)](#cross-site-scripting-xss)
  - [Cross-Site Request Forgery (CSRF)](#cross-site-request-forgery-csrf)
  - [OWASP Top 10 (resumen)](#owasp-top-10-resumen)
- [DevSecOps y SDLC Seguro](#devsecops-y-sdlc-seguro)
- [Python en la Ciberdefensa](#python-en-la-ciberdefensa)
  - [Ventajas, límites y comparativa](#ventajas-límites-y-comparativa)
  - [Casos de uso típicos](#casos-de-uso-típicos)
- [Bibliotecas y Herramientas de Python en Seguridad](#bibliotecas-y-herramientas-de-python-en-seguridad)
  - [Scapy](#scapy)
  - [PyCrypto/PyCryptodome](#pycryptopycryptodome)
  - [Requests](#requests)
  - [Paramiko](#paramiko)
  - [Nmap (python-nmap)](#nmap-python-nmap)
  - [BeautifulSoup](#beautifulsoup)
  - [Regex (re)](#regex-re)
  - [Tabla comparativa rápida](#tabla-comparativa-rápida)
- [Buenas Prácticas de Programación Segura](#buenas-prácticas-de-programación-segura)
  - [Prácticas sugeridas para el curso](#prácticas-sugeridas-para-el-curso)
- [Conclusiones](#conclusiones)
- [Apéndices útiles](#apéndices-útiles)

---

## Introducción a la Ciberseguridad

La ciberseguridad es el conjunto de prácticas, políticas, herramientas y metodologías que buscan proteger sistemas, redes y datos frente a accesos no autorizados, ataques, fallos y desastres. No es solo tecnología: también incluye procesos, personas y cultura organizacional.

### Historia breve

- **Década de 1970**: primeros virus de laboratorio; el término "ciberseguridad" aún no existe.
- **1988**: Gusano de Morris, uno de los primeros incidentes que afectó gran parte de Internet.
- **1990s**: auge de malware masivo por disquetes y correo (ej.: ILOVEYOU).
- **2000s**: crece el phishing, ransomware y DDoS; emergen normas como ISO/IEC 27001.
- **2010s**: Stuxnet muestra uso de ciberataques a infraestructura industrial (ICS/SCADA).
- **2020s**: prioridad global; campañas sofisticadas (supply chain, cloud), casos como SolarWinds.

### Triada CID

- **Confidencialidad**: solo accede quien está autorizado (ej.: cifrado, control de acceso).
- **Integridad**: los datos no se alteran indebidamente (ej.: firmas digitales, controles de integridad).
- **Disponibilidad**: servicios accesibles cuando se requieren (ej.: redundancia, balanceo, anti-DDoS).

### Otros principios

- **Autenticidad**: verificar identidad (MFA, certificados).
- **No repudio**: no poder negar una acción (firmas, auditoría).
- **Trazabilidad**: seguimiento de acciones (logs, SIEM).

### Actores de amenaza y motivaciones

- **Ciberdelincuencia organizada**: lucro (fraude, ransomware).
- **Insiders**: error o malicia (empleados/contratistas).
- **Hacktivistas**: motivaciones políticas/sociales.
- **Estados nación**: espionaje, sabotaje.
- **Script kiddies**: aprendizaje/curiosidad, bajo impacto pero ruido constante.

### Marco mental de riesgo

**Activo** (qué protegés) → **Amenaza** (quién/qué) → **Vulnerabilidad** (por dónde) → **Riesgo** (probabilidad × impacto) → **Controles** (preventivos, detectivos, correctivos).

> **Nota docente**: usá ejemplos cercanos (p. ej., "API de pagos" como activo; "phishing" como amenaza; "falta de MFA" como vulnerabilidad).

---

## Principales Amenazas y Vectores de Ataque

### Malware

Virus, gusanos, troyanos, ransomware, spyware.  
**Ejemplo**: WannaCry (2017) afectó hospitales y empresas a nivel mundial.

### Phishing e Ingeniería Social

Suplantación para robar credenciales o engañar a usuarios (correo, SMS, llamadas).  
**Claves**: urgencia, miedo, ofertas irreales.

### DDoS

Saturación de recursos mediante botnets.  
**Ejemplo**: ataque a Dyn (2016) afectó a Twitter, Netflix, entre otros.

### Fuerza Bruta y Relleno de Credenciales

- **Brute force**: probar combinaciones hasta acertar.
- **Credential stuffing**: reutilizar credenciales filtradas en otros sitios.

### Inyecciones

Inserción de comandos en sistemas vulnerables (SQL, XSS, LDAP, comando, template injection, etc.).

### Amenazas Internas

Abuso de privilegios, errores humanos, fuga de datos.

---

## Problemas de Seguridad en Aplicaciones

La raíz común: entrada no confiable sin validación ni escapado. Bajo presión, es fácil "concatenar strings" o usar funciones dinámicas sin restricciones.

### Inyección de código en Python

Ejecutar datos como si fueran instrucciones (p. ej., `eval`, `exec`, `pickle.loads`).

```python
# Ejemplo inseguro
entrada = "__import__('os').system('rm -rf /')"
eval(entrada)  # ¡MUY inseguro!
```

**Impacto**: ejecución de comandos SO, robo/modificación de datos, puertas traseras.

**Protección**:
- Evitar `eval()`/`exec()` con entradas externas.
- Reglas de sustitución: usar funciones específicas, no ejecución dinámica.
- Deserializar con json o formatos seguros; evitar pickle para datos no confiables.
- Lista blanca de operaciones permitidas, policy-based.

> **Nota docente**: una línea mal diseñada puede comprometer el sistema completo.

### Inyección SQL

Ocurre al insertar entrada del usuario en consultas sin parametrizar.

```python
usuario = "admin' OR '1'='1"
query = f"SELECT * FROM usuarios WHERE nombre='{usuario}'"
print(query)
# SELECT * FROM usuarios WHERE nombre='admin' OR '1'='1'
```

**Impacto**: exfiltración, borrado, modificación de datos; escalamiento de privilegios.

**Protección**:
- Consultas parametrizadas / Prepared Statements.
- ORM seguros (SQLAlchemy, Django ORM).
- Validación y whitelisting de entradas.
- Principio de mínimo privilegio en la cuenta de BD.

> **Nota docente**: SQLi es histórica en OWASP Top 10. Mostrá cómo cambia la consulta con y sin parámetros.

### Cross-Site Scripting (XSS)

Inyección de JS que se ejecuta en el navegador de la víctima.

```html
<!-- Campo vulnerable -->
<input name="usuario">
<!-- atacante envía como valor: -->
<script>alert("Ataque XSS")</script>
```

**Impacto**: robo de cookies/tokens, suplantación de identidad, defacement.

**Protección**:
- Escapar/sanitizar salida HTML/JS/URL.
- Plantillas seguras (Jinja2 con autoescape, Django).
- Content-Security-Policy (CSP), HttpOnly/Secure en cookies.

> **Nota docente**: enfatizá que el navegador no "sabe" si el JS vino del usuario o del servidor.

### Cross-Site Request Forgery (CSRF)

Engaña a un usuario autenticado para ejecutar acciones sin querer.

```html
<!-- Usuario logueado en el banco -->
<img src="https://banco.com/transferir?monto=1000&destino=atacante">
```

**Impacto**: transferencias/cambios de configuración no autorizados.

**Protección**:
- Tokens CSRF únicos y validados.
- Revisar cabeceras Origin/Referer.
- Operaciones críticas por POST + MFA.

### OWASP Top 10 (resumen)

- **A01**: Broken Access Control
- **A02**: Cryptographic Failures
- **A03**: Injection (SQL, LDAP, OS, template)
- **A04**: Insecure Design
- **A05**: Security Misconfiguration
- **A06**: Vulnerable/Outdated Components
- **A07**: Identification and Authentication Failures
- **A08**: Software and Data Integrity Failures
- **A09**: Security Logging and Monitoring Failures
- **A10**: Server-Side Request Forgery (SSRF)

---

## DevSecOps y SDLC Seguro

- **Shift-left**: seguridad desde requisitos y diseño.
- **Integración continua de seguridad**: SAST/DAST/IAST, análisis de dependencias (SCA), secret scanning.
- **Infra as Code**: políticas y guardrails (OPA, Sentinel).
- **Cultura**: security champions, blameless postmortems.

---

## Python en la Ciberdefensa

### Ventajas, límites y comparativa

**Ventajas**: sintaxis simple, ecosistema enorme, multiplataforma, automatización.

**Límites**: rendimiento vs. C/C++/Rust en hot paths (pero ideal para glue code y tooling).

| Lenguaje | Ventajas | Limitaciones |
|----------|----------|--------------|
| Python | Ecosistema, velocidad de desarrollo | Rendimiento bruto |
| C/C++ | Bajo nivel, drivers | Complejidad/seguridad de memoria |
| Go | Concurrencia simple, binarios estáticos | Ecosistema seguridad más joven |
| Java | Robusto, empresarial | Verbosidad |

### Casos de uso típicos

- **Pentesting**: probes, fuzzers, wrappers de herramientas.
- **Forense**: parsing de logs, extracción de artefactos.
- **Red/DFIR**: recolección, normalización y triage automatizado.
- **Blue Team**: detecciones, enrichment de eventos, responders.

---

## Bibliotecas y Herramientas de Python en Seguridad

> **Nota para el profesor**: Cada biblioteca tiene ejemplos prácticos en la carpeta `clase-01/ejemplos/`. Estos ejemplos están documentados con entrada esperada, salida esperada y casos de uso específicos.

### Scapy

**¿Qué es?** Scapy es una biblioteca de Python para manipular paquetes de red a bajo nivel. Permite crear, enviar, capturar y analizar paquetes de red.

**¿Por qué es importante en ciberseguridad?**
- **Pentesting**: Crear paquetes personalizados para probar vulnerabilidades
- **Análisis de tráfico**: Capturar y analizar comunicaciones sospechosas
- **Pruebas de firewall**: Verificar si las reglas funcionan correctamente
- **Simulación de ataques**: Crear ataques de red controlados en laboratorio

**Casos de uso específicos**:
- Escaneo de puertos personalizado
- Análisis de protocolos de red
- Detección de intrusiones
- Pruebas de resistencia de red

**Ejemplo básico**:
```python
from scapy.all import *
pkt = IP(dst="8.8.8.8")/ICMP()
resp = sr1(pkt, timeout=2)
if resp: resp.show()
```

> **Ver ejemplo completo**: `clase-01/ejemplos/scapy_network_scanning.py`

### PyCrypto/PyCryptodome

**¿Qué es?** PyCryptodome es una biblioteca de criptografía para Python que implementa algoritmos criptográficos modernos y seguros.

**¿Por qué es importante en ciberseguridad?**
- **Cifrado de datos**: Proteger información sensible
- **Firmas digitales**: Verificar autenticidad e integridad
- **Hashing seguro**: Almacenar contraseñas de forma segura
- **Análisis criptográfico**: Estudiar vulnerabilidades en algoritmos

**Casos de uso específicos**:
- Cifrado de archivos sensibles
- Implementación de protocolos seguros
- Análisis de malware cifrado
- Pruebas de resistencia criptográfica

**Ejemplo básico**:
```python
from Crypto.Cipher import AES
from Crypto.Random import get_random_bytes
key = get_random_bytes(16)
cipher = AES.new(key, AES.MODE_EAX)
ct, tag = cipher.encrypt_and_digest(b"mensaje secreto")
```

> **Ver ejemplo completo**: `clase-01/ejemplos/crypto_file_encryption.py`

### Requests

**¿Qué es?** Requests es la biblioteca estándar de facto para hacer peticiones HTTP en Python de forma simple y elegante.

**¿Por qué es importante en ciberseguridad?**
- **Testing de APIs**: Probar endpoints por vulnerabilidades
- **Web scraping**: Extraer información de sitios web
- **Automatización**: Simular interacciones de usuario
- **Fuzzing**: Probar entradas maliciosas en aplicaciones web

**Casos de uso específicos**:
- Pruebas de inyección SQL en APIs
- Análisis de respuestas HTTP
- Automatización de login y navegación
- Monitoreo de servicios web

**Ejemplo básico**:
```python
import requests
r = requests.get("https://httpbin.org/get")
print(r.json())
```

> **Ver ejemplo completo**: `clase-01/ejemplos/web_security_testing.py`

### Paramiko

**¿Qué es?** Paramiko es una implementación de SSH2 para Python que permite conexiones seguras a servidores remotos.

**¿Por qué es importante en ciberseguridad?**
- **Automatización remota**: Ejecutar comandos en servidores
- **Túneles SSH**: Crear conexiones seguras
- **Gestión de infraestructura**: Automatizar tareas de administración
- **Análisis forense**: Recopilar evidencia de sistemas remotos

**Casos de uso específicos**:
- Scripts de monitoreo remoto
- Recopilación de logs distribuidos
- Ejecución de comandos de diagnóstico
- Creación de túneles seguros

**Ejemplo básico**:
```python
import paramiko
ssh = paramiko.SSHClient()
ssh.set_missing_host_key_policy(paramiko.AutoAddPolicy())
ssh.connect("127.0.0.1", username="user", password="pass")
```

> **Ver ejemplo completo**: `clase-01/ejemplos/ssh_automation.py`

### Nmap (python-nmap)

**¿Qué es?** python-nmap es un wrapper de Python para la herramienta Nmap, permitiendo control programático de escaneos de red.

**¿Por qué es importante en ciberseguridad?**
- **Descubrimiento de red**: Encontrar hosts y servicios activos
- **Análisis de vulnerabilidades**: Identificar servicios desactualizados
- **Mapeo de red**: Crear inventarios de infraestructura
- **Monitoreo continuo**: Detectar cambios en la red

**Casos de uso específicos**:
- Inventarios automatizados de red
- Detección de servicios no autorizados
- Análisis de exposición de puertos
- Reportes de seguridad de red

**Ejemplo básico**:
```python
import nmap
nm = nmap.PortScanner()
nm.scan('192.168.1.0/24', arguments='-p 22,80')
print(nm.all_hosts())
```

> **Ver ejemplo completo**: `clase-01/ejemplos/nmap_network_discovery.py`

### BeautifulSoup

**¿Qué es?** BeautifulSoup es una biblioteca para extraer datos de archivos HTML y XML de forma sencilla.

**¿Por qué es importante en ciberseguridad?**
- **Análisis de sitios web**: Extraer información de páginas
- **Detección de vulnerabilidades**: Analizar formularios y enlaces
- **Web scraping**: Recopilar datos de fuentes públicas
- **Análisis de malware**: Examinar contenido web malicioso

**Casos de uso específicos**:
- Análisis de formularios web vulnerables
- Extracción de enlaces sospechosos
- Análisis de contenido de phishing
- Recopilación de inteligencia de fuentes abiertas

**Ejemplo básico**:
```python
from bs4 import BeautifulSoup
import requests
html = requests.get("https://example.com").content
soup = BeautifulSoup(html, 'html.parser')
print(soup.title.text)
```

> **Ver ejemplo completo**: `clase-01/ejemplos/web_analysis.py`

### Regex (re)

**¿Qué es?** El módulo `re` de Python proporciona operaciones de expresiones regulares para coincidencia de patrones en texto.

**¿Por qué es importante en ciberseguridad?**
- **Análisis de logs**: Buscar patrones en archivos de registro
- **Validación de entrada**: Verificar formatos de datos
- **Detección de patrones**: Identificar comportamientos sospechosos
- **Sanitización**: Limpiar datos de entrada

**Casos de uso específicos**:
- Búsqueda de IPs, emails, tokens en logs
- Validación de formatos de datos
- Detección de patrones de ataque
- Limpieza de datos de entrada

**Ejemplo básico**:
```python
import re
patron = re.compile(r'^(?:\d{1,3}\.){3}\d{1,3}$')
print(bool(patron.match("192.168.1.1")))
```

> **Ver ejemplo completo**: `clase-01/ejemplos/log_analysis.py`

### Tabla comparativa rápida

| Librería | Capa | Para qué la usarías | Nota |
|----------|------|-------------------|------|
| Scapy | Red | Crafting/escaneo de paquetes | Muy potente en laboratorio |
| PyCryptodome | Cripto | Cifrado/firmas/hashes | Preferible a PyCrypto |
| Requests | Web | HTTP/API testing | Sencilla y estable |
| Paramiko | Infra | SSH automatizado | Soporta llaves |
| python-nmap | Red | Descubrimiento puertos/hosts | Requiere Nmap instalado |
| BeautifulSoup | Web | Parsing HTML/XML | Ideal con Requests |
| re | Texto | Validación/detección patrones | Útil en pipelines de logs |

---

## Buenas Prácticas de Programación Segura

- Validar entradas (tipos, rangos, listas blancas).
- Escapar adecuadamente (HTML/JS/SQL/paths).
- Cifrado moderno: Argon2/bcrypt para contraseñas; AES-GCM/EAX para datos.
- Gestión de secretos: variables de entorno, secret managers, nunca en repos.
- Mínimo privilegio: cuentas de BD y servicios con permisos justos.
- Logs y monitoreo: trazabilidad, detección temprana; cuidado con PII.
- Dependencias: SCA, pinning, SBOM, actualizar con disciplina.
- Hardening: cabeceras HTTP (CSP, HSTS), cookies HttpOnly/Secure, desactivar listados, etc.
- Revisiones: code reviews con checklist de seguridad, threat modeling ligero por historia.

**Checklist rápido antes de liberar**: inputs validados, secrets fuera del repo, SQL parametrizado, CSP activa, dependencias auditadas, logs con IDs de correlación.

### Prácticas sugeridas para el curso

- Scapy + ICMP: enviar/recibir paquetes y analizar campos.
- Cifrado de archivos con PyCryptodome: AES-GCM + manejo de keys.
- Escaneo de red con Nmap: generar reporte en JSON/CSV desde Python.
- Requests + BeautifulSoup: extraer formularios y validar inputs.
- Mini-lab XSS: plantilla insegura → aplicar sanitización y CSP.
- SQL parametrizado: contrastar consulta vulnerable vs. preparada (SQLite o PostgreSQL).
- Paramiko: script para ejecutar diagnóstico remoto de forma segura.

---

## Conclusiones

- Ciberseguridad = tecnología + procesos + personas.
- Python es un acelerador para defensa/ofensiva ética y automatización.
- El enfoque DevSecOps permite "seguridad por diseño" y "por defecto".

---

## Apéndices útiles

### Glosario Técnico Completo

#### Conceptos Fundamentales
- **CID (Triada)**: Confidencialidad, Integridad, Disponibilidad - los tres pilares de la seguridad de la información
- **CIA**: Confidencialidad, Integridad, Autenticidad - variación de la triada CID
- **MFA**: Autenticación Multifactor - uso de múltiples métodos para verificar identidad
- **2FA**: Autenticación de Dos Factores - subconjunto de MFA con exactamente dos factores

#### Vulnerabilidades Web
- **XSS (Cross-Site Scripting)**: Inyección de código JavaScript malicioso en páginas web
- **CSRF (Cross-Site Request Forgery)**: Ataque que fuerza a usuarios autenticados a ejecutar acciones no deseadas
- **SQLi (SQL Injection)**: Inyección de código SQL malicioso en consultas de base de datos
- **LDAP Injection**: Inyección de código LDAP malicioso en consultas de directorio
- **Command Injection**: Inyección de comandos del sistema operativo
- **Template Injection**: Inyección de código en motores de plantillas (Jinja2, Twig, etc.)

#### Análisis de Seguridad
- **SAST (Static Application Security Testing)**: Análisis estático de código fuente para encontrar vulnerabilidades
- **DAST (Dynamic Application Security Testing)**: Análisis dinámico de aplicaciones en ejecución
- **IAST (Interactive Application Security Testing)**: Análisis híbrido que combina SAST y DAST
- **SCA (Software Composition Analysis)**: Análisis de dependencias y componentes de software
- **SBOM (Software Bill of Materials)**: Lista de componentes y dependencias de un software

#### Organizaciones y Estándares
- **OWASP (Open Web Application Security Project)**: Organización que publica el Top 10 de vulnerabilidades web
- **NIST**: Instituto Nacional de Estándares y Tecnología de EE.UU.
- **ISO/IEC 27001**: Estándar internacional para sistemas de gestión de seguridad de la información
- **CVE (Common Vulnerabilities and Exposures)**: Sistema de identificación de vulnerabilidades
- **CVSS (Common Vulnerability Scoring System)**: Sistema de puntuación de severidad de vulnerabilidades

#### Técnicas de Ataque
- **DDoS (Distributed Denial of Service)**: Ataque distribuido que satura recursos de un servicio
- **Botnet**: Red de computadoras comprometidas controladas remotamente
- **Phishing**: Técnica de ingeniería social para robar credenciales
- **Spear Phishing**: Phishing dirigido a individuos específicos
- **Whaling**: Phishing dirigido a ejecutivos de alto nivel
- **Ransomware**: Malware que cifra datos y exige rescate
- **APT (Advanced Persistent Threat)**: Ataques sofisticados y prolongados por actores avanzados

#### Herramientas y Tecnologías
- **SIEM (Security Information and Event Management)**: Sistema de gestión de eventos de seguridad
- **SOC (Security Operations Center)**: Centro de operaciones de seguridad
- **IDS/IPS**: Sistema de detección/prevención de intrusiones
- **WAF (Web Application Firewall)**: Firewall específico para aplicaciones web
- **VPN (Virtual Private Network)**: Red privada virtual para conexiones seguras
- **PKI (Public Key Infrastructure)**: Infraestructura de claves públicas para criptografía

#### Criptografía
- **AES (Advanced Encryption Standard)**: Estándar de cifrado simétrico
- **RSA**: Algoritmo de cifrado asimétrico
- **SHA**: Familia de funciones hash criptográficas
- **HMAC**: Código de autenticación de mensajes basado en hash
- **TLS/SSL**: Protocolos de seguridad para comunicaciones en red
- **PKCS**: Estándares de criptografía de clave pública

#### Desarrollo Seguro
- **DevSecOps**: Integración de seguridad en el proceso de desarrollo y operaciones
- **SDLC (Software Development Life Cycle)**: Ciclo de vida del desarrollo de software
- **Shift-Left**: Enfoque de integrar seguridad desde las primeras fases del desarrollo
- **Threat Modeling**: Proceso de identificar y mitigar amenazas de seguridad
- **Security Champion**: Desarrollador que actúa como embajador de seguridad en su equipo

#### Compliance y Auditoría
- **GDPR**: Reglamento General de Protección de Datos de la UE
- **PCI DSS**: Estándar de seguridad para la industria de tarjetas de pago
- **SOX**: Ley Sarbanes-Oxley para transparencia financiera
- **HIPAA**: Ley de responsabilidad y portabilidad del seguro médico de EE.UU.
- **Audit Trail**: Rastro de auditoría de actividades del sistema

### Notas Pedagógicas para el Profesor

#### Consejos para Enseñar Ciberseguridad
1. **Usa analogías del mundo real**: 
   - XSS = "colarle un post-it malicioso al navegador"
   - SQLi = "terminar la frase del DB con otra intención"
   - Firewall = "portero de un edificio que revisa credenciales"

2. **Demuestra con ejemplos "antes/después"**:
   - Código vulnerable vs. código seguro
   - Mostrar el impacto real de las vulnerabilidades

3. **Incluye métricas de impacto**:
   - Tiempo de inactividad por ataques
   - Costos de remediación
   - Casos reales de empresas afectadas

4. **Enfoque práctico**:
   - Laboratorios hands-on
   - Herramientas reales de la industria
   - Casos de estudio actuales

#### Estructura Recomendada para las Clases
1. **Teoría (30%)**: Conceptos fundamentales y marco teórico
2. **Demostración (20%)**: Mostrar vulnerabilidades en acción
3. **Práctica (40%)**: Laboratorios y ejercicios
4. **Discusión (10%)**: Casos reales y mejores prácticas

#### Recursos Adicionales
- **OWASP WebGoat**: Aplicación vulnerable para prácticas
- **DVWA (Damn Vulnerable Web Application)**: Aplicación web vulnerable
- **Metasploitable**: Sistema Linux vulnerable para pruebas
- **HackTheBox**: Plataforma de hacking ético
- **TryHackMe**: Plataforma de aprendizaje de ciberseguridad
