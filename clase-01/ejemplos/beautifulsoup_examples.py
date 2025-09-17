#!/usr/bin/env python3
"""
Ejemplos de Clases con BeautifulSoup
====================================

Este archivo contiene ejemplos de clases que utilizan BeautifulSoup para
análisis de sitios web, extracción de datos y detección de vulnerabilidades.

Propósito: Demostrar el uso de BeautifulSoup en ciberseguridad
Entrada esperada: URLs de sitios web para analizar
Salida esperada: Datos extraídos y análisis de seguridad

Autor: Profesor de Ciberseguridad
Fecha: 2024
"""

from bs4 import BeautifulSoup
import requests
import re
from typing import List, Dict, Optional, Set
from urllib.parse import urljoin, urlparse
import time

class WebAnalyzer:
    """
    Clase para análisis de sitios web usando BeautifulSoup
    
    BeautifulSoup es una biblioteca para extraer datos de archivos HTML y XML
    de forma sencilla y eficiente.
    
    Casos de uso en ciberseguridad:
    - Análisis de formularios web vulnerables
    - Extracción de enlaces sospechosos
    - Análisis de contenido de phishing
    - Recopilación de inteligencia de fuentes abiertas
    """
    
    def __init__(self, timeout: int = 10):
        """
        Inicializa el analizador web
        
        Args:
            timeout: Tiempo de espera para las peticiones HTTP
        """
        self.timeout = timeout
        self.session = requests.Session()
        self.session.headers.update({
            'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36'
        })
        self.visited_urls = set()
    
    def fetch_page(self, url: str) -> Optional[BeautifulSoup]:
        """
        Obtiene y parsea una página web
        
        Entrada esperada: url="https://example.com"
        Salida esperada: Objeto BeautifulSoup con el contenido parseado
        
        Ejemplo:
            analyzer = WebAnalyzer()
            soup = analyzer.fetch_page("https://example.com")
        """
        print(f"🌐 Obteniendo página: {url}")
        
        try:
            response = self.session.get(url, timeout=self.timeout)
            response.raise_for_status()
            
            # Parsear HTML
            soup = BeautifulSoup(response.content, 'html.parser')
            print(f"✅ Página obtenida exitosamente")
            return soup
            
        except requests.exceptions.RequestException as e:
            print(f"❌ Error obteniendo página: {e}")
            return None
    
    def extract_links(self, soup: BeautifulSoup, base_url: str) -> List[Dict[str, str]]:
        """
        Extrae todos los enlaces de una página
        
        Entrada esperada: soup=objeto_BeautifulSoup, base_url="https://example.com"
        Salida esperada: Lista de diccionarios con información de enlaces
        
        Ejemplo:
            analyzer = WebAnalyzer()
            soup = analyzer.fetch_page("https://example.com")
            links = analyzer.extract_links(soup, "https://example.com")
        """
        print("🔗 Extrayendo enlaces...")
        
        links = []
        for link in soup.find_all('a', href=True):
            href = link['href']
            text = link.get_text(strip=True)
            
            # Convertir enlace relativo a absoluto
            absolute_url = urljoin(base_url, href)
            
            link_info = {
                'url': absolute_url,
                'text': text,
                'domain': urlparse(absolute_url).netloc,
                'is_external': urlparse(absolute_url).netloc != urlparse(base_url).netloc
            }
            
            links.append(link_info)
        
        print(f"✅ {len(links)} enlaces extraídos")
        return links
    
    def analyze_forms(self, soup: BeautifulSoup) -> List[Dict[str, any]]:
        """
        Analiza formularios en la página para detectar vulnerabilidades
        
        Entrada esperada: soup=objeto_BeautifulSoup
        Salida esperada: Lista de formularios con análisis de seguridad
        
        Ejemplo:
            analyzer = WebAnalyzer()
            soup = analyzer.fetch_page("https://example.com/login")
            forms = analyzer.analyze_forms(soup)
        """
        print("📝 Analizando formularios...")
        
        forms = []
        for form in soup.find_all('form'):
            form_info = {
                'action': form.get('action', ''),
                'method': form.get('method', 'GET').upper(),
                'inputs': [],
                'vulnerabilities': []
            }
            
            # Analizar inputs del formulario
            for input_tag in form.find_all('input'):
                input_info = {
                    'type': input_tag.get('type', 'text'),
                    'name': input_tag.get('name', ''),
                    'id': input_tag.get('id', ''),
                    'required': input_tag.has_attr('required')
                }
                form_info['inputs'].append(input_info)
            
            # Detectar vulnerabilidades potenciales
            vulnerabilities = self._detect_form_vulnerabilities(form_info)
            form_info['vulnerabilities'] = vulnerabilities
            
            forms.append(form_info)
        
        print(f"✅ {len(forms)} formularios analizados")
        return forms
    
    def _detect_form_vulnerabilities(self, form_info: Dict) -> List[str]:
        """
        Detecta vulnerabilidades potenciales en formularios
        
        Entrada esperada: form_info=información_del_formulario
        Salida esperada: Lista de vulnerabilidades detectadas
        """
        vulnerabilities = []
        
        # Verificar método HTTP
        if form_info['method'] == 'GET':
            vulnerabilities.append("Formulario usa GET (datos sensibles en URL)")
        
        # Verificar campos de contraseña
        password_inputs = [inp for inp in form_info['inputs'] if inp['type'] == 'password']
        if not password_inputs:
            vulnerabilities.append("No se encontraron campos de contraseña")
        
        # Verificar campos de entrada
        text_inputs = [inp for inp in form_info['inputs'] if inp['type'] == 'text']
        for inp in text_inputs:
            if not inp['name']:
                vulnerabilities.append(f"Input sin nombre: {inp}")
        
        # Verificar validación del lado del cliente
        if not any(inp['required'] for inp in form_info['inputs']):
            vulnerabilities.append("No hay validación del lado del cliente")
        
        return vulnerabilities
    
    def extract_emails(self, soup: BeautifulSoup) -> Set[str]:
        """
        Extrae direcciones de email de la página
        
        Entrada esperada: soup=objeto_BeautifulSoup
        Salida esperada: Conjunto de direcciones de email encontradas
        
        Ejemplo:
            analyzer = WebAnalyzer()
            soup = analyzer.fetch_page("https://example.com/contact")
            emails = analyzer.extract_emails(soup)
        """
        print("📧 Extrayendo direcciones de email...")
        
        emails = set()
        
        # Patrón regex para emails
        email_pattern = re.compile(r'\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b')
        
        # Buscar en todo el texto de la página
        text = soup.get_text()
        found_emails = email_pattern.findall(text)
        
        for email in found_emails:
            emails.add(email.lower())
        
        print(f"✅ {len(emails)} emails encontrados")
        return emails
    
    def extract_phone_numbers(self, soup: BeautifulSoup) -> Set[str]:
        """
        Extrae números de teléfono de la página
        
        Entrada esperada: soup=objeto_BeautifulSoup
        Salida esperada: Conjunto de números de teléfono encontrados
        
        Ejemplo:
            analyzer = WebAnalyzer()
            soup = analyzer.fetch_page("https://example.com/contact")
            phones = analyzer.extract_phone_numbers(soup)
        """
        print("📞 Extrayendo números de teléfono...")
        
        phones = set()
        
        # Patrón regex para números de teléfono
        phone_pattern = re.compile(r'(\+?1[-.\s]?)?\(?([0-9]{3})\)?[-.\s]?([0-9]{3})[-.\s]?([0-9]{4})')
        
        # Buscar en todo el texto de la página
        text = soup.get_text()
        found_phones = phone_pattern.findall(text)
        
        for phone in found_phones:
            # Reconstruir número de teléfono
            phone_number = ''.join(phone)
            if phone_number:
                phones.add(phone_number)
        
        print(f"✅ {len(phones)} números de teléfono encontrados")
        return phones
    
    def analyze_meta_tags(self, soup: BeautifulSoup) -> Dict[str, str]:
        """
        Analiza las meta tags de la página
        
        Entrada esperada: soup=objeto_BeautifulSoup
        Salida esperada: Diccionario con información de meta tags
        
        Ejemplo:
            analyzer = WebAnalyzer()
            soup = analyzer.fetch_page("https://example.com")
            meta_info = analyzer.analyze_meta_tags(soup)
        """
        print("🏷️  Analizando meta tags...")
        
        meta_info = {}
        
        # Extraer meta tags importantes
        meta_tags = soup.find_all('meta')
        for meta in meta_tags:
            name = meta.get('name') or meta.get('property')
            content = meta.get('content')
            
            if name and content:
                meta_info[name] = content
        
        # Extraer título
        title = soup.find('title')
        if title:
            meta_info['title'] = title.get_text(strip=True)
        
        print(f"✅ {len(meta_info)} meta tags extraídos")
        return meta_info
    
    def detect_suspicious_content(self, soup: BeautifulSoup) -> List[str]:
        """
        Detecta contenido sospechoso en la página
        
        Entrada esperada: soup=objeto_BeautifulSoup
        Salida esperada: Lista de contenido sospechoso detectado
        
        Ejemplo:
            analyzer = WebAnalyzer()
            soup = analyzer.fetch_page("https://suspicious-site.com")
            suspicious = analyzer.detect_suspicious_content(soup)
        """
        print("🔍 Detectando contenido sospechoso...")
        
        suspicious_items = []
        
        # Patrones sospechosos
        suspicious_patterns = [
            r'bitcoin|btc|cryptocurrency',
            r'click here|click now|urgent',
            r'free money|win money|earn money',
            r'verify your account|confirm your identity',
            r'your account will be closed|suspended',
            r'phishing|scam|fraud'
        ]
        
        # Buscar en el texto de la página
        text = soup.get_text().lower()
        
        for pattern in suspicious_patterns:
            if re.search(pattern, text):
                suspicious_items.append(f"Patrón sospechoso detectado: {pattern}")
        
        # Buscar enlaces sospechosos
        for link in soup.find_all('a', href=True):
            href = link['href'].lower()
            if any(domain in href for domain in ['bit.ly', 'tinyurl.com', 'goo.gl']):
                suspicious_items.append(f"Enlace acortado sospechoso: {href}")
        
        print(f"✅ {len(suspicious_items)} elementos sospechosos detectados")
        return suspicious_items
    
    def generate_report(self, url: str, soup: BeautifulSoup) -> Dict[str, any]:
        """
        Genera un reporte completo del análisis de la página
        
        Entrada esperada: url="https://example.com", soup=objeto_BeautifulSoup
        Salida esperada: Diccionario con reporte completo
        
        Ejemplo:
            analyzer = WebAnalyzer()
            soup = analyzer.fetch_page("https://example.com")
            report = analyzer.generate_report("https://example.com", soup)
        """
        print("📊 Generando reporte de análisis...")
        
        report = {
            'url': url,
            'timestamp': time.time(),
            'links': self.extract_links(soup, url),
            'forms': self.analyze_forms(soup),
            'emails': list(self.extract_emails(soup)),
            'phones': list(self.extract_phone_numbers(soup)),
            'meta_tags': self.analyze_meta_tags(soup),
            'suspicious_content': self.detect_suspicious_content(soup)
        }
        
        print("✅ Reporte generado exitosamente")
        return report

def demonstrate_beautifulsoup_examples():
    """
    Función para demostrar los ejemplos de BeautifulSoup
    
    Entrada esperada: Ninguna
    Salida esperada: Demostración de funcionalidades de BeautifulSoup
    """
    print("=" * 60)
    print("DEMOSTRACIÓN DE BEAUTIFULSOUP - ANÁLISIS WEB")
    print("=" * 60)
    
    # Ejemplo 1: Análisis básico de página
    print("\n1. ANÁLISIS BÁSICO DE PÁGINA")
    print("-" * 40)
    
    analyzer = WebAnalyzer()
    
    # Usar httpbin para demostración
    url = "https://httpbin.org/html"
    soup = analyzer.fetch_page(url)
    
    if soup:
        # Extraer título
        title = soup.find('title')
        if title:
            print(f"Título: {title.get_text()}")
        
        # Extraer enlaces
        links = analyzer.extract_links(soup, url)
        print(f"Enlaces encontrados: {len(links)}")
        
        # Extraer emails
        emails = analyzer.extract_emails(soup)
        print(f"Emails encontrados: {len(emails)}")
        
        # Analizar meta tags
        meta_info = analyzer.analyze_meta_tags(soup)
        print(f"Meta tags encontrados: {len(meta_info)}")
    
    # Ejemplo 2: Análisis de formularios
    print("\n2. ANÁLISIS DE FORMULARIOS")
    print("-" * 40)
    print("Ejemplo de análisis de formularios:")
    print("  - Detectar campos de entrada")
    print("  - Identificar métodos HTTP")
    print("  - Buscar vulnerabilidades potenciales")
    print("  - Validar campos de contraseña")
    
    # Ejemplo 3: Detección de contenido sospechoso
    print("\n3. DETECCIÓN DE CONTENIDO SOSPECHOSO")
    print("-" * 40)
    print("Ejemplo de detección:")
    print("  - Patrones de phishing")
    print("  - Enlaces acortados")
    print("  - Contenido malicioso")
    print("  - Palabras clave sospechosas")
    
    # Ejemplo 4: Extracción de datos
    print("\n4. EXTRACCIÓN DE DATOS")
    print("-" * 40)
    print("Ejemplo de extracción:")
    print("  - Direcciones de email")
    print("  - Números de teléfono")
    print("  - Enlaces externos")
    print("  - Información de contacto")
    
    print("\n" + "=" * 60)
    print("INFORMACIÓN SOBRE BEAUTIFULSOUP:")
    print("=" * 60)
    print("🌐 BeautifulSoup es ideal para parsing de HTML/XML")
    print("🔍 Permite extraer datos de sitios web de forma eficiente")
    print("🛡️  Útil para análisis de seguridad web")
    print("⚠️  Siempre respeta los robots.txt y términos de servicio")
    print("🎯 Ideal para web scraping y análisis de contenido")

if __name__ == "__main__":
    demonstrate_beautifulsoup_examples()
