
# 🔍 LYRA PRO - OSINT Ético y Funcional

![Version](https://img.shields.io/badge/version-3.1-orange)
![Python](https://img.shields.io/badge/Python-3.8%2B-blue)
![License](https://img.shields.io/badge/License-MIT-green)
![OSINT](https://img.shields.io/badge/OSINT-Pasivo%20%7C%20Fuentes%20P%C3%BAblicas-orange)

![Condor](Lyra.jpg)

**LYRA PRO** es una herramienta OSINT (Open Source Intelligence) diseñada para investigadores, periodistas y profesionales de la seguridad. Permite consultar información pública de **teléfonos**, **emails**, **dominios**, **IPs** y **usernames** de forma ética y legal, usando únicamente fuentes públicas: sin login, sin envío de mensajes y sin sondear servidores de terceros.

---

## 📌 Índice

- [Novedades](#-novedades)
- [Características principales](#-características-principales)
- [Instalación](#-instalación)
- [Uso y menú](#-uso-y-menú)
- [Explicación de módulos](#-explicación-de-módulos)
- [Informes y exportación](#-informes-y-exportación)
- [Configuración](#-configuración)
- [Tecnología y arquitectura](#-tecnología-y-arquitectura)
- [Seguridad del script](#-seguridad-del-script)
- [Limitaciones conocidas](#-limitaciones-conocidas)
- [Lo que LYRA no hace](#-lo-que-lyra-no-hace)
- [Roadmap](#-roadmap)
- [Ética y legalidad](#-ética-y-legalidad)
- [Contribuciones](#-contribuciones)
- [Licencia](#-licencia)

---

## 🆕 Novedades

- **Línea de comandos completa** (`email`, `phone`, `domain`, `ip`, `user`, `auto`, `dorks`, `variants`, `doctor`, `history`) además del menú interactivo.
- **Análisis de IP**: DNS inverso, ASN, RDAP, nodo de salida Tor y Shodan opcional.
- **Motor de usernames con calibración**: compara cada sitio con un usuario inexistente para evitar falsos positivos.
- **Dominio ampliado**: RDAP, DNSSEC, hosting/ASN, servicios detectados por DNS, subdominios (crt.sh) y Wayback.
- **Email ampliado**: Gravatar, GitHub, PGP, MTA-STS/TLS-RPT/BIMI, antigüedad del dominio y brechas (HIBP opcional).
- **Observaciones** al final de cada informe con las conclusiones priorizadas.
- **Informes** en HTML, Markdown, JSON o texto.
- **Seguridad reforzada** en entradas, instalador e informes.
- **Eliminado** por no ser pasivo o no fiable: verificación SMTP, SpamCalls y coordenadas GPS del teléfono (eran las de la capital del país).

---

## 🚀 Características principales

LYRA PRO ofrece **5 módulos de análisis** y **3 motores de búsqueda de usernames**, todo en un solo menú interactivo o por línea de comandos.

| Módulo | Funciones | Estado |
|--------|-----------|--------|
| **📱 Teléfono** | Validación, formatos (E.164, internacional, nacional, RFC3966), país, zona, operador original, tipo de línea, hora local, avisos de riesgo (VoIP, tarifa premium) | ✅ Funcional |
| **📧 Email** | MX y proveedor, SPF/DKIM/DMARC, MTA-STS/TLS-RPT/BIMI, dominio desechable, antigüedad, Gravatar, GitHub, PGP, brechas (HIBP opcional) | ✅ Funcional |
| **🌐 Dominio** | RDAP, DNS completo, DNSSEC, hosting/ASN, servicios detectados, subdominios (crt.sh), Wayback | ✅ Funcional |
| **📡 IP** | DNS inverso, ASN, RDAP, nodo Tor, Shodan (opcional) | ✅ Funcional |
| **👤 Username (LYRA Engine)** | 106 sitios con calibración anti falsos positivos, filtrables por categoría | ✅ Siempre disponible |
| **⚡ Username (Maigret)** | 3000+ sitios (instalación aislada desde la opción 14) | ✅ Opcional |
| **⚡ Username (Sherlock)** | 400+ sitios (instalación aislada desde la opción 14) | ✅ Opcional |
| **🧩 Variantes de nombre** | Genera posibles usernames desde un nombre completo | ✅ Funcional |
| **🔎 Dorks** | Genera búsquedas para abrir a mano (nunca las ejecuta) | ✅ Funcional |
| **🤖 Análisis Automático** | Detecta si el target es email, teléfono, dominio, IP o username | ✅ Funcional |
| **🩺 Diagnóstico e Historial** | Revisa dependencias y conectividad; registro local de consultas | ✅ Funcional |

Categorías del motor LYRA: `social`, `dev`, `creative`, `media`, `gaming`, `pro`.

---

## 📥 Instalación

### Requisitos previos
- Python 3.8 o superior.
- Git (para clonar el repositorio).
- Conexión a Internet (para las consultas y descarga de herramientas).

### 🔧 En Termux (Android)
```bash
pkg update && pkg upgrade -y
pkg install python git -y
pip install requests dnspython phonenumbers
git clone https://github.com/Condor2026/Lyra_Osint
cd Lyra_Osint
python Lyra_Osint.py
```

### 💻 En Linux (Debian/Ubuntu/Kali)
```bash
sudo apt update && sudo apt upgrade -y
sudo apt install python3 python3-pip python3-venv git -y
git clone https://github.com/Condor2026/Lyra_Osint
cd Lyra_Osint
python3 -m venv .venv && source .venv/bin/activate
pip install requests dnspython phonenumbers
python3 Lyra_Osint.py
```

> En Debian 12+, Ubuntu 24.04+ y Kali, `pip` global está bloqueado (PEP 668): usa el entorno virtual como arriba.

### 🪟 En Windows
```powershell
pip install requests dnspython phonenumbers
git clone https://github.com/Condor2026/Lyra_Osint
cd Lyra_Osint
python Lyra_Osint.py
```

### ✅ Comprobar la instalación
```bash
python Lyra_Osint.py doctor
```

---

## 🎮 Uso y menú

Sin argumentos se muestra un banner y un menú. Con argumentos funciona por línea de comandos.

```
[ 1] 📱 Teléfono
[ 2] 📧 Email
[ 3] 📧 Email + brechas (HIBP, solo tu email o con permiso)
[ 4] 🌐 Dominio
[ 5] 📡 IP
[ 6] 👤 Username (LYRA)
[ 7] ⚡ Username (Maigret)
[ 8] ⚡ Username (Sherlock)
[ 9] 🧩 Variantes de un nombre
[10] 🤖 Automático
[11] 🔎 Dorks
[12] 🩺 Diagnóstico
[13] 🕘 Historial
[14] 🔧 Instalar Maigret/Sherlock
[15] 🧹 Limpiar caché
[ 0] 🚪 Salir
```

### 🔹 Explicación de cada opción

1. **Teléfono**: introduce un número con código de país (ej. `+34612345678`) o usa `--region ES`. Devuelve validez, formatos, país, zona, tipo de línea, operador original y hora local.
2. **Email**: comprueba MX, SPF/DKIM/DMARC, dominio desechable y huella pública (Gravatar, GitHub, PGP).
3. **Email + brechas**: igual que la anterior y consulta Have I Been Pwned. Requiere `HIBP_API_KEY`.
4. **Dominio**: RDAP, DNS, DNSSEC, hosting, servicios detectados, subdominios y Wayback.
5. **IP**: DNS inverso, ASN, RDAP, Tor y Shodan opcional.
6. **Username (LYRA)**: escanea 106 sitios y clasifica los resultados en fiables, posibles, no concluyentes y sin perfil.
7. **Username (Maigret)**: requiere instalación (opción 14). Escanea más de 3000 sitios y puede tardar varios minutos.
8. **Username (Sherlock)**: requiere instalación (opción 14). También puede tardar varios minutos.
9. **Variantes**: genera combinaciones de un nombre (`nombre.apellido`, `napellido`...).
10. **Automático**: detecta el tipo de target y ejecuta el módulo correspondiente (usa `@usuario` para forzar username).
11. **Dorks**: genera búsquedas para abrir en el navegador.
12. **Diagnóstico**: revisa dependencias, claves y conectividad.
13. **Historial**: muestra las últimas consultas registradas.
14. **Instalar herramientas**: instala Maigret y Sherlock desde PyPI en un entorno virtual aislado.
15. **Limpiar caché**: vacía la caché local.

### 🔹 Línea de comandos
```bash
python Lyra_Osint.py email  persona@dominio.com --pivot
python Lyra_Osint.py email  persona@dominio.com --breaches
python Lyra_Osint.py phone  612345678 --region ES
python Lyra_Osint.py domain ejemplo.com -o informe.html
python Lyra_Osint.py domain ejemplo.com --fast
python Lyra_Osint.py ip     8.8.8.8
python Lyra_Osint.py user   alguien --engine all --category dev
python Lyra_Osint.py variants "Nombre Apellido" --plain > lista.txt
python Lyra_Osint.py user   -f lista.txt
python Lyra_Osint.py auto   @alguien
python Lyra_Osint.py dorks  ejemplo.com
python Lyra_Osint.py install all
python Lyra_Osint.py doctor
python Lyra_Osint.py history
python Lyra_Osint.py cache clear
```

| Opción | Descripción |
|--------|-------------|
| `--json` | Salida en JSON |
| `-o ARCHIVO` | Guarda el resultado (`.html`, `.md`, `.json` o texto) |
| `-f LISTA.txt` | Un objetivo por línea (se ignoran las líneas con `#`) |
| `--no-color` | Sin colores (también respeta `NO_COLOR`) |
| `--no-log` | No registra la consulta en el historial |
| `--engine lyra\|maigret\|sherlock\|all` | Motor de usernames |
| `--category CATEGORÍA` | Limita el motor LYRA a una categoría |
| `--threads N` | Hilos del motor LYRA (por defecto 20) |

---

## 🧭 Explicación de módulos

### 📱 Teléfono
Usa los datos de numeración de `libphonenumber`, por lo que **funciona sin conexión**. Añade avisos si la línea es VoIP, de tarifa premium o gratuita.
> Estos datos describen la **numeración**, no al titular ni la ubicación del dispositivo. El operador puede haber cambiado por portabilidad.

### 📧 Email
Comprueba MX, SPF, DKIM (selectores comunes), DMARC, MTA-STS, TLS-RPT y BIMI, y busca la huella pública: Gravatar, GitHub (email público en perfil) y claves PGP. Con `--pivot` busca también el username derivado del email.

### 🌐 Dominio
RDAP, registros DNS (A, AAAA, MX, NS, TXT, CNAME, CAA), DNSSEC, hosting y ASN, servicios deducidos de NS/SPF/TXT, subdominios y certificados desde Certificate Transparency (crt.sh) y Wayback Machine. No se conecta al servidor web del objetivo.

### 📡 IP
DNS inverso, ASN (Team Cymru por DNS), RDAP y nodo de salida Tor. Con `SHODAN_API_KEY` muestra lo que Shodan ya tenía indexado (no escanea).
> País y red son los del registro, no la ubicación física exacta.

### 👤 Username
- **Motor LYRA**: si un sitio responde 200, pide también un usuario aleatorio inexistente. Si responde igual a cualquiera (SPA, login, redirección), lo marca como *no concluyente* en vez de dar un falso positivo.
- **Maigret / Sherlock**: se instalan desde PyPI en `~/.lyra/tools_venv`.
> Mismo username no significa misma persona. Verifica a mano antes de atribuir una identidad.

---

## 📊 Informes y exportación

`-o` elige el formato por la extensión:

| Extensión | Resultado |
|-----------|-----------|
| `.html` | Informe visual con tema claro/oscuro |
| `.md` | Markdown con observaciones y JSON completo |
| `.json` | Datos estructurados (con `--json`) |
| otra | Texto plano sin colores |

El HTML **escapa todo el contenido** (DNS o perfiles pueden contener texto malicioso) e incluye una política CSP restrictiva.

---

## 🔧 Configuración

No requiere API keys para las funciones básicas ni archivo de configuración: se ajusta con opciones y variables de entorno.

| Variable | Uso |
|----------|-----|
| `HIBP_API_KEY` | Habilita `--breaches` (clave propia de Have I Been Pwned) |
| `SHODAN_API_KEY` | Habilita Shodan en el módulo de IP |
| `LYRA_HOME` | Carpeta de datos (por defecto `~/.lyra`) |
| `NO_COLOR` | Desactiva los colores |

```bash
export HIBP_API_KEY="tu_clave"      # Linux / Termux
$env:HIBP_API_KEY="tu_clave"        # Windows PowerShell
```

Las claves se leen solo de variables de entorno (nunca por argumento). Datos locales en `~/.lyra/` con permisos 700: `cache.db`, `audit.log` y `tools_venv/`. Los resultados de brechas **nunca** se guardan en caché.

---

## 💻 Tecnología y arquitectura

| Librería / fuente | Uso |
|-------------------|-----|
| `requests` | HTTP con límite de tamaño y de redirecciones |
| `dnspython` | Consultas DNS |
| `phonenumbers` | Numeración telefónica (offline) |
| SQLite | Caché local con bloqueo entre hilos |
| rdap.org | Registro de dominios e IPs |
| crt.sh | Certificate Transparency |
| Wayback Machine | Capturas históricas |
| Gravatar / GitHub API / keys.openpgp.org | Huella pública de un email |
| Team Cymru (DNS) | ASN, prefijo y organización |
| Tor Project | Lista de nodos de salida |
| Have I Been Pwned | Brechas (opcional, clave propia) |
| Shodan | Datos indexados de IPs (opcional, clave propia) |
| Maigret / Sherlock | Búsqueda ampliada de usernames (opcional) |

---

## 🔒 Seguridad del script

- **Validación de entradas**: los usernames se validan y se codifican en la URL, lo que evita inyectar otro host en plantillas como `https://{username}.sitio.com` o pasar opciones a Maigret/Sherlock.
- **Instalador aislado**: PyPI en un entorno virtual propio, sin `git clone` ni código arbitrario.
- **Descargas acotadas**: límite de tamaño y máximo de 5 redirecciones.
- **Claves solo por entorno** y brechas fuera de la caché.
- **Informes HTML** con contenido escapado y CSP.
- **Datos locales** en carpeta privada.

---

## 🚫 Limitaciones conocidas

- ❌ **No identifica al titular de un teléfono**: no existe una fuente pasiva y legítima para ello.
- ⚠️ **Redes con login o antibots** (Instagram, Facebook, X) suelen salir como *no concluyentes*.
- ⚠️ **Los sitios cambian**: algunas URL del motor LYRA pueden dejar de funcionar. Revisa lo marcado como *posible*.
- ⚠️ **crt.sh** puede tardar o no responder: usa `--fast` si solo necesitas DNS y RDAP.
- ⚠️ **El operador telefónico** es el de la asignación original.
- ⚠️ **GitHub sin autenticar** tiene un límite de peticiones bajo.
- ⚠️ **Maigret y Sherlock** son externos: si cambian su formato de salida puede hacer falta ajustar el análisis (se muestra la salida cruda).
- ✅ **El motor LYRA es estable** y no necesita API.

---

## 🛑 Lo que LYRA no hace

Excluido a propósito por contactar al objetivo, agregar datos personales sin su conocimiento o dejar de ser pasivo:

- Comprobar si un número está en WhatsApp o Telegram.
- Verificar buzones con SMTP (`RCPT TO`).
- Consultar directorios de "búsqueda de personas" ni bases de datos filtradas.
- Escanear puertos o servicios de terceros.
- Reconocimiento facial.
- Hacer login o usar cuentas para acceder a datos no públicos.

---

## 🔮 Roadmap

Funciones planeadas, **aún no incluidas**:

- **Grafo de correlación con nivel de confianza**: cruzar email, Gravatar, GitHub, usernames y dominios, con la evidencia de cada enlace para separar perfiles propios de homónimos.
- **Auditoría de tu propia exposición**: puntuación y plan de acción sobre lo que internet sabe de ti o de tu organización.
- **Casos con evidencia sellada y `watch`**: hallazgos con fecha, fuente y hash SHA-256, y comparación entre ejecuciones.
- **Salvaguardas éticas integradas**: declaración de finalidad, caducidad de datos y redacción automática en informes.
- **Protección de marca**: variantes tipográficas de un dominio.

---

## 📜 Ética y legalidad

LYRA es una herramienta de código abierto diseñada exclusivamente para **fines educativos y de investigación legítima**. Su uso debe cumplir con:

- Leyes de protección de datos (GDPR, LOPDGDD, etc.). Cruzar datos de una misma persona puede ser tratamiento de datos personales: necesitas una finalidad legítima y proporcionada.
- Consentimiento explícito del objetivo en investigaciones privadas. Usa `--breaches` solo con tu propio email o con autorización.
- Fines legales: seguridad, periodismo, verificación de identidad, búsqueda de personas desaparecidas (con autorización).

LYRA guarda un historial local (`~/.lyra/audit.log`) para trazabilidad; puedes verlo con `history` o desactivarlo con `--no-log`.

**Prohibido**:
- Acoso, doxing o vigilancia no consensuada.
- Violación de privacidad.
- Actividades ilegales de cualquier tipo.

Este texto no es asesoramiento legal. **El autor no se responsabiliza del mal uso de esta herramienta.**

---

## 🤝 Contribuciones

Las contribuciones son bienvenidas. Áreas de mejora:

- Añadir o corregir plataformas del motor LYRA (sin duplicados y con URL basadas en username).
- Mejorar la detección de servicios por DNS (patrones de NS, SPF y TXT).
- Implementar alguna función del [Roadmap](#-roadmap).
- Añadir exportación a CSV o PDF.

Si quieres contribuir, abre un issue o un pull request en [GitHub](https://github.com/Condor2026/Lyra_Osint).

---

## 📄 Licencia

MIT License

Copyright (c) 2024 Condor2026

Se concede permiso, de forma gratuita, a cualquier persona que obtenga una copia de este software y de los archivos de documentación asociados, para utilizar el Software sin restricción, incluyendo sin limitación los derechos de uso, copia, modificación, fusión, publicación, distribución, sublicencia y/o venta de copias del Software, y para permitir a las personas a las que se les proporcione el Software a hacerlo, sujeto a las siguientes condiciones:

El aviso de copyright anterior y este aviso de permiso se incluirán en todas las copias o partes sustanciales del Software.

EL SOFTWARE SE PROPORCIONA "TAL CUAL", SIN GARANTÍA DE NINGÚN TIPO, EXPRESA O IMPLÍCITA, INCLUYENDO PERO NO LIMITADO A GARANTÍAS DE COMERCIABILIDAD, IDONEIDAD PARA UN PROPÓSITO PARTICULAR Y NO INFRACCIÓN. EN NINGÚN CASO LOS AUTORES O TITULARES DEL COPYRIGHT SERÁN RESPONSABLES DE NINGUNA RECLAMACIÓN, DAÑO U OTRA RESPONSABILIDAD, YA SEA EN UNA ACCIÓN DE CONTRATO, AGRAVIO O DE OTRO TIPO, QUE SURJA DE, FUERA DE O EN RELACIÓN CON EL SOFTWARE O EL USO U OTRO TIPO DE ACCIONES EN EL SOFTWARE.

---

⭐ **Apoya el proyecto**  
Si LYRA te ha sido útil, dale una estrella ⭐ en GitHub, reporta bugs o comparte con otros investigadores.

🔗 [GitHub del proyecto](https://github.com/Condor2026/Lyra_Osint)

---

🦅 **Condor2026 - Threat Security**
