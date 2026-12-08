# 📡 NetAudit

**NetAudit** es una herramienta de código abierto escrita en **Go** para realizar auditorías completas de red doméstica en **Windows, Linux y macOS**: analiza tu conexión Wi-Fi, congestión de canales vecinos, servidores DNS, latencia/jitter, velocidad real, bufferbloat, calidad estimada para **Streaming (1080p / 4K UHD)** y **Gaming Online**, e inventario de dispositivos para detectar posibles intrusos.

Incluye **interfaz gráfica moderna (GUI)** al abrirse normalmente y **modo CLI / JSON** diseñado para scripts y asistentes de IA.

![Vista previa de NetAudit GUI](img/ejemplo.png)

---

## ✨ Características

- **🎬 Evaluación de Streaming:** Estima la calidad soportada (SD, 720p, 1080p, 4K UHD, Multi-Stream 4K) según ancho de banda real, pérdida de paquetes y banda Wi-Fi.
- **🎮 Evaluación de Gaming Online:** Mide ping base, jitter, pérdida de paquetes y **bufferbloat** (aumento de latencia bajo carga de descarga).
- **📶 Auditoría de Wi-Fi y Canales:** Detecta redes vecinas (`2.4 GHz` y `5 GHz`), excluye tu propio router dual-band y calcula un puntaje de congestión por canal para recomendar el más libre (`1/6/11` y `36–48 / 149–161`).
- **🌐 Auditoría y Benchmark de DNS:** Prueba los DNS asignados actualmente por tu router y los compara contra `8.8.8.8`, `8.8.4.4`, `1.1.1.1` y `9.9.9.9` para detectar DNS caídos o lentos.
- **🛡 Inventario de Dispositivos e Intrusos:** Barrido híbrido (ICMP + TCP) en la subred local, identificación de fabricante (OUI / MAC aleatoria), detección de servicios LAN (`Roku`, `Cast/TV`, `HTTP/HTTPS`, `SMB`, `SSH`, `RTSP`) y lista de confianza (`known_devices.json`).
- **🖥 GUI + Modo CLI / IA:**
  - Doble clic o `.\netaudit.exe` → abre la interfaz visual interactiva (puedes re-ejecutar pruebas, etiquetar equipos y guardar conocidos).
  - `.\netaudit.exe -cli` → salida en consola lista para leer.
  - `.\netaudit.exe -json` → salida estructurada en JSON por `stdout` ideal para agentes de IA y automatización.

---

## 🚀 Instalación y compilación

Requiere **Go 1.21+** (sin dependencias externas ni CGO).

```bash
git clone https://github.com/josprox/netaudit.git
cd netaudit

# Windows
go build -o netaudit.exe .

# Linux / macOS
go build -o netaudit .
```

> **Requisitos por sistema:**
> - **Windows:** `netsh`, `ping`, `arp` (incluidos por defecto).
> - **Linux:** `nmcli` (NetworkManager) para Wi-Fi y cambio de DNS, `/proc/net/arp` y `ping`.
> - **macOS:** `system_profiler`, `scutil`, `networksetup`, `arp` y `ping` (incluidos por defecto).

---

## 🛠 Uso

### Modo gráfico (GUI)
Ejecuta el binario directamente (o haz doble clic en `netaudit.exe`):
```powershell
.\netaudit.exe
```
Se abrirá una ventana de aplicación con el dashboard interactivo donde puedes:
- Correr **Auditoría Completa** o **Auditoría Rápida (sin test de velocidad)** las veces que quieras.
- Comparar mejoras en el historial de la sesión.
- Etiquetar tus dispositivos y guardarlos en `known_devices.json` para detectar intrusos en el futuro.

### Modo CLI / Para IAs y Scripts
```powershell
# Auditoría completa en texto plano
.\netaudit.exe -cli

# Auditoría rápida en texto plano (sin test de descarga/subida)
.\netaudit.exe -cli -speed=false

# Salida JSON directa a stdout (ideal para IAs / parsing)
.\netaudit.exe -json

# Guardar dispositivos actuales como conocidos
.\netaudit.exe -save

# Cambiar DNS del adaptador Wi-Fi en Windows (requiere aceptar UAC si no eres admin)
.\netaudit.exe -set-dns 8.8.8.8,1.1.1.1
.\netaudit.exe -set-dns auto

# Consultar fabricante de cualquier dirección MAC vía API OUI
.\netaudit.exe -mac 94:b3:f7:34:31:92

# Exportar reporte HTML o JSON a archivo
.\netaudit.exe -cli -html report.html -json-file audit.json
```

---

## 🔒 Privacidad

Toda la auditoría se ejecuta **100% en local** desde tu equipo. El archivo `known_devices.json` y los reportes generados permanecen únicamente en tu máquina (y están ignorados en `.gitignore`).

---

## 📄 Licencia

Distribuido bajo la licencia **MIT**. Consulta el archivo [LICENSE](LICENSE) para más detalles.
