# OpenClash Mod · Android (`v1.0.0`)

Cliente Android nativo estilo **OpenClash Mod (`v0.47.110-Android`)** con motor **Xray-core (`libxray.so`)**, cliente SSH SOCKS5 (`JSch`), VPN TUN del sistema (`hev-socks5-tunnel` + `MapDNS`), paneles oficiales **Yacd / Metacubexd / Zashboard** vía controlador Clash API (`127.0.0.1:9090`), grupos **Failover / DualNet**, plantillas **REYRE** y reglas por dominio/IP/GeoIP/GeoSite.

---

## Características principales

- **Sin login ni configuraciones complicadas:** abre directo en **Overviews** con tema Claro/Oscuro (`oc.css`).
- **Configuración inicial lista para usar:**
  - **VPN ON** automática al iniciar la app (previa autorización única del sistema Android).
  - **Proxy Mode: Rule** activado por defecto.
  - Perfil **`reyre-s` (5 reglas)** precargado (`🚫 Reject`, `💬 Sosmed`, `💰 Ewallet`, `🎬 Streaming`, `🎮 Games`), y al agregar tu primer servidor se crean y enlazan automáticamente `🔄 Failover` y `🔀 DualNet`.
- **Soporte multiprotocolo:**
  - **VLESS · Trojan · VMess** (enlaces URI incluso con emojis/espacios/corchetes o config JSON completa/outbound).
  - **SSH Dynamic SOCKS5 (`-D`)** con reconexión automática (*watchdog*).
- **Control Panel oficial integrado (`127.0.0.1:9090`):**
  - Abre **Yacd**, **Metacubexd** o **Zashboard** dentro de la app (`Back` de Android regresa al panel principal).
  - Visualización de conexiones en vivo, tráfico (`Up/Down`), reglas activas, pruebas de latencia (`⚡`) y selector en tiempo real (`🌐 Global`, `🔄 Failover`, `🔀 DualNet` y reglas).
- **Gestión avanzada:**
  - **Plugin Settings (9 pestañas):** Operation Mode, Traffic Control, DNS & Fake-IP, Black&White WAN bypass, Dashboard Settings, IPv6, GeoIP/GeoSite Update, Auto Update y Debug Report.
  - **Overwrite Settings (4 pestañas):** puertos Mix/SOCKS, autenticación, Custom Hosts, `urltest`, `Fake-IP Filter` y Custom Rules de prioridad máxima.
  - **Config Subscribe & Config Manage:** suscripciones Clash YAML por URL o carga local `.yaml`, cambio rápido de perfiles y Backup/Restore completo en `.json`.

---

## Manual de uso rápido

### 1. Instalación del APK
1. Descarga **`OpenClash-Mod-Android-v1.0.0.apk`** desde la sección **Releases** de este repositorio.
2. En tu teléfono Android, habilita *Instalar aplicaciones de orígenes desconocidos* si el sistema lo solicita e instala el APK.
3. Al abrir **OpenClash Mod · Android**, acepta la solicitud de permiso **VPN** y notificaciones cuando Android la muestre.

### 2. Agregar tu primer servidor (VLESS / Trojan / VMess o SSH)
1. Toca **+ Nuevo Server** (arriba a la derecha) o entra a la pestaña **Servidores**.
2. Selecciona **VLESS · Trojan · VMess** (o **SSH (-D)** si usarás túnel SSH):
   - Pega tu enlace `vless://...`, `trojan://...`, `vmess://...` o JSON de Xray.
   - Si deseas, ajusta el **Nombre descriptivo** y el **Puerto SOCKS5 Local** (por defecto `1080`).
3. Pulsa **Guardar Túnel**.
   - Al guardar tu primer servidor en el perfil por defecto `reyre-s`, la app crea automáticamente los grupos **`🔄 Failover`** y **`🔀 DualNet`** y enlaza la **Regla Global** + las reglas de `reyre-s`.

### 3. Encender y verificar la conexión
1. En **Overviews**:
   - Activa el interruptor principal en **Running Status** si estuviera detenido (se encenderá el núcleo Xray en `127.0.0.1:1070` y los túneles vinculados).
   - Verifica que **Android VPN (TUN)** esté en **VPN ON** (verás el ícono `VPN` en la barra superior de Android y la notificación `VPN Activa · Modo RULE (reyre-s)`).
2. En el bloque inferior de **Overviews**:
   - Pulsa **Consultar IP** en **My IP (Gateway)** para comprobar tu IP pública de salida.
   - Pulsa **⚡ Test Sitios** en **Website Check** para probar acceso a Google, YouTube, GitHub y Cloudflare.

### 4. Control Panel (Yacd / Metacubexd / Zashboard)
- En la tarjeta **Control Panel** toca **Yacd**, **Metacubexd** o **Zashboard**:
  - Pestaña **Proxies**: selecciona qué servidor o grupo usa `🌐 Global`, `🔄 Failover`, `🔀 DualNet` o cada regla activa, y mide la latencia con el botón **`⚡`**.
  - Pestaña **Connections**: monitorea en vivo las conexiones salientes y el consumo de subida/bajada.
  - Para volver al panel principal de OpenClash Mod, presiona el botón **Atrás** de Android.

### 5. Perfiles REYRE, Suscripciones y Backups
- Desde **Config File** en Overviews puedes cambiar con un toque entre **`reyre-k.yaml`** (14 reglas), **`reyre-s.yaml`** (5 reglas) o abrir el **Editor YAML**.
- En **Config Subscribe** agrega URLs de suscripciones Clash YAML y actualízalas en 1 clic.
- En **Config Manage** administra perfiles guardados, importa `.yaml` locales, edita reglas individuales, o exporta/restaura un **Backup `.json`** completo hacia tu carpeta `Descargas`.

### 6. Modos `VPN ON` vs `Local` (Android VPN TUN)
En **Overviews → Android VPN (TUN)** puedes alternar entre dos modos:
- **`VPN ON` (por defecto):** Inicia `OpenClashVpnService` (`tun0` + `hev-socks5-tunnel` + `MapDNS`) y tuneliza **todo el tráfico de las aplicaciones del teléfono** automáticamente a través del Gateway Xray (`127.0.0.1:1070`).
- **`Local` (`Solo Proxy Local`):** Apaga la VPN del sistema Android (tu teléfono navega directo por Wi-Fi/datos sin ícono VPN), **pero mantiene encendido el Router Xray y los servidores** escuchando en:
  - **SOCKS5:** `<Listen IP>:1070`
  - **HTTP Mix Proxy:** `<Listen IP>:7890`
  - Úsalo cuando quieras configurar el proxy manualmente solo en una app/navegador específico o para **compartir la conexión por Hotspot / Wi-Fi LAN** hacia una PC u otro dispositivo (cambiando **Listen IP** a `0.0.0.0` en **Plugin Settings → Traffic Control** o **Dashboard Settings**, pulsando **Commit & Apply Settings** y conectando el otro equipo a `<IP_telefono>:7890` o `:1070`).

---

## Compilación desde el código fuente

Requiere **JDK 17+**, **Android SDK (API 35)** y **Gradle**:

```bash
git clone https://github.com/bywarmx/openclash-mod-android.git
cd openclash-mod-android
# Configura sdk.dir=/ruta/a/Android/Sdk en local.properties si es necesario
gradle test assembleDebug
```

El APK compilado quedará en `app/build/outputs/apk/debug/app-debug.apk`.
