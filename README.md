# 🛰 CENTINEL

[![CI](https://github.com/WalterBlack-glitch/CENTINEL/actions/workflows/ci.yml/badge.svg)](https://github.com/WalterBlack-glitch/CENTINEL/actions/workflows/ci.yml)
![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue)
![Licencia MIT](https://img.shields.io/badge/licencia-MIT-green)
[![Versión 0.2.0](https://img.shields.io/badge/versi%C3%B3n-0.2.0-orange)](CHANGELOG.md)
![Deps obligatorias: 0](https://img.shields.io/badge/deps_obligatorias-0-success)

Rastreo **multicapa** de amenazas en tiempo real para servidores Linux. Va más
allá de "contar intentos de fuerza bruta": correlaciona varias señales por
actor y muestra **de dónde proviene** cada amenaza con IP, MAC (cuando es
visible) y fabricante del dispositivo.

## At a glance (English)

**CENTINEL** is a real-time, multi-layer intrusion detection and response tool for Linux servers, written in Python with **zero mandatory dependencies**.

- **Detects** SSH brute force, password spraying, port scans, logins after repeated failures, C2 beaconing, DNS exfiltration, reverse shells and fileless execution, and maps findings to **MITRE ATT&CK** (30 techniques referenced in the code).
- **Learns normal traffic (AI):** an Isolation Forest, written in pure Python, learns what normal traffic looks like on the host and raises an explained alert when an IP behaves differently, even when no rule matches (e.g. a lateral sweep across the LAN).
- **Correlates** signals per attacker in a sliding window and shows where each threat comes from (IP, MAC on the LAN, device vendor).
- **Keeps a tamper-evident log:** an HMAC-chained SQLite event store; `--verify-log` detects edited or deleted events.
- **Responds safely:** firewall blocking with `nft`/`iptables`, dry-run by default, never blocks private or allow-listed addresses.
- **Shows it:** terminal dashboard, web dashboard (FastAPI + WebSocket + map) and a forensic report.
- **Tested:** about 14,800 lines of Python, 800+ automated tests (pytest), CI on Python 3.10 to 3.13.

Try it without root or Linux: `pip install -e ".[ui]"` and then `python -m centinel --simulate`.

<!-- Demo: graba ~15 s de `python -m centinel --simulate`, guárdalo como docs/img/demo.gif y descomenta la línea de abajo.
![CENTINEL demo](docs/img/demo.gif)
-->

## Por qué multicapa

El valor no está en un solo detector, sino en cómo se combinan las capas:

| Capa | Qué hace | Aporte único |
|------|----------|--------------|
| **1. Colectores** | **journald** (por defecto), `auth.log`, sniffer (scapy), ARP, honeypot, persistencia (rootcheck), netwatch, **dnswatch**, **beacon**, **execwatch**, simulador | Fuentes pluggables; journald aporta **procedencia confiable** y el sniffer ve la **MAC real** de hosts en tu LAN |
| **2. Enriquecimiento** | IP→MAC (tabla ARP), MAC→fabricante (OUI), rDNS, LAN/WAN, **KEV de CISA** | Contexto accionable sin depender de APIs externas |
| **3. Correlación** | Score por actor en ventana deslizante; **detección de periodicidad** (beacon C2) | Detecta fuerza bruta, **password spraying**, **port scan**, **compromiso** (login OK tras N fallos) y **callbacks C2** por su latido regular |
| **4. Persistencia** | Event store en SQLite **con cadena tamper-evident (HMAC encadenado)** | Auditoría/forense; `top_actors()`; **detecta si alguien editó o borró eventos** (`--verify-log`) |
| **5. Presentación** | Dashboard en terminal (`rich`), **modo examen**, **dashboard web** (FastAPI+WebSocket+mapa), **informe forense** (`--report`) | Ranking de actores + feed; mapa mundial con geolocalización; resumen con TTPs de MITRE ATT&CK |
| **6. Respuesta activa** | Bloqueo en firewall (`nft`/`iptables`) con dry-run; **webhook de alertas** y **digest periódico** | Corrige automáticamente al superar el umbral de score; avisa a Slack/Discord/Telegram al instante y con resumen diario |

> ⚠️ **Sobre la MAC:** una MAC de origen solo es visible para dispositivos en
> tu mismo dominio de broadcast (tu LAN). Para tráfico de internet, la MAC que
> ves es la de tu gateway/router — CENTINEL lo etiqueta como `scope=wan` y no
> pretende lo contrario. Es una limitación física de Ethernet/IP, no del tool.

## Instalación

```bash
git clone https://github.com/WalterBlack-glitch/CENTINEL.git
cd CENTINEL
pip install -e ".[all]"      # rich + scapy + web + geo (todo)
# o mínimo:
pip install -e ".[ui]"       # solo dashboard en terminal
```

Tras instalar tienes el binario `centinel` (y `python -m centinel` equivale).

## Uso

```bash
# Demo sin root ni Linux (genera ataques sintéticos):
python -m centinel --simulate

# Modo EXAMEN: monitorea, prioriza lo más grave, lo corrige y sigue.
python -m centinel --simulate --assess          # dry-run: dice qué bloquearía
sudo centinel --assess --respond-live \
     --block-threshold 70 --allow 1.2.3.4         # bloqueo REAL en firewall

# Dashboard web en vivo (http://127.0.0.1:8787) con mapa geo:
pip install -e ".[web,geo]"
python -m centinel --simulate --web
sudo centinel --sniff --web --web-host 0.0.0.0 \
     --geo /ruta/GeoLite2-City.mmdb         # plotea el origen en el mapa

# Producción en un servidor Linux:
sudo centinel --sniff --iface eth0           # logs de auth + captura de paquetes
centinel --authlog-path /var/log/secure      # RHEL/CentOS
centinel --oui oui.csv                        # resolver fabricante por MAC
```

Flags principales: `--simulate`, `--sniff`, `--iface`, `--no-authlog`,
`--authlog-path`, `--oui`, `--db`, `--beacon`, `--execwatch`, `--report`,
`--verify-log`, `--alert-webhook`, `--digest-webhook`.

Guía completa de uso (cheatsheet, servicio systemd, lanzador Windows, honeypot, referencia de flags y más) en [docs/GUIA.md](docs/GUIA.md).

## Detección de anomalías con IA

Las reglas detectan lo que ya sabemos describir. Para lo que no, CENTINEL
aprende **cómo se ve el tráfico normal** de la máquina y avisa cuando una IP
se sale de ese patrón, aunque ninguna regla salte.

```bash
python -m centinel --simulate --anomaly        # la 1.ª vez entrena una base sintética
python -m centinel --anomaly-train             # reentrena y muestra la validación
python -m centinel --anomaly-train --anomaly-from-db --db centinel.db   # con tu historial real
```

- **Modelo:** Isolation Forest (Liu, Ting y Zhou, 2008) implementado en Python
  puro, sin scikit-learn ni numpy. Agrupa los eventos de cada IP en ventanas
  de 60 s y mide 8 rasgos: volumen, puertos y destinos distintos, usuarios
  probados, proporción de fallos, variedad de eventos, severidad y ritmo.
- **Control de rango:** el bosque no aísla bien un valor fuera de rango en un
  rasgo que casi no varía (p. ej. "IPs destino" siempre 1). El score final es
  el mayor entre el del bosque y cuánto se sale cada rasgo de lo visto al
  entrenar.
- **Explicable:** cada alerta dice qué se salió de lo normal, por ejemplo
  `ips_destino 25 (normal hasta 1)`.
- **Datos de entrenamiento:** por defecto, 24 h de tráfico normal **sintético
  que genera CENTINEL** (no es un dataset público). Lo recomendado es
  reentrenar con `--anomaly-from-db` tras unos días de uso, porque cada red
  tiene su propio "normal".
- **Seguro:** el modelo se guarda en JSON firmado con HMAC, nunca en pickle;
  si alguien lo manipula para ocultar un ataque, no se carga. Las alertas de
  IA avisan pero **no bloquean**: la respuesta activa sigue dependiendo del
  motor de correlación.

Validación con datos que el modelo no vio (salida de `--anomaly-train`):

| Prueba | Resultado |
|--------|-----------|
| Tráfico normal nuevo (6 h) | 0,5 % de ventanas marcadas |
| Escaneo de puertos | detectado |
| Password spraying | detectado |
| Barrido lateral por la LAN (ninguna regla lo cubre) | detectado |
| Flood a 443 | detectado |

## Arquitectura

```
Colectores ─┐
            ├─► EventBus ─► Enriquecimiento ─► Correlación ─► Persistencia
Sniffer  ───┘                                      │
                                                   └─► alertas ─► EventBus ─► Dashboard
```

Todo fluye como `ThreatEvent` (ver `centinel/core.py`). El bus es async,
sin dependencias. Añadir una fuente nueva = un archivo en `collectors/` que
herede de `Collector`.

## Seguridad

CENTINEL procesa **input hostil** (un atacante remoto controla parcialmente
`auth.log` vía su username SSH y el rDNS de su IP). El código está endurecido
contra ese modelo de amenaza —ver [`docs/SECURITY_AUDIT.md`](docs/SECURITY_AUDIT.md) para
la auditoría completa (13 hallazgos) y sus mitigaciones:

- **Anti-spoofing de logs (eliminado, no solo mitigado):** el colector
  **journald** valida la *procedencia* de cada registro (`SYSLOG_IDENTIFIER`/
  `_COMM` = `sshd`, `_UID` = 0) — solo se parsean mensajes que realmente emitió
  el proceso sshd, así que ningún otro proceso puede inyectar eventos falsos.
  El fallback a `auth.log` además ancla los regex a `sshd[pid]:`, usa whitelist
  de username sin espacios y revalida la IP con `ipaddress`.
- **Anti-DoS de memoria:** dict de actores con purga por inactividad y tope duro
  (`MAX_ACTORS`); cachés rDNS con LRU+TTL acotadas; backpressure en el bus.
- **Dashboard autenticado siempre:** token Bearer obligatorio en la API y en el
  WebSocket, también en `127.0.0.1`, para que una página web abierta en tu
  navegador no pueda bloquear IPs ni leer eventos (CSRF). El enlace con el
  token se imprime al arrancar (`#token=...`, nunca viaja al servidor).
- **Menor privilegio:** abre los recursos privilegiados y luego hace
  `setuid`/`setgid` a `nobody` (`--user`, `--no-drop`). Mejor aún, **no correr
  como root**: otorga capabilities al binario y lee el log por grupo `adm`:
  ```bash
  sudo setcap cap_net_raw,cap_net_admin=eip "$(command -v python3)"
  sudo usermod -aG adm "$USER"   # acceso a /var/log/auth.log
  centinel --sniff --iface eth0  # sin sudo
  ```
- **Anti-inyección de terminal:** se eliminan secuencias de escape ANSI y se
  escapa el markup de `rich` en todo string derivado del atacante.
- **Subprocess seguro:** rutas absolutas + `PATH` controlado (sin hijacking),
  args como lista (sin `shell=True`).
- **Persistencia:** SQLite parametrizado (sin SQLi), DB con permisos `0600`,
  WAL y commits por lote.

## Modo examen y respuesta activa

`--assess` convierte CENTINEL en un bucle de **examen → corrección**:

1. **Examen:** monitorea tráfico en vivo durante `--assess-window` segundos.
2. **Informe:** ranking de actores por score (IP, MAC, fallos, usuarios, puertos).
3. **Corrige:** bloquea en firewall (`nft`/`iptables`) a quien supere
   `--block-threshold`.
4. **Sigue:** repite, indefinidamente.

Salvaguardas de la respuesta activa (capa `response/`):

- **Dry-run por defecto:** sin `--respond-live` solo *dice* qué bloquearía;
  no toca tu firewall.
- **Nunca corta tu red:** jamás bloquea IPs privadas, loopback, link-local ni
  reservadas; `--allow IP/CIDR` (repetible) define excepciones (tu IP de admin).
- **Idempotente y con timeout:** cada bloqueo nft expira a las 24 h; no se
  reintenta una IP ya bloqueada.
- **`--respond-live` + `--simulate` está prohibido** (no bloquea IPs reales con
  tráfico de demo).

## Tests y CI

Suite de regresión centrada en las defensas de seguridad (anti-spoofing,
procedencia journald, salvaguardas del firewall, anti-DoS de la correlación):

```bash
pip install -e ".[test]"
pytest -q
```

Cada push y PR corre la suite en GitHub Actions sobre Python 3.10–3.13, dos
veces: sin ningún extra (verifica las 0 dependencias obligatorias) y con
`[all]` instalado (verifica las ramas con rich/scapy/fastapi).

## Documentación

| Documento | Contenido |
|---|---|
| [ARCHITECTURE.md](ARCHITECTURE.md) | Mapa completo: las tres caras, el pipeline, convenciones y los 84 módulos |
| [CONTRIBUTING.md](CONTRIBUTING.md) | Puesta en marcha, tests, convenciones y cómo añadir una fuente |
| [docs/RECON.md](docs/RECON.md) | Modo RECON: reconocimiento de objetivos autorizados (nmap/ffuf/sniffer) |
| [CHANGELOG.md](CHANGELOG.md) | Historial de cambios por versión (SemVer) |
| [docs/GUIA.md](docs/GUIA.md) | Guía completa: uso avanzado, honeypot, defensa IA, persistencia, referencia de flags y escritorio de Windows |
| [docs/ROADMAP.md](docs/ROADMAP.md) | Plan de versiones v0.3 → v1.0 |
| [docs/MASTERPLAN.md](docs/MASTERPLAN.md) | Pulido profesional y backlog priorizado |
| [docs/AUDIT.md](docs/AUDIT.md) | Auditoría técnica: fortalezas, deuda y prioridades |
| [docs/DEFENSA_IA.md](docs/DEFENSA_IA.md) | Defensa contra hacking asistido por IA |
| [docs/DEFENSA_PERSONAL.md](docs/DEFENSA_PERSONAL.md) | Estrategia contra amenazas residentes desconocidas (unknown-unknowns) |
| [docs/SECURITY_AUDIT.md](docs/SECURITY_AUDIT.md) | Auditoría de seguridad del propio código (13 hallazgos) |
| [docs/AUDIT_HONEYPOT.md](docs/AUDIT_HONEYPOT.md) | Endurecimiento del honeypot |
| [docs/AUDIT_AI_DEFENSE.md](docs/AUDIT_AI_DEFENSE.md) | Revisión de la capa anti-IA |

## Licencia

MIT.
