"""Orquestador: arranca todas las capas y conecta el pipeline.

Pipeline:  Colectores -> Bus -> [Enriquecimiento -> Correlación -> Persistencia] -> Bus -> Presentación

El procesador central consume eventos crudos del bus, los enriquece, los pasa
por la correlación (que puede re-publicar alertas) y los persiste. La
presentación se suscribe al mismo bus y ve tanto eventos crudos enriquecidos
como las alertas sintéticas.
"""
from __future__ import annotations

import asyncio
import argparse
import os
import sys
import time

from .core import EventBus
from .collectors.authlog import AuthLogCollector
from .collectors.journald import JournaldCollector
from .collectors.sniffer import SnifferCollector
from .collectors.simulator import SimulatorCollector
from .collectors.honeypot import HoneypotCollector
from .collectors.netwatch import NetWatchCollector
from .collectors.persistence import PersistenceCollector
from .collectors.dnswatch import DNSWatchCollector
from .collectors.beacon import BeaconCollector
from .collectors.execwatch import ExecWatchCollector
from .collectors.hijackwatch import HijackWatch
from .collectors.edgewatch import EdgeWatch
from .collectors.yarawatch import YaraWatch
from .collectors.ebpf_exec import EbpfExecCollector
from .enrichment.resolver import Enricher
from .enrichment.geo import GeoResolver
from .intel.kev import KevCatalog
from .correlation.engine import CorrelationEngine
from .storage.db import EventStore
from .presentation.terminal import TerminalDashboard
from .presentation.assess import AssessmentDashboard
from .presentation.web import WebDashboard
from .response.firewall import Firewall
from .response.responder import Responder
from .security import drop_privileges, layers_need_sustained_root, safe_path, valid_iface


class Centinel:
    def __init__(self, args) -> None:
        self.args = args
        self.runtime_errors: list[str] = []   # fallos en ejecución -> informe
        # Dos buses: bus_in recibe eventos crudos de colectores (y alertas de la
        # correlación); el pipeline enriquece+correla y republica en bus_out, al
        # que se suscribe la presentación. Así la UI nunca ve un evento a medio
        # enriquecer (sin geo/MAC) — elimina la carrera de mutación in-place.
        self.bus = EventBus()       # entrada
        self.bus_out = EventBus()   # salida (ya enriquecido)
        oui = safe_path(args.oui, must_exist=True) if args.oui else None
        geo = GeoResolver(safe_path(args.geo, must_exist=True)) \
            if args.geo else None
        self.kev = self._setup_kev(args)
        self.blocklist = self._setup_intel(args)
        self.enricher = Enricher(oui_db=_load_oui(oui),
                                 resolve_rdns=args.rdns, geo=geo, kev=self.kev,
                                 blocklist=self.blocklist)
        canary = {u.strip() for u in (args.canary or "").split(",") if u.strip()}
        self.engine = CorrelationEngine(self.bus, canary_users=canary)
        self.store = EventStore(safe_path(args.db))
        self.anomaly = None
        if getattr(args, "anomaly", False):
            # Capa de IA: aprende el tráfico normal y alerta de lo que se sale.
            from .ml.anomaly import AnomalyDetector
            from .ml.train import default_model_dir, load_or_train
            mdir = args.anomaly_dir or default_model_dir()
            model, how = load_or_train(mdir)
            self.anomaly = AnomalyDetector(model)
            print(f"[centinel] detección de anomalías activa: {how} "
                  f"(umbral {model.threshold:.2f})")
        if args.web:
            # Respuesta activa para el dashboard: dry-run por defecto (registra
            # sin tocar el firewall); --respond-live aplica nft/iptables de verdad.
            fw = Firewall(mode="live" if args.respond_live else "dry-run",
                          allowlist=args.allow or [])
            responder = Responder(self.engine, fw, threshold=args.block_threshold)
            self.dashboard = WebDashboard(self.bus_out, self.engine,
                                          host=args.web_host, port=args.web_port,
                                          responder=responder,
                                          auth_token=args.web_token)
        elif args.assess:
            fw = Firewall(mode="live" if args.respond_live else "dry-run",
                          allowlist=args.allow or [])
            responder = Responder(self.engine, fw, threshold=args.block_threshold)
            self.dashboard = AssessmentDashboard(self.bus_out, responder,
                                                 window=args.assess_window)
        else:
            self.dashboard = TerminalDashboard(self.bus_out, self.engine)
        self.collectors = []
        if args.simulate:
            self.collectors.append(SimulatorCollector(self.bus))
        if not args.no_authlog:
            # Preferir journald (procedencia confiable) si está disponible;
            # caer a auth.log en su defecto. --authlog fuerza el archivo plano.
            jd = JournaldCollector(self.bus)
            if jd.available() and not args.authlog:
                self.collectors.append(jd)
            else:
                apath = safe_path(args.authlog_path, must_exist=True) \
                    if args.authlog_path else None
                self.collectors.append(AuthLogCollector(self.bus, apath))
        if args.sniff:
            self.collectors.append(
                SnifferCollector(self.bus, valid_iface(args.iface)))
        if args.honeypot:
            ports = [p for p in (args.honeypot or "").split(",") if p.strip()]
            self.collectors.append(
                HoneypotCollector(self.bus, ports, host=args.honeypot_host))
        if args.netwatch:
            self.collectors.append(
                NetWatchCollector(self.bus, interval=args.netwatch_interval))
        if args.dnswatch:
            self.collectors.append(
                DNSWatchCollector(self.bus, valid_iface(args.iface)))
        if args.beacon:
            self.collectors.append(
                BeaconCollector(self.bus, interval=args.beacon_interval))
        # eBPF suplanta el polling de execwatch si arranca (mismo veredicto,
        # sin ventana ciega). Se decide aquí para no duplicar alertas.
        ebpf_active = False
        if args.ebpf:
            ec = EbpfExecCollector(self.bus)
            try:
                ebpf_active = ec.available()
            except Exception:   # noqa: BLE001
                ebpf_active = False
            if ebpf_active:
                self.collectors.append(ec)
        if args.execwatch and not ebpf_active:
            self.collectors.append(
                ExecWatchCollector(self.bus, interval=args.execwatch_interval))
        if args.hijackwatch:
            self.collectors.append(
                HijackWatch(self.bus, interval=args.hijackwatch_interval))
        if args.edgewatch:
            self.collectors.append(
                EdgeWatch(self.bus, interval=args.edgewatch_interval))
        if args.yara:
            self.collectors.append(
                YaraWatch(self.bus, rules_path=args.yara_rules,
                          interval=args.yara_interval))
        if args.rootcheck:
            from .maintenance import MaintenanceContext
            maint = None if args.maintenance_off else MaintenanceContext(
                grace_seconds=args.maintenance_grace)
            self.collectors.append(
                PersistenceCollector(self.bus,
                                     interval=args.rootcheck_interval,
                                     store_dir=args.baseline_dir,
                                     maintenance=maint))

    def _setup_intel(self, args):
        if not (args.intel_cache or args.intel_update or args.intel_feed):
            return None
        from .intel.blocklist import BlockList
        cache = args.intel_cache or "intel_blocklist.json"
        bl = BlockList(cache)
        if args.intel_feed:
            n = bl.load_plaintext(args.intel_feed, source="feed")
            print(f"[centinel] intel: {n} IPs cargadas de {args.intel_feed}")
        if args.intel_update:
            ok, detail = bl.update()   # descarga al arranque (fuera del hot-path)
            print(f"[centinel] {detail}")
        if bl.available:
            print(f"[centinel] threat intel activo: {bl.count} IPs C2/botnet")
        else:
            print("[centinel] intel sin datos (usa --intel-update para descargar)")
        return bl

    def _setup_kev(self, args):
        if not (args.kev_cache or args.kev_update):
            return None
        cache = args.kev_cache or "kev.json"
        kev = KevCatalog(cache)
        if args.kev_update:
            ok, detail = kev.update()   # descarga al arranque (fuera del hot-path)
            print(f"[centinel] {detail}")
        if kev.available:
            print(f"[centinel] KEV cargado: {kev.count} CVEs explotados")
        else:
            print("[centinel] KEV sin datos (usa --kev-update para descargar)")
        return kev

    async def _pipeline(self) -> None:
        """Consume crudos de bus_in -> enriquece -> correla -> persiste ->
        republica enriquecido en bus_out (lo que ve la presentación).

        Cada evento se procesa en su propio try: un evento que reviente se
        descarta y se registra, pero NUNCA tumba el pipeline entero."""
        queue = self.bus.subscribe()
        while True:
            ev = await queue.get()
            try:
                if ev.source == "correlation":   # alerta ya procesada
                    await self.store.save(ev)
                    await self.bus_out.publish(ev)
                    continue
                ev = await self.enricher.enrich(ev)
                ev = await self.engine.process(ev)
                await self.store.save(ev)
                await self.bus_out.publish(ev)
                if self.anomaly is not None:
                    await self._emit_anomalies(self.anomaly.observe(ev))
            except asyncio.CancelledError:
                raise
            except Exception as exc:   # noqa: BLE001
                self._note_error("pipeline", exc)

    async def _emit_anomalies(self, alerts) -> None:
        """Las alertas de IA van al store y a la presentación/alerter. No pasan
        por la correlación: avisan, pero no disparan la respuesta activa."""
        for a in alerts:
            await self.store.save(a)
            await self.bus_out.publish(a)

    async def _anomaly_tick(self) -> None:
        """Cierra ventanas vencidas aunque deje de llegar tráfico."""
        while True:
            await asyncio.sleep(self.anomaly.model.window / 2)
            try:
                await self._emit_anomalies(self.anomaly.flush(time.time()))
            except asyncio.CancelledError:
                raise
            except Exception as exc:   # noqa: BLE001
                self._note_error("anomalías", exc)

    def _note_error(self, where: str, exc: BaseException) -> None:
        """Registra un fallo en ejecución (acotado) para el informe final."""
        msg = f"{where}: {type(exc).__name__}: {exc}"
        if msg not in self.runtime_errors:
            self.runtime_errors.append(msg)
            if len(self.runtime_errors) > 50:
                self.runtime_errors.pop(0)
            print(f"[centinel] aviso: {msg} (capa degradada, app sigue)")

    async def _guard(self, name: str, coro) -> None:
        """Envuelve una capa: si revienta, se desactiva sin tumbar el resto.

        Captura BaseException (no solo Exception) porque uvicorn lanza SystemExit
        al fallar el bind del puerto: eso NO debe tumbar la app entera. Solo se
        repropagan la cancelación y el Ctrl+C."""
        try:
            await coro
        except (asyncio.CancelledError, KeyboardInterrupt):
            raise
        except BaseException as exc:   # noqa: BLE001
            self._note_error(f"capa '{name}'", exc)

    async def run(self) -> None:
        # Single-instance: si ya hay otra corriendo, no arrancamos. Dos
        # CENTINEL a la vez duplicarían alertas y corromperían las baselines
        # (cada una "ve" lo que la otra cambia y lo trata como hostil).
        self._lock = None
        if not getattr(self.args, "allow_overlap", False):
            from .service import SingleInstance
            self._lock = SingleInstance()
            ok, why = self._lock.acquire()
            if not ok:
                print(f"[centinel] no arranco: {why}. Usa --allow-overlap si "
                      f"de verdad quieres dos instancias (no recomendado).")
                return
        tasks = [asyncio.create_task(self._pipeline()),
                 asyncio.create_task(self._guard("dashboard", self.dashboard.run()))]
        if self.anomaly is not None:
            tasks.append(asyncio.create_task(
                self._guard("anomalías", self._anomaly_tick())))
        if getattr(self.args, "alert_webhook", None):
            from .alerter import WebhookAlerter
            al = WebhookAlerter(self.bus_out, self.args.alert_webhook,
                                min_severity=self.args.alert_min_sev)
            tasks.append(asyncio.create_task(self._guard("alerter", al.run())))
        if getattr(self.args, "digest_webhook", None):
            from .digest import DigestService
            dg = DigestService(safe_path(self.args.db), self.args.digest_webhook,
                               interval_h=self.args.digest_interval_h)
            if dg.available():
                tasks.append(asyncio.create_task(self._guard("digest", dg.run())))
        active = []
        for c in self.collectors:
            try:
                ok = c.available()
            except Exception as exc:   # noqa: BLE001
                self._note_error(f"colector '{c.name}'.available()", exc)
                ok = False
            if ok:
                active.append(c.name)
                tasks.append(asyncio.create_task(self._guard(c.name, c.run())))
        if not active:
            print("[centinel] Aviso: ningún colector disponible "
                  "(¿permisos? ¿auth.log? ¿scapy?). Corriendo en vacío.")
        # A-2: soltar privilegios una vez los colectores abrieron sus recursos
        # privilegiados (socket de captura / fd de auth.log).
        #
        # Bug crítico fixed: ANTES soltaba a 'nobody' incluso cuando la app
        # arrancaba degradada (sin colectores, capas reventadas, o pidiendo
        # respond-live/rootcheck/netwatch que necesitan root mantenido). El
        # operador se quedaba sin privilegios para diagnosticar y los bloqueos
        # nft fallaban en silencio. Ahora se omite el drop en esos casos y se
        # explica por qué.
        if not self.args.no_drop:
            await asyncio.sleep(0.5)
            need = layers_need_sustained_root(self.args)
            if not active:
                self._note_error("drop_privileges",
                    RuntimeError("omitido: ninguna capa activa (modo degradado, "
                                 "root retenido para diagnóstico)"))
            elif need:
                print(f"[centinel] privilegios retenidos: requieren root sostenido "
                      f"-> {', '.join(need)}. Usa --force-drop para forzar el drop.")
                if getattr(self.args, "force_drop", False):
                    ok, why = drop_privileges(self.args.user)
                    print(f"[centinel] drop forzado: {why}")
            elif self.runtime_errors:
                print(f"[centinel] privilegios retenidos: ya hay fallos de capa; "
                      f"root se mantiene para que puedas inspeccionar.")
            else:
                ok, why = drop_privileges(self.args.user)
                if ok:
                    print(f"[centinel] privilegios soltados a '{self.args.user}'")
                else:
                    self._note_error("drop_privileges",
                        RuntimeError(f"no se pudo soltar ({why}); sigo con root."))
        try:
            await asyncio.gather(*tasks)
        except asyncio.CancelledError:
            pass
        finally:
            self.store.close()
            if self._lock:
                self._lock.release()
            if self.runtime_errors:
                from .feedback import write_report
                extra = "\n".join(self.runtime_errors)
                path = write_report(extra="Fallos de capas en ejecución:\n" + extra)
                print(f"[centinel] {len(self.runtime_errors)} fallo(s) de capa "
                      f"durante la sesión. Informe para tu asistente en: {path}")


def _load_oui(path: str | None) -> dict[str, str]:
    if not path:
        return {}
    import csv
    db = {}
    try:
        with open(path, newline="") as f:
            for row in csv.reader(f):
                if len(row) >= 2:
                    db[row[0].strip().lower()] = row[1].strip()
    except OSError:
        pass
    return db


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="centinel",
        description="Centinel — rastreo multicapa de amenazas en tiempo real")
    p.add_argument("--db", default="centinel.db", help="ruta del event store")
    p.add_argument("--simulate", action="store_true",
                   help="generar ataques sintéticos (demo sin root)")
    p.add_argument("--sniff", action="store_true",
                   help="activar captura de paquetes (requiere root + scapy)")
    p.add_argument("--iface", default=None, help="interfaz para el sniffer")
    p.add_argument("--no-authlog", action="store_true",
                   help="desactivar el colector de logs de autenticación")
    p.add_argument("--authlog", action="store_true",
                   help="forzar lectura de /var/log/auth.log en vez de journald")
    p.add_argument("--authlog-path", default=None, help="ruta a auth.log/secure")
    p.add_argument("--rdns", action="store_true",
                   help="resolver DNS inverso en background (más contexto)")
    p.add_argument("--honeypot", default=None,
                   help="puertos-trampa separados por coma, p.ej. 2222,2323 "
                        "(toda conexión es maliciosa)")
    p.add_argument("--honeypot-host", default="0.0.0.0",
                   help="interfaz donde escucha el honeypot")
    p.add_argument("--netwatch", action="store_true",
                   help="rastrear procesos locales con conexión externa y marcar "
                        "binarios sospechosos (backdoors/C2). Root = visión total")
    p.add_argument("--netwatch-interval", type=float, default=10.0,
                   help="segundos entre escaneos de /proc del netwatch")
    p.add_argument("--dnswatch", action="store_true",
                   help="vigilar consultas DNS y detectar exfiltración (T1048.003): "
                        "subdominios de alta entropía, túneles DNS (>25 únicos/min), "
                        "abuso de TXT/NULL y firmas de dnscat/iodine/Cobalt Strike. "
                        "Requiere root + scapy.")
    p.add_argument("--beacon", action="store_true",
                   help="detectar beaconing C2 (T1071): callbacks salientes a "
                        "intervalos regulares (Cobalt Strike, Sliver, Mythic). "
                        "Muestrea /proc/net; root = visión total de procesos.")
    p.add_argument("--beacon-interval", type=float, default=5.0,
                   help="segundos entre barridos de conexiones del beacon")
    p.add_argument("--execwatch", action="store_true",
                   help="detectar ejecuciones sospechosas (T1059): reverse "
                        "shells, descarga-y-ejecución (curl|sh), exec desde "
                        "/tmp y servicios de red que lanzan una shell (RCE). "
                        "Vigila /proc; root = visión total de procesos.")
    p.add_argument("--execwatch-interval", type=float, default=2.0,
                   help="segundos entre barridos de procesos del execwatch")
    p.add_argument("--ebpf", action="store_true",
                   help="captura execve por tracepoint de kernel (eBPF): SIN "
                        "ventana ciega de polling. Requiere Linux + bcc + root "
                        "(apt install python3-bpfcc). Suplanta a --execwatch si "
                        "arranca. Degrada al polling si bcc/kernel no están.")
    p.add_argument("--hijackwatch", action="store_true",
                   help="anti-hijacking: detecta LD_PRELOAD/PATH hijack, "
                        "ptrace ajeno y auto-defensa de centinel (T1574/T1055).")
    p.add_argument("--hijackwatch-interval", type=float, default=3.0,
                   help="segundos entre barridos del anti-hijacking")
    p.add_argument("--edgewatch", action="store_true",
                   help="anti-malware 'edge': hijack de Microsoft Edge "
                        "(search/homepage/extensiones), tamper de /boot, "
                        "módulos kernel nuevos y ejecución fileless/LOLBins "
                        "(T1176/T1542/T1014/T1620/T1059).")
    p.add_argument("--edgewatch-interval", type=float, default=30.0,
                   help="segundos entre barridos del edgewatch")
    p.add_argument("--yara", action="store_true",
                   help="escaneo de firmas YARA sobre ficheros en directorios "
                        "efímeros (/tmp, /dev/shm...). Cierra el hueco 'sin "
                        "firmas'. Requiere el extra [yara] (yara-python).")
    p.add_argument("--yara-rules", default=None,
                   help="fichero .yar o directorio de reglas propias "
                        "(por defecto usa las reglas empaquetadas).")
    p.add_argument("--yara-interval", type=float, default=30.0,
                   help="segundos entre barridos del escaneo YARA")
    p.add_argument("--anomaly", action="store_true",
                   help="detección de anomalías con IA (Isolation Forest, sin "
                        "dependencias): aprende el tráfico normal y alerta de "
                        "lo que se sale aunque ninguna regla salte. La primera "
                        "vez entrena una base sintética; reentrena con "
                        "--anomaly-train.")
    p.add_argument("--anomaly-dir", default=None,
                   help="dónde guardar el modelo firmado (HMAC). Por defecto "
                        "~/.local/share/centinel/anomaly")
    p.add_argument("--anomaly-train", action="store_true",
                   help="(re)entrena el modelo de anomalías, muestra su "
                        "validación y sale. Con --anomaly-from-db usa el "
                        "historial real del event store (--db).")
    p.add_argument("--anomaly-from-db", action="store_true",
                   help="con --anomaly-train: entrenar con los eventos de --db "
                        "en vez del tráfico sintético")
    p.add_argument("--rootcheck", action="store_true",
                   help="vigilar persistencia: SUID/SGID nuevos o en sitios raros "
                        "y cron/systemd con patrones de backdoor")
    p.add_argument("--rootcheck-interval", type=float, default=60.0,
                   help="segundos entre escaneos de persistencia")
    p.add_argument("--canary", default=None,
                   help="usuarios-cebo separados por coma; cualquier intento "
                        "contra ellos es CRÍTICO (defensa anti-IA)")
    p.add_argument("--oui", default=None,
                   help="CSV de OUI (prefijo_mac,fabricante) para resolver vendor")
    p.add_argument("--web", action="store_true",
                   help="dashboard web en vivo (WebSocket + mapa geo)")
    p.add_argument("--web-host", default="127.0.0.1", help="host del dashboard web")
    p.add_argument("--web-port", type=int, default=8787, help="puerto del web")
    p.add_argument("--geo", default=None,
                   help="ruta a GeoLite2-City.mmdb para geolocalizar IPs")
    p.add_argument("--kev-cache", default=None,
                   help="ruta de la caché del feed KEV de CISA (offline)")
    p.add_argument("--kev-update", action="store_true",
                   help="descargar/actualizar el feed KEV de CISA al arrancar")
    p.add_argument("--intel-cache", default=None,
                   help="caché de la blocklist de IPs C2/botnet (threat intel). "
                        "Enriquece cada evento: IP en feed conocido -> HIGH.")
    p.add_argument("--intel-update", action="store_true",
                   help="descargar feeds de threat intel (abuse.ch Feodo/SSLBL) "
                        "al arrancar y refrescar la caché.")
    p.add_argument("--intel-feed", default=None,
                   help="ruta a una blocklist de texto plano propia (una IP por "
                        "línea, '#'=comentario) para cargar además de los feeds.")
    p.add_argument("--assess", action="store_true",
                   help="modo examen: monitorea, prioriza, corrige y sigue")
    p.add_argument("--assess-window", type=float, default=15.0,
                   help="segundos de cada ciclo de examen")
    p.add_argument("--block-threshold", type=float, default=70.0,
                   help="score a partir del cual se bloquea a un actor")
    p.add_argument("--respond-live", action="store_true",
                   help="aplicar bloqueos REALES en firewall (default: dry-run)")
    p.add_argument("--allow", action="append", default=None,
                   help="IP/red que nunca se bloquea (repetible)")
    p.add_argument("--user", default="nobody",
                   help="usuario al que soltar privilegios tras abrir recursos")
    p.add_argument("--no-drop", action="store_true",
                   help="no soltar privilegios (no recomendado)")
    p.add_argument("--web-token", default=None,
                   help="token Bearer del dashboard (siempre obligatorio, "
                        "también en 127.0.0.1). Si no lo pasas, se autogenera "
                        "y se imprime el enlace con el token al arrancar.")
    p.add_argument("--alert-webhook", default=None,
                   help="URL a la que postear (JSON) cada alerta HIGH/CRITICAL. "
                        "Slack/Discord/Telegram/cualquier receptor que acepte "
                        "POST con cuerpo JSON. Rate-limited a 1/30s por kind+IP.")
    p.add_argument("--alert-min-sev", type=int, default=3,
                   help="severidad mínima para el webhook (3=HIGH, 4=CRITICAL).")
    p.add_argument("--digest-webhook", default=None,
                   help="URL a la que postear (JSON) un resumen periódico de la "
                        "actividad: totales, severidad, top de tipos/actores y "
                        "estado de la cadena HMAC. Atrapa ráfagas que ningún "
                        "evento individual cruza el umbral de alerta.")
    p.add_argument("--digest-interval-h", type=float, default=24.0,
                   help="cada cuántas horas enviar el digest (por defecto 24).")
    p.add_argument("--watchdog", action="store_true",
                   help="modo watchdog: vigila el servicio principal y lo "
                        "revive si lo matan/deshabilitan/enmascaran (T1562.001). "
                        "Normalmente lo lanza centinel-watchdog.service.")
    p.add_argument("--watchdog-interval", type=float, default=5.0,
                   help="segundos entre comprobaciones del watchdog")
    p.add_argument("--install-watchdog", action="store_true",
                   help="instala el servicio hermano centinel-watchdog.service "
                        "(anti-kill: revive CENTINEL si lo sabotean).")
    p.add_argument("--uninstall-watchdog", action="store_true",
                   help="desinstala el servicio watchdog.")
    p.add_argument("--install-service", action="store_true",
                   help="instala CENTINEL como servicio systemd con arranque "
                        "primario (antes de multi-user.target) y hardening.")
    p.add_argument("--early-boot", action="store_true",
                   help="con --install-service: arranque a nivel sysinit, "
                        "ANTES que todos los servicios normales — un malware "
                        "persistido como unidad systemd no corre sin que "
                        "CENTINEL ya esté vigilando.")
    p.add_argument("--uninstall-service", action="store_true",
                   help="desinstala el servicio systemd.")
    p.add_argument("--status-service", action="store_true",
                   help="muestra el estado del servicio systemd.")
    p.add_argument("--allow-overlap", action="store_true",
                   help="permite múltiples instancias (desactiva el lock "
                        "single-instance). No recomendado.")
    p.add_argument("--ack-baseline", action="store_true",
                   help="acepta el estado actual como nueva baseline limpia "
                        "(borra las baselines firmadas y vuelve a fijarlas en "
                        "el próximo arranque). Úsalo tras hacer apt upgrade "
                        "consciente, o git pull de Centinel.")
    p.add_argument("--maintenance-grace", type=float, default=90.0,
                   help="segundos tras el arranque sin emitir alertas de "
                        "persistencia (deja que las baselines se estabilicen).")
    p.add_argument("--maintenance-off", action="store_true",
                   help="MODO PARANOICO: ignora apt/dpkg/git pull y emite "
                        "TODA alerta (más falsos positivos).")
    p.add_argument("--baseline-dir", default=None,
                   help="directorio para baselines firmadas (HMAC) del rootcheck. "
                        "Sin esto, las baselines viven solo en RAM y se pierden "
                        "al reiniciar (un atacante puede provocar reinicio y "
                        "blanquear su persistencia).")
    p.add_argument("--force-drop", action="store_true",
                   help="soltar privilegios aunque haya capas que requieran "
                        "root sostenido (degradará respond-live/rootcheck/netwatch)")
    p.add_argument("--no-doctor", action="store_true",
                   help="omitir el diagnóstico previo de errores")
    p.add_argument("--doctor", action="store_true",
                   help="solo ejecutar el diagnóstico y salir")
    p.add_argument("--recon", action="store_true",
                   help="abre el modo RECON: TUI de reconocimiento de un objetivo "
                        "autorizado (nmap/ffuf/sniffer pasivo) con sesiones, "
                        "reporte e historial. Complemento ofensivo del IDS.")
    p.add_argument("--to-store", action="store_true",
                   help="con --recon: OPT-IN, vuelca los hallazgos de recon al "
                        "event store firmado (--db) para que queden en la misma "
                        "línea de tiempo forense del IDS (consulta/--report; aún "
                        "no se correlacionan). Apagado por defecto.")
    p.add_argument("--report", action="store_true",
                   help="imprime un informe forense del event store (resumen de "
                        "eventos, severidad, TTPs, actores e integridad) y sale.")
    p.add_argument("--verify-log", action="store_true",
                   help="verifica la cadena tamper-evident de la BD (¿alguien "
                        "editó/borró eventos?) y sale. Código de salida 0=intacta.")
    p.add_argument("--explain", action="store_true",
                   help="explica en lenguaje natural (español) las alertas "
                        "recientes del event store usando un LLM LOCAL (Ollama). "
                        "Opcional y offline: si no hay Ollama, degrada a un "
                        "resumen local. Solo lectura; sale al terminar.")
    p.add_argument("--explain-limit", type=int, default=10,
                   help="cuántas alertas recientes explicar con --explain")
    p.add_argument("--explain-model", default=None,
                   help="modelo Ollama para --explain (si no, el de centinel.toml "
                        "o 'llama3.2')")
    p.add_argument("--explain-url", default=None,
                   help="URL del Ollama local para --explain (por defecto "
                        "http://localhost:11434; solo loopback salvo config)")
    return p


def main() -> None:
    p = build_parser()
    args = p.parse_args()
    if args.simulate and args.respond_live:
        p.error("--respond-live no se permite con --simulate "
                "(evita bloquear IPs reales con tráfico ficticio)")
    if args.explain_limit < 1:
        # Un LIMIT negativo en SQLite significa «sin límite»: pediría TODO el
        # store y lo mandaría entero al LLM. Lo cortamos aquí.
        p.error("--explain-limit debe ser >= 1")
    if args.recon:
        # Modo recon: TUI interactiva independiente del pipeline async del IDS.
        from .recon.__main__ import main as recon_main
        sys.exit(recon_main(to_store=args.to_store,
                            db_path=safe_path(args.db) if args.to_store
                            else args.db))

    from .doctor import run as doctor_run, has_blocking_errors
    from .feedback import write_report

    if args.report:
        from .storage.report import forensic_report
        print(forensic_report(safe_path(args.db)))
        sys.exit(0)

    if args.anomaly_train:
        from .ml.train import default_model_dir, save_model, train_model
        db = safe_path(args.db, must_exist=True) if args.anomaly_from_db \
            else None
        try:
            model, rep = train_model(db)
        except ValueError as exc:
            print(f"[centinel] no pude entrenar: {exc}", file=sys.stderr)
            sys.exit(2)
        mdir = args.anomaly_dir or default_model_dir()
        save_model(model, mdir)
        print(rep.text())
        print(f"[centinel] modelo guardado (firmado) en {mdir}")
        sys.exit(0)

    if args.verify_log:
        from .storage.report import verify_log
        ok, text = verify_log(safe_path(args.db))
        print(text)
        sys.exit(0 if ok else 2)

    if args.explain:
        from .ai.cli import explain_report
        from .ai.explainer import is_local_url
        from .config import load_config
        cfg = load_config()
        # No tragar en silencio problemas del [ia] (clave mal escrita, booleano
        # como cadena, Python 3.10 sin tomllib): se verían como «usa el modelo
        # por defecto sin explicar por qué». Igual que hace desktop.py.
        for e in cfg.errors:
            print(f"[config] {e}", file=sys.stderr)
        model = args.explain_model or cfg.explain_model
        url = args.explain_url or cfg.explain_url
        # Un centinel.toml en el CWD (que otro usuario puede haber dejado) puede
        # activar allow_remote y una URL externa. Si vamos a sacar datos del
        # store fuera de la máquina, que se vea de dónde salió el ajuste.
        if cfg.explain_allow_remote and not is_local_url(url):
            print(f"[privacidad] --explain enviará datos del store a una URL NO "
                  f"local ({url}), habilitado por la config en "
                  f"{cfg.path or 'valores por defecto'}.", file=sys.stderr)
        print(explain_report(safe_path(args.db), model=model, url=url,
                             allow_remote=cfg.explain_allow_remote,
                             limit=args.explain_limit))
        sys.exit(0)

    if args.watchdog:
        from .watchdog import run as watchdog_run
        try:
            sys.exit(watchdog_run(interval=args.watchdog_interval))
        except KeyboardInterrupt:
            sys.exit(0)

    if args.install_watchdog or args.uninstall_watchdog:
        from .watchdog import install_watchdog, uninstall_watchdog
        if args.install_watchdog:
            sys.exit(install_watchdog(interval=args.watchdog_interval))
        sys.exit(uninstall_watchdog())

    if args.install_service or args.uninstall_service or args.status_service:
        from .service import install, uninstall, status
        if args.install_service:
            sys.exit(install(early=args.early_boot))
        if args.uninstall_service:
            sys.exit(uninstall())
        sys.exit(status())

    if args.ack_baseline:
        # Borra baselines firmadas: el próximo escaneo fija una nueva limpia.
        import shutil
        bd = args.baseline_dir or os.path.join(os.path.expanduser("~"),
                                               ".local", "share", "centinel",
                                               "baselines")
        if os.path.isdir(bd):
            shutil.rmtree(bd, ignore_errors=True)
            print(f"[centinel] baselines borradas en {bd}. "
                  f"En el próximo arranque se fijarán nuevas con el estado actual.")
        else:
            print(f"[centinel] no había baselines en {bd}; nada que hacer.")
        sys.exit(0)

    if args.doctor:
        findings = doctor_run(args)
        unresolved = [f for f in findings if f["level"] in ("error", "warn")]
        if unresolved:
            path = write_report(findings)
            print(f"[centinel] informe de feedback escrito en: {path}")
        sys.exit(1 if has_blocking_errors(findings) else 0)

    findings = []
    if not args.no_doctor:
        # El doctor auto-cura lo que puede (puerto, BD, permisos) y MUTA args.
        findings = doctor_run(args)
        unresolved = [f for f in findings if f["level"] in ("error", "warn")]
        if unresolved:
            path = write_report(findings)
            print(f"[centinel] {len(unresolved)} cosa(s) que no pude arreglar "
                  f"solo. Informe para tu asistente en: {path}")
            print("[centinel] continúo en modo best-effort "
                  "(las capas que fallen se desactivan, no tumban la app).")

    try:
        asyncio.run(Centinel(args).run())
    except KeyboardInterrupt:
        print("\n[centinel] detenido")
    except Exception as exc:   # noqa: BLE001 — captura para feedback, no crash mudo
        path = write_report(findings, exc=exc)
        print(f"[centinel] error inesperado en ejecución. "
              f"Informe para tu asistente en: {path}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
