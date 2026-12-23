r"""winexotic — vectores EXÓTICOS de persistencia en Windows (lectura, nunca escritura).

Cierra el *límite conocido* de `winpersist`: cuando `Run`/`RunOnce`, Startup,
servicios y tareas ya están vigilados, el malware serio se muda a los escondites
que casi nadie mira. Este módulo lee —solo lee— los cuatro clásicos:

  1. Suscripciones **WMI** (`__EventFilter` + `__EventConsumer` +
     `__FilterToConsumerBinding`, MITRE T1546.003). Un filtro dispara con un
     evento (p. ej. "cada vez que arranca el equipo") y un *consumer* ejecuta
     algo. Los consumers que importan son los que ejecutan código:
     `CommandLineEventConsumer` (una línea de comando) y
     `ActiveScriptEventConsumer` (VBScript/JScript en memoria, sin tocar disco).
     Un `NTEventLogEventConsumer` solo escribe en el visor de eventos: no corre
     nada, así que no es noticia.

  2. **COM hijacking** (T1546.015): un CLSID en `HKCU\Software\Classes\CLSID`
     que *tapa* al mismo CLSID de `HKLM`. Como HKCU se consulta antes que HKLM,
     el atacante secuestra un componente legítimo apuntándolo a su DLL, sin
     privilegios de administrador y sin dejar un .exe suelto.

  3. **IFEO** — *Image File Execution Options* (T1546.012): un valor `Debugger`
     bajo el nombre de un .exe hace que Windows lance ESE depurador en lugar del
     programa. Pones `Debugger=tu_implante.exe` bajo `sethc.exe` y tu implante
     corre cada vez que alguien pulsa la tecla pegajosa. También su primo,
     `SilentProcessExit\MonitorProcess`, que lanza algo cuando un proceso muere.

  4. **AppInit_DLLs** (T1546.010): una DLL listada aquí se inyecta en CASI todos
     los procesos de interfaz gráfica. Está en desuso (y deshabilitado con
     Secure Boot), pero sigue vivo en equipos sin él.

Lo que delata a estos vectores es, sobre todo, **existir**: a diferencia de un
`Run`, aquí apenas hay inquilinos legítimos. Así que el umbral base es más alto
que en `winpersist`, y encima se suma lo de siempre —intérprete con banderas de
ataque, DLL/exe en carpeta escribible sin firma de confianza—, reutilizando el
clasificador puro de `winpersist` para no repetir patrones ya probados.

Honestidad sobre el alcance: esto **lee**. No desactiva ni borra nada; la
decisión es del humano.

Patrón del repo (igual que `winpersist`): `classify_exotic` /
`classify_exotics` son puros y se prueban sin Windows; el PowerShell de lectura
vive abajo y aparte.
"""
from __future__ import annotations

import json
import os
import subprocess
from dataclasses import dataclass

from ..core import Severity, ThreatEvent
from .procwatch import NO_WINDOW, _is_trusted, norm_path
from .winpersist import (
    _INTERPRETES, _NO_FIRMABLE, _SIG_NO_VERIFICABLE, command_flags,
    parse_command,
)

# Los cuatro vectores. El nombre se usa en el mensaje.
VECTORES = ("WMI", "COM", "IFEO", "AppInit")

# Consumers de WMI que de verdad ejecutan código. El resto (NTEventLog) no corre
# nada y no es persistencia.
_WMI_CONSUMERS_EJECUTABLES = frozenset({
    "commandlineeventconsumer", "activescripteventconsumer",
})

# Filtros/consumers que Windows trae de serie en root\subscription: no son
# atacante. Comparar en minúsculas y sin espacios al principio/final.
_WMI_BENIGNOS = frozenset({
    "scm event log consumer", "scm event log filter",
    "bvtfilter", "bvtconsumer", "rmassisteventfilter",
})


@dataclass(frozen=True)
class ExoticEntry:
    """Un hallazgo de persistencia exótica ya normalizado. Sin dependencia del SO."""
    vector: str            # una de VECTORES
    name: str              # filtro/CLSID/exe/valor que identifica la entrada
    command: str = ""      # línea de comando, script o ruta de DLL en crudo
    path: str = ""         # ejecutable o DLL resuelto ("" si no se pudo)
    signer: str = ""
    sig_valid: bool = False
    sig_status: str = ""   # estado crudo de Authenticode (NotSigned, Valid...)
    detail: str = ""       # contexto del vector (tipo de consumer, "HKCU tapa HKLM"...)

    def to_dict(self) -> dict:
        return {"vector": self.vector, "name": self.name,
                "command": self.command, "path": self.path,
                "signer": self.signer, "sig_valid": bool(self.sig_valid),
                "sig_status": self.sig_status, "detail": self.detail}


# ------------------------------------------------------------------ puro
def _confiable(e: ExoticEntry) -> bool:
    return bool(e.sig_valid) and _is_trusted(e.signer)


def _firmable(path_l: str) -> bool:
    return bool(path_l) and not path_l.endswith(_NO_FIRMABLE)


def _no_verificable(e: ExoticEntry) -> bool:
    return (e.sig_status or "").strip().lower() in _SIG_NO_VERIFICABLE \
        and not e.sig_valid


def _basename(path_l: str) -> str:
    """Nombre del fichero de una ruta de Windows, también fuera de Windows.

    `os.path.basename` no parte por `\\` cuando corre en Linux (donde se prueba
    esto), así que lo hacemos a mano por los dos separadores.
    """
    return path_l.replace("\\", "/").rsplit("/", 1)[-1]


def _en_escribible(path_l: str, writable_dirs: tuple[str, ...]) -> bool:
    return any(d and path_l.startswith(d) for d in writable_dirs)


def _permitido(path_l: str, allowed_paths: tuple[str, ...]) -> bool:
    return any(p and path_l.startswith(p) for p in allowed_paths)


def _ruta_sospechosa(
    path_l: str, e: ExoticEntry, writable_dirs: tuple[str, ...],
    allowed_paths: tuple[str, ...],
) -> tuple[str | None, int]:
    """Severidad extra por DÓNDE vive el binario/DLL y su firma.

    Devuelve (motivo, severidad) o (None, INFO) si no hay nada que decir.
    Comparte criterio con `winpersist`: carpeta escribible sin firma de
    confianza = HIGH; firma no verificable = MEDIUM; script no firmable = MEDIUM.
    """
    if not path_l or _permitido(path_l, allowed_paths):
        return None, int(Severity.INFO)
    if not _en_escribible(path_l, writable_dirs) or _confiable(e):
        return None, int(Severity.INFO)
    objetivo = e.path or path_l
    if not _firmable(path_l):
        return ("script o DLL en carpeta escribible, no verificable por firma "
                "({})".format(objetivo), int(Severity.MEDIUM))
    if _no_verificable(e):
        return ("no se pudo verificar la firma ({}) de {}".format(
            e.sig_status or "sin estado", objetivo), int(Severity.MEDIUM))
    return ("vive en carpeta escribible sin firma de confianza ({})".format(
        objetivo), int(Severity.HIGH))


def _clasifica_wmi(
    e: ExoticEntry, writable_dirs: tuple[str, ...], allowed_paths: tuple[str, ...],
) -> tuple[list[str], int]:
    tipo = (e.detail or "").strip().lower()
    # Solo nos interesan los consumers que ejecutan código.
    if tipo and tipo not in _WMI_CONSUMERS_EJECUTABLES:
        return [], int(Severity.INFO)
    if e.name.strip().lower() in _WMI_BENIGNOS:
        return [], int(Severity.INFO)

    razones: list[str] = []
    # Existir ya es la noticia: la persistencia por WMI casi no tiene uso
    # legítimo. Umbral base alto.
    sev = int(Severity.HIGH)
    if tipo == "activescripteventconsumer":
        razones.append("suscripción WMI con script en memoria "
                       "(ActiveScriptEventConsumer, T1546.003)")
    elif tipo == "commandlineeventconsumer":
        razones.append("suscripción WMI que ejecuta un comando "
                       "(CommandLineEventConsumer, T1546.003)")
    else:
        razones.append("suscripción WMI que ejecuta código (T1546.003)")

    fuertes, debiles = command_flags(e.command)
    razones.extend(fuertes)
    razones.extend(debiles)
    if fuertes:
        sev = max(sev, int(Severity.CRITICAL))
    return razones, sev


def _clasifica_com(
    e: ExoticEntry, writable_dirs: tuple[str, ...], allowed_paths: tuple[str, ...],
) -> tuple[list[str], int]:
    # El ataque es que un CLSID de HKCU tape a uno de HKLM: se resuelve antes.
    razones = ["CLSID de HKCU que tapa al de HKLM (COM hijacking, T1546.015): "
               "{}".format(e.name)]
    sev = int(Severity.HIGH)
    path_l = norm_path(e.path or parse_command(e.command))
    motivo, s2 = _ruta_sospechosa(path_l, e, writable_dirs, allowed_paths)
    if motivo:
        razones.append(motivo)
        sev = max(sev, int(Severity.CRITICAL) if s2 >= int(Severity.HIGH) else sev)
    return razones, sev


def _clasifica_ifeo(
    e: ExoticEntry, writable_dirs: tuple[str, ...], allowed_paths: tuple[str, ...],
) -> tuple[list[str], int]:
    # Un Debugger (o MonitorProcess) sobre un .exe legítimo lo secuestra.
    que = e.detail or "Debugger"
    razones = ["IFEO: '{}' secuestra el arranque de {} (T1546.012)".format(
        que, e.name)]
    sev = int(Severity.HIGH)
    path_l = norm_path(e.path or parse_command(e.command))
    base = _basename(path_l)

    # El depurador es un intérprete del sistema o trae banderas de ataque →
    # living-off-the-land, decide por sí solo.
    fuertes, debiles = command_flags(e.command)
    razones.extend(fuertes)
    razones.extend(debiles)
    if fuertes or base in _INTERPRETES:
        sev = max(sev, int(Severity.CRITICAL))
    motivo, s2 = _ruta_sospechosa(path_l, e, writable_dirs, allowed_paths)
    if motivo:
        razones.append(motivo)
        if s2 >= int(Severity.HIGH):
            sev = max(sev, int(Severity.CRITICAL))
    return razones, sev


def _clasifica_appinit(
    e: ExoticEntry, writable_dirs: tuple[str, ...], allowed_paths: tuple[str, ...],
) -> tuple[list[str], int]:
    # Una DLL en AppInit_DLLs se inyecta en casi todos los procesos de GUI.
    cargado = "loadappinit_dlls=1" in (e.detail or "").strip().lower()
    razones = ["AppInit_DLLs cargaría '{}' en casi todo proceso de GUI "
               "(T1546.010){}".format(
                   e.command or e.path,
                   "" if cargado else "; LoadAppInit_DLLs=0, no activo ahora")]
    # Activo = HIGH; desactivado = MEDIUM (sigue siendo un arma preparada).
    sev = int(Severity.HIGH) if cargado else int(Severity.MEDIUM)
    path_l = norm_path(e.path or e.command)
    motivo, s2 = _ruta_sospechosa(path_l, e, writable_dirs, allowed_paths)
    if motivo:
        razones.append(motivo)
        if cargado and s2 >= int(Severity.HIGH):
            sev = max(sev, int(Severity.CRITICAL))
        else:
            sev = max(sev, s2)
    return razones, sev


_DESPACHO = {
    "WMI": _clasifica_wmi,
    "COM": _clasifica_com,
    "IFEO": _clasifica_ifeo,
    "AppInit": _clasifica_appinit,
}


def classify_exotic(
    e: ExoticEntry,
    *,
    writable_dirs: tuple[str, ...],
    allowed_paths: tuple[str, ...] = (),
) -> tuple[list[str], int]:
    """Motivos y severidad de un vector exótico. Pura."""
    fn = _DESPACHO.get(e.vector)
    if fn is None:
        return [], int(Severity.INFO)
    return fn(e, writable_dirs, allowed_paths)


def classify_exotics(
    entries: list[ExoticEntry],
    *,
    writable_dirs: tuple[str, ...],
    allowed_paths: tuple[str, ...] = (),
) -> list[ThreatEvent]:
    """Clasifica hallazgos exóticos y devuelve los eventos. Pura."""
    events: list[ThreatEvent] = []
    for e in entries:
        razones, sev = classify_exotic(
            e, writable_dirs=writable_dirs, allowed_paths=allowed_paths)
        if not razones:
            continue
        events.append(ThreatEvent(
            kind="win_exotic_persistence", severity=Severity(sev),
            message=("Persistencia exótica ({}): '{}' — {}".format(
                e.vector, e.name, "; ".join(razones))),
            tags={"persistence", "host", "windows", "exotic"},
            enrichment={"vector": e.vector, "name": e.name,
                        "command": e.command, "path": e.path,
                        "signer": e.signer, "sig_valid": e.sig_valid,
                        "sig_status": e.sig_status, "detail": e.detail,
                        "reasons": razones}))
    return events


# --------------------------------------------------------------------------
# I/O: leer WMI, COM (HKCU vs HKLM), IFEO y AppInit_DLLs. SOLO LECTURA.
# --------------------------------------------------------------------------

_PS_EXOTIC = r"""
$ErrorActionPreference='SilentlyContinue'
[Console]::OutputEncoding=[Text.Encoding]::UTF8
$out=@()

# 1. Suscripciones WMI: binding -> consumer. Solo consumers que ejecutan codigo.
$consumers=@{}
foreach($c in Get-CimInstance -Namespace root\subscription -ClassName __EventConsumer){
  $cls=$c.CimClass.CimClassName
  $cmd=''
  if($cls -eq 'CommandLineEventConsumer'){ $cmd=[string]$c.CommandLineTemplate; if($c.ExecutablePath){$cmd=([string]$c.ExecutablePath+' '+$cmd).Trim()} }
  elseif($cls -eq 'ActiveScriptEventConsumer'){ $cmd=[string]$c.ScriptText }
  $consumers[[string]$c.Name]=@{cls=$cls;cmd=$cmd}
}
foreach($b in Get-CimInstance -Namespace root\subscription -ClassName __FilterToConsumerBinding){
  $cn=''
  if($b.Consumer -match 'Name="([^"]+)"'){ $cn=$matches[1] }
  $info=$consumers[$cn]
  if($info -and ($info.cls -eq 'CommandLineEventConsumer' -or $info.cls -eq 'ActiveScriptEventConsumer')){
    $out+=[PSCustomObject]@{vector='WMI';name=$cn;command=[string]$info.cmd;detail=[string]$info.cls}
  }
}

# 2. COM hijacking: CLSID de HKCU que tambien existe en HKLM.
$base='Software\Classes\CLSID'
$hkcu=[Microsoft.Win32.Registry]::CurrentUser.OpenSubKey($base)
$hklm=[Microsoft.Win32.Registry]::LocalMachine.OpenSubKey($base)
if($hkcu -and $hklm){
  foreach($clsid in $hkcu.GetSubKeyNames()){
    $k=$hkcu.OpenSubKey($clsid)
    if(-not $k){ continue }
    foreach($srv in @('InprocServer32','LocalServer32','InprocServer','InprocHandler32')){
      $s=$k.OpenSubKey($srv)
      if($s){
        $val=[string]$s.GetValue('')
        $tapa=$hklm.OpenSubKey("$clsid\$srv")
        if($val -and $tapa){
          $out+=[PSCustomObject]@{vector='COM';name="$clsid\$srv";command=$val;detail='HKCU tapa HKLM'}
        }
      }
    }
  }
}

# 3. IFEO: valor Debugger bajo el nombre de un exe, y SilentProcessExit\MonitorProcess.
foreach($view in @('SOFTWARE','SOFTWARE\WOW6432Node')){
  $ifeo=[Microsoft.Win32.Registry]::LocalMachine.OpenSubKey("$view\Microsoft\Windows NT\CurrentVersion\Image File Execution Options")
  if($ifeo){
    foreach($exe in $ifeo.GetSubKeyNames()){
      $k=$ifeo.OpenSubKey($exe)
      if(-not $k){ continue }
      $dbg=[string]$k.GetValue('Debugger')
      if($dbg){ $out+=[PSCustomObject]@{vector='IFEO';name=$exe;command=$dbg;detail='Debugger'} }
    }
  }
  $spe=[Microsoft.Win32.Registry]::LocalMachine.OpenSubKey("$view\Microsoft\Windows NT\CurrentVersion\SilentProcessExit")
  if($spe){
    foreach($exe in $spe.GetSubKeyNames()){
      $k=$spe.OpenSubKey($exe)
      if(-not $k){ continue }
      $mp=[string]$k.GetValue('MonitorProcess')
      if($mp){ $out+=[PSCustomObject]@{vector='IFEO';name=$exe;command=$mp;detail='SilentProcessExit\MonitorProcess'} }
    }
  }
}

# 4. AppInit_DLLs: DLLs inyectadas en procesos de GUI (con y sin WOW64).
foreach($view in @('SOFTWARE','SOFTWARE\WOW6432Node')){
  $w=[Microsoft.Win32.Registry]::LocalMachine.OpenSubKey("$view\Microsoft\Windows NT\CurrentVersion\Windows")
  if($w){
    $dlls=[string]$w.GetValue('AppInit_DLLs')
    if($dlls -and $dlls.Trim()){
      $load=[int]($w.GetValue('LoadAppInit_DLLs',0))
      foreach($d in ($dlls -split '[,; ]+')){
        if($d.Trim()){ $out+=[PSCustomObject]@{vector='AppInit';name=$d.Trim();command=$d.Trim();detail=("LoadAppInit_DLLs="+$load)} }
      }
    }
  }
}

$out|ConvertTo-Json -Compress -Depth 3
"""


def enumerate_exotics(timeout: float = 120.0) -> list[ExoticEntry]:
    """Lee los cuatro vectores exóticos. Solo lectura. I/O."""
    try:
        res = subprocess.run(
            ["powershell", "-NoProfile", "-NonInteractive", "-Command",
             _PS_EXOTIC],
            capture_output=True, text=True, timeout=timeout,
            encoding="utf-8", errors="replace",
            creationflags=NO_WINDOW)
        data = json.loads((res.stdout or "").strip() or "[]")
    except (OSError, subprocess.TimeoutExpired, json.JSONDecodeError):
        return []
    if isinstance(data, dict):
        data = [data]
    entries: list[ExoticEntry] = []
    for row in data:
        if not isinstance(row, dict):
            continue
        vector = str(row.get("vector") or "")
        if vector not in VECTORES:
            continue
        command = str(row.get("command") or "")
        entries.append(ExoticEntry(
            vector=vector, name=str(row.get("name") or ""), command=command,
            path=parse_command(command) if command else "",
            detail=str(row.get("detail") or "")))
    return entries


def attach_signatures(entries: list[ExoticEntry],
                      timeout: float = 120.0) -> list[ExoticEntry]:
    """Añade la firma Authenticode del ejecutable/DLL de cada hallazgo.

    Reutiliza `hashwatch.signatures_detail`: un solo PowerShell para todas las
    rutas en vez de uno por entrada. Un script en memoria (WMI
    ActiveScriptEventConsumer) no tiene ruta, así que se queda sin firma.
    """
    from .hashwatch import signatures_detail
    rutas = sorted({e.path for e in entries if e.path})
    if not rutas:
        return list(entries)
    firmas = signatures_detail(rutas, timeout=timeout)
    out = []
    for e in entries:
        signer, valid, status = firmas.get(norm_path(e.path), ("", False, "")) \
            if e.path else ("", False, "")
        out.append(ExoticEntry(
            vector=e.vector, name=e.name, command=e.command, path=e.path,
            signer=signer, sig_valid=valid, sig_status=status, detail=e.detail))
    return out


def scan(entries: list[ExoticEntry] | None = None, *,
         writable_dirs: tuple[str, ...], allowed_paths: tuple[str, ...] = (),
         with_signatures: bool = True) -> list[ThreatEvent]:
    """Escaneo completo de persistencia exótica de Windows."""
    if entries is None:
        entries = enumerate_exotics()
    if with_signatures and os.name == "nt":
        entries = attach_signatures(entries)
    return classify_exotics(entries, writable_dirs=writable_dirs,
                            allowed_paths=allowed_paths)
