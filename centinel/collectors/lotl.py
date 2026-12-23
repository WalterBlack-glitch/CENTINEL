"""lotl — patrones *living-off-the-land* de línea de comando (puro, sin SO).

El atacante moderno rara vez trae su propio binario: abusa de intérpretes que
Windows ya firma (`powershell`, `mshta`, `rundll32`, `certutil`, `regsvr32`…)
para que solo la **línea de comando** lo delate. Esos patrones nacieron en
`winpersist`, que los aplica a los **arranques**. Pero el mismo clasificador
sirve para pillar el ataque **mientras corre** (`procwatch`): es el mismo texto,
solo cambia de dónde viene. Para que ambos reusen EXACTAMENTE la misma lista —y
no se desincronicen— los patrones viven aquí, en un módulo puro que ni importa
colectores ni toca el SO.

Dos severidades de patrón:

  - **FUERTES**: sin uso legítimo conocido en un arranque ni en un proceso
    residente (base64 codificado, `iex`, descargas, squiblydoo…). Por sí solos
    bastan para un veredicto grave.
  - **DÉBILES**: frecuentes en software legítimo (ventana oculta, `-nop`). Solo
    acompañan a un veredicto; nunca lo deciden.

La diferencia entre arranque y proceso vivo es el **umbral**, no los patrones:
  - en arranques, un débil suelto da como mucho algo «que mirar» (ver
    `winpersist.classify_autorun`);
  - en procesos vivos, un débil suelto es RUIDO puro —medio Windows corre con
    la ventana oculta y sin perfil— así que `classify_live_command` lo descarta
    por completo y solo alerta cuando hay un patrón fuerte. Si no se recalibra
    así, el ruido se come el veredicto (aviso de diseño del ROADMAP #14).
"""
from __future__ import annotations

import os
import re

from ..core import Severity

# Intérpretes que el atacante abusa porque ya vienen firmados por Microsoft.
_INTERPRETES = frozenset({
    "powershell.exe", "pwsh.exe", "cmd.exe", "wscript.exe", "cscript.exe",
    "mshta.exe", "rundll32.exe", "regsvr32.exe", "certutil.exe", "bitsadmin.exe",
    "msiexec.exe", "installutil.exe", "regasm.exe", "regsvcs.exe", "curl.exe",
    "msbuild.exe", "forfiles.exe", "pcalua.exe", "conhost.exe",
})

# Patrones FUERTES: por sí solos bastan para un veredicto grave, porque no
# tienen uso legítimo conocido ni en un arranque automático ni en un residente.
_FUERTES = (
    (re.compile(r"\s-enc(?:odedcommand)?\b", re.I), "comando PowerShell codificado en base64"),
    (re.compile(r"\s-e\s+[A-Za-z0-9+/=]{40,}"), "carga base64 larga en la línea de comando"),
    (re.compile(r"\b(?:iex|invoke-expression)\b", re.I), "Invoke-Expression (ejecuta texto como código)"),
    (re.compile(r"\b(?:downloadstring|downloadfile|invoke-webrequest|iwr|wget)\b", re.I), "descarga desde la línea de comando"),
    (re.compile(r"\bfrombase64string\b", re.I), "decodifica base64 en memoria"),
    (re.compile(r"\bcertutil\b.*\s-(?:decode|urlcache)\b", re.I), "certutil usado para descargar o decodificar"),
    (re.compile(r"\bbitsadmin\b.*\s/transfer\b", re.I), "bitsadmin usado para descargar"),
    (re.compile(r"\bmshta\b.*(?:https?:|javascript:|vbscript:)", re.I), "mshta ejecutando script remoto"),
    (re.compile(r"\brundll32\b.*(?:javascript:|url\.dll|\.dll\s*,\s*#\d+)", re.I), "rundll32 con invocación anómala"),
    (re.compile(r"\bregsvr32\b.*\s/i:\s*https?:", re.I), "regsvr32 con scriptlet remoto (squiblydoo)"),
    (re.compile(r"\|\s*(?:iex|invoke-expression|cmd|powershell)\b", re.I), "salida canalizada a un intérprete"),
)

# Patrones DÉBILES: frecuentes en software legítimo (y en las propias tareas de
# Windows, que no tienen ventana que mostrar). Acompañan a un veredicto, nunca
# lo deciden solos: tratarlos como graves llena la pantalla de ruido y enseña
# al usuario a ignorar las alertas, que es el peor resultado posible.
_DEBILES = (
    (re.compile(r"\s-(?:w|windowstyle)\s+hidden\b", re.I), "ventana oculta"),
    (re.compile(r"\s-nop(?:rofile)?\b.*\s-(?:c|command)\b", re.I), "PowerShell sin perfil ejecutando comando"),
    (re.compile(r"-executionpolicy\s+bypass", re.I), "política de ejecución anulada"),
)

# Las tareas programadas corren sin escritorio: la ventana oculta es lo normal.
_DEBIL_ESPERADO = {"Tarea programada": {"ventana oculta"}}


def command_flags(command: str, location: str = "") -> tuple[list[str], list[str]]:
    """(motivos fuertes, motivos débiles) de una línea de comando. Puro.

    Los débiles que son normales en esa ubicación se descartan: una tarea
    programada con la ventana oculta no es noticia.
    """
    cmd = command or ""
    fuertes = [m for p, m in _FUERTES if p.search(cmd)]
    esperados = _DEBIL_ESPERADO.get(location, frozenset())
    debiles = [m for p, m in _DEBILES if p.search(cmd) and m not in esperados]
    return fuertes, debiles


def _exe_name(command: str) -> str:
    """Nombre del ejecutable (en minúsculas) al frente de una línea de comando.

    Para procesos vivos el colector ya suele traer el `name` real del proceso;
    esto es el respaldo cuando solo se tiene la línea de comando cruda.
    """
    cmd = (command or "").strip()
    if not cmd:
        return ""
    cmd = os.path.expandvars(cmd)
    if cmd[:1] in ('"', "'"):
        fin = cmd.find(cmd[0], 1)
        head = cmd[1:fin] if fin > 0 else cmd[1:]
    else:
        head = re.split(r"\s+(?=[-/])", cmd, maxsplit=1)[0].split()[0] \
            if cmd.split() else ""
    # basename a mano: son rutas de Windows (`\`), y `os.path.basename` no parte
    # por `\` cuando el clasificador corre en Linux (donde se prueba).
    return re.split(r"[\\/]", head)[-1].strip().lower()


def classify_live_command(command: str, name: str = "") -> tuple[list[str], int]:
    """Clasifica la línea de comando de un proceso **en ejecución**. Puro.

    Devuelve (motivos, severidad_int). Recalibrado frente a los arranques: en un
    proceso residente los patrones DÉBILES solos son ruido (media máquina corre
    con la ventana oculta), así que solo un patrón FUERTE dispara el veredicto;
    los débiles únicamente acompañan cuando ya hay algo fuerte detrás.

      - fuerte presente → CRITICAL si el binario es un intérprete que el
        atacante abusa (`powershell`, `mshta`, `rundll32`…), si no HIGH;
      - solo débiles → nada (INFO), a propósito;
      - nada → nada.
    """
    fuertes, debiles = command_flags(command)
    if not fuertes:
        return [], int(Severity.INFO)
    base = (name or "").lower() or _exe_name(command)
    razones = list(fuertes) + list(debiles)
    sev = int(Severity.CRITICAL) if base in _INTERPRETES else int(Severity.HIGH)
    return razones, sev
