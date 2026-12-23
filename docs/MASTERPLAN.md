# CENTINEL — Pulido profesional + estrategia frente a la IA

Estado: app de escritorio tkinter (0 deps) + `procwatch` (detección de suplantación de procesos de Windows) + resumen de RAM. Este doc es la fuente de verdad de hacia dónde llevarlo.

---

## 1. Pulido / profesionalización (por impacto, no por dificultad)

### Detección — subir la calidad de veredicto (lo que más vale)
1. ✅ **Verificación de firma Authenticode.** [HECHO] `procwatch` firma los candidatos vía `Get-AuthenticodeSignature`; binario del sistema sin firma válida de Microsoft = CRITICAL.
2. ✅ **Linaje de proceso (parent PID).** [HECHO 2026-08-15] Mapa `PARENT_LINEAGE`: `svchost`⟵`services`, `lsass`/`services`⟵`wininit`, `fontdrvhost`⟵`wininit`/`winlogon`. Padre conocido distinto = CRITICAL. Se omiten smss/csrss/winlogon (su padre smss ya salió → padre vacío, evita falsos positivos).
3. ✅ **Ruta canónica esperada.** [HECHO 2026-08-15] `_in_canonical_dir`: binario del sistema MS-firmado pero fuera de `System32`/`SysWOW64` (o `explorer` fuera de la raíz) = HIGH. Allowlist `_CANONICAL_CHECKED` excluye hosts UWP en SystemApps.
4. ✅ **Hash + allowlist con baseline.** [HECHO 2026-10-08] `hashwatch`: SHA-256 de los binarios de sistema que `procwatch` vigila + `explorer.exe`, con la línea base firmada en `BaselineStore`. La regla que lo hace usable es cruzar hash **y** firma: cambió y sigue MS-firmado válido = LOW «probable actualización»; cambió y la firma ya no vale = CRITICAL (reemplazo en disco). También avisa de binarios nuevos sin firma de confianza (MEDIUM) y de los que desaparecen (MEDIUM). Primera pasada = fija base sin alertar. Desactivado por defecto (`watch_hashes`), porque hashear cuesta. 48 tests.
5. ✅ **Persistencia (Windows).** [HECHO 2026-10-08] `winpersist`: lectura (nunca escritura) de `Run`/`RunOnce` de HKLM y HKCU, carpetas Startup, los 300+ servicios y las tareas programadas. Lo que delata no es estar ahí, sino **dónde vive el binario** y **cómo se invoca**: patrones *fuertes* de living-off-the-land (`-enc`, `iex`, `certutil -urlcache`, `mshta http…`, squiblydoo, pipe a intérprete) deciden solos = CRITICAL; los *débiles* (ventana oculta, `-nop`) solo acompañan, y en tareas programadas ni cuentan porque ahí es lo normal. Distingue «no firmado» de «no se pudo verificar» y no exige firma a un `.lnk` o un `.cmd`, que no se pueden firmar. Medido en esta máquina: de 13 avisos ruidosos a 3 reales. 94 tests.
   **Límite conocido:** no cubre los vectores exóticos (suscripciones WMI, COM hijacking, IFEO, AppInit_DLLs); están documentados, no silenciados.
4b. ✅ **Inyección de DLL / side-loading (Windows).** [HECHO 2026-09-01] `injectwatch` (compañero Windows de `hijackwatch`): mira las DLLs cargadas por cada proceso accesible. Dos huellas "invisibles" (no dejan .exe sospechoso): (a) DLL de sistema (`ntdll`, `version`, `kernel32`…) cargada FUERA de System32/SysWOW64/WinSxS = search-order hijacking (T1574.001/002) → CRITICAL; (b) DLL sin firma de confianza desde carpeta escribible = reflective/inyección desde disco → HIGH, y CRITICAL si el anfitrión está firmado por editor de confianza. Clasificador puro `classify_modules` + I/O PowerShell (`enumerate_module_candidates`, firma solo candidatos). Integrado en la ventana `desktop.py`. Respeta `CENTINEL_PROCWATCH_ALLOW`. 8 tests. **Límite honesto:** los procesos protegidos (lsass, PPL) no exponen su lista de módulos sin driver de kernel; ese flanco lo cubre procwatch por padre anómalo.

14. ✅ **Living-off-the-land en procesos vivos.** [HECHO 2026-12-22] Los patrones de línea de comando se extrajeron a `centinel/collectors/lotl.py` (módulo puro compartido) y `procwatch` los aplica a los procesos **en ejecución** vía `classify_live_command`, recalibrado: en un residente los patrones *débiles* solos son ruido y no disparan; solo un patrón fuerte decide (CRITICAL si el binario es un intérprete abusado, HIGH si no). `winpersist` reusa exactamente la misma lista. Tests en `test_lotl.py` y `test_procwatch.py`. — `winpersist` ya tiene los patrones de línea de comando (`-enc`, `iex`, `certutil -urlcache`, `mshta http…`, squiblydoo, pipe a intérprete) pero solo los aplica a **arranques**. Aplicarlos a los procesos **en ejecución** pilla el ataque mientras corre, no al día siguiente, y es casi todo reuso: el clasificador puro ya está probado, solo cambia de dónde vienen las líneas de comando. Cuidado de diseño: en arranques los patrones *débiles* (ventana oculta, `-nop`) no deciden solos y en tareas programadas ni cuentan; en procesos vivos hay que recalibrar el umbral o el ruido se come el veredicto. Sin ojos humanos: 100% testeable.
15. ✅ **Vectores exóticos de persistencia.** [HECHO 2026-12-22] `winexotic`: cierra el *límite conocido* de #5. Lectura (nunca escritura) de suscripciones **WMI** (`__FilterToConsumerBinding` → `CommandLineEventConsumer`/`ActiveScriptEventConsumer`, T1546.003), **COM hijacking** (CLSID de HKCU que tapa al de HKLM, T1546.015), **IFEO** (`Image File Execution Options\…\Debugger` y `SilentProcessExit\MonitorProcess`, T1546.012) y **AppInit_DLLs** (T1546.010). A diferencia de `Run`/`Startup`, aquí apenas hay inquilinos legítimos, así que **existir** ya pesa: umbral base HIGH (AppInit desactivado = MEDIUM) y encima lo de siempre —intérprete con banderas de ataque = CRITICAL, DLL/exe en carpeta escribible sin firma de confianza = CRITICAL—, reutilizando el clasificador puro de `winpersist`. Ignora los consumers que no ejecutan código (`NTEventLogEventConsumer`) y los bindings de serie de Windows. Clasificador puro `classify_exotic`/`classify_exotics` + I/O PowerShell (`enumerate_exotics`, `attach_signatures`) separados; `0.0.0` dependencias nuevas. Bajo el flag `watch_exotic_persistence`. 22 tests.

### Producto — que se sienta terminado
6. **Icono en bandeja + escaneo en segundo plano** con notificación toast si aparece algo CRITICAL (en vez de tener la ventana abierta). Se puede hacer sin romper el 0-deps con `ctypes` (`Shell_NotifyIconW` + ventana oculta para el mensaje del icono); `pystray`/`win10toast` serían una dependencia y están descartados. El config ya trae `auto_seconds` y la ventana ya reescanea sola. **Bloqueo real:** un icono y una notificación no se pueden verificar con tests — necesita que un humano mire la pantalla.
7. ✅ **Exportar informe.** [HECHO 2026-10-08] `storage/export`: JSON (fiel, no pierde nada), CSV y HTML autocontenido con tema claro/oscuro, nombre con fecha (`centinel-2026-10-08_223319.html`). Dos cuidados que un informe de seguridad necesita porque su contenido lo escribe en parte el atacante: todo valor pasa por `html.escape` (un proceso llamado `<img onerror=…>` convertiría el informe en el segundo vector del ataque) y los campos que empiezan por `=`/`+`/`-`/`@` se neutralizan contra *CSV injection* en Excel. 46 tests.
8. ✅ **Historial / diff entre escaneos.** [HECHO 2026-10-08] `snapshots`: cada escaneo deja un retrato y se compara con el anterior → nuevos / agravados / resueltos / sin cambio, con la frase de cabecera («Desde el escaneo anterior: 1 nuevo [CRITICAL]»). El historial es **JSONL firmado con HMAC**: si fuera editable, un atacante podría colar su implante en el retrato de ayer para que hoy saliera como «ya conocido» y se perdiera entre el ruido. La identidad de un hallazgo es `tipo|nombre|ruta`, **nunca el PID**, que cambia en cada reinicio y haría que todo pareciese nuevo siempre. 48 tests.
9. **Empaquetado**: `.exe` con PyInstaller (que arranque sin Python instalado) y, a futuro, firma de código propia para no auto-alertar.
10. ✅ **Config.** [HECHO 2026-10-08] `centinel.toml` opcional (`tomllib`, 0 deps) con umbral de severidad, allowlist, qué capas activar, retención del historial, formato de informe e intervalo de auto-escaneo. Se busca en la ruta pedida, `CENTINEL_CONFIG`, el directorio actual y `%APPDATA%`/XDG. **La configuración nunca tumba el programa**: un TOML roto o un valor imposible deja los valores por defecto y una lista de avisos — un IDS que no arranca por una coma de más es un IDS que no te protege. `CENTINEL_PROCWATCH_ALLOW` se suma, no se pierde. `--write-config` deja un ejemplo comentado. 44 tests.

### Ingeniería
11. ✅ **CI** (GitHub Actions): tests en Python 3.10–3.13 + `compileall` + pasada con todos los extras.
12. **Cobertura de tests** para las nuevas reglas (firma/linaje/ruta) manteniendo el patrón clasificador-puro / I-O-separado.
13. ✅ **Logging estructurado.** [HECHO 2026-10-08] `storage/audit`: bitácora JSONL append-only (`%LOCALAPPDATA%\CENTINEL\audit.jsonl`) con una línea por hallazgo y una por escaneo, rotación por tamaño y degradado silencioso si no se puede escribir. Honestidad de capas: esto es trazabilidad legible con `grep`/jq, **no** integridad verificable — para eso están la cadena HMAC del event store y el historial firmado. 29 tests.

---

## 2. La IA como amenaza — y a nuestro favor

### Contra qué defiende CENTINEL en la era IA
- **Malware polimórfico generado por IA**: cambia de hash en cada build → las firmas hash tradicionales fallan. Nuestra ventaja: detectamos **comportamiento y contexto** (nombre que suplanta + sin firma + padre raro + ruta anómala), no un hash concreto. Ese enfoque envejece bien frente a IA.
- **Malware que se hace pasar por procesos del sistema** para esconderse a la vista: es exactamente el núcleo de `procwatch`. La firma + linaje + ruta lo hacen robusto aunque el binario esté generado por un LLM.
- **Living-off-the-land**: binarios legítimos (powershell, mshta, rundll32) usados con intención maliciosa. Futuro: reglas sobre líneas de comando sospechosas.

### La IA a nuestro favor (clave: **local y opcional**, fiel al 0-deps / privacidad)
1. ✅ **Explicador de hallazgos con LLM local (Ollama).** [HECHO] `centinel/ai/`
   traduce un `ThreatEvent` (o un lote) a lenguaje claro: "este proceso dice ser
   svchost pero corre desde tu carpeta de Descargas y no está firmado — típico
   de un troyano". Todo offline (solo loopback, `urllib` de la estándar, 0 deps),
   sin mandar tus procesos a ninguna nube. Lógica pura (`build_prompt`,
   `template_summary`, `parse_response`) separada de la capa de red
   (`OllamaExplainer`); contenido hostil saneado y envuelto en un bloque de DATOS
   que el modelo no debe obedecer; degrada a un resumen-plantilla local si no hay
   Ollama. Se expone con `centinel --explain` (apagado por defecto). Modelo/URL
   configurables en `[ia]` de `centinel.toml`. 23 tests.
2. **Triaje / reducción de falsos positivos.** El LLM prioriza y agrupa: "3 de estas 5 alertas son la misma app portable legítima; céntrate en la primera". Reusa `centinel/ai/` y `build_batch_prompt`, que ya existe. Diseño obligado: el **agrupado** debe decidirlo código puro (misma ruta/hash/clave natural), no el modelo; el LLM solo redacta el titular. Si el agrupado lo decide el modelo, una alucinación esconde una alerta real — y esconder alertas es el peor fallo posible en un IDS.
3. **Consulta en lenguaje natural** sobre los eventos: "¿qué proceso nuevo apareció y toca la red?" en vez de leer tablas. Riesgo a cerrar antes de escribir una línea: **nunca** dejar que el modelo genere SQL contra el store. Traducir a un conjunto cerrado de filtros ya existentes (`recent()`, severidad, tipo, rango de fechas) y validar en código; el store es la única copia firmada de la evidencia.
4. **Sugerencia de reglas.** A partir de un binario sospechoso, el LLM propone una regla YARA-like o un patrón de línea de comando que luego un humano revisa antes de activar (nunca auto-aplicar).

### Principio rector
La IA **asiste y explica**, nunca **decide sola** ni **auto-actúa**. Todo lo que la IA sugiere (reglas, veredictos) pasa por revisión. Y siempre local: la privacidad del usuario es parte del producto, no un extra.

---

## Orden recomendado
Firma Authenticode (#1) → linaje (#2) → ruta canónica (#3) → historial/diff (#8) → explicador LLM local opcional (IA #1). Cada uno es un incremento con tests y sin romper la filosofía 0-deps.

---

## Estado a 2026-12-05

**Hecho:** #1, #2, #3, #4, #4b, #5, #7, #8, #10, #11, #12, #13, **IA #1** y el
**puente RECON → event store** (pendiente 3 de `RECON.md`). Suite: **753 tests**
+ 1 skip, ~7 s, sin tocar el sistema ni la red. `main` al día: los dos trabajos
de la tanda de nube están mergeados (`45c8f72`, `0b8f06e`) con sus hallazgos de
ultra-review corregidos.

**Pendiente, por orden de valor.** El criterio del orden es doble: cuánto sube la
**detección** y si se puede **verificar con tests** — lo que exige un humano
mirando la pantalla va al final, no porque valga menos sino porque se bloquea.

| # | Qué | Por qué está ahí | Verificable solo con tests |
|---|-----|------------------|---------------------------|
| **14** | LOTL en procesos vivos | Máxima detección por esfuerzo: el clasificador ya existe y probado, solo cambia la fuente de las líneas de comando. Pilla el ataque mientras corre. | ✅ |
| **15** | Vectores exóticos de persistencia (WMI, COM, IFEO, AppInit_DLLs) | Cierra el único límite que #5 admite por escrito. Es donde se esconde el malware que ya sabe que miras `Run`. | ✅ |
| **IA #2** | Triaje / agrupado de falsos positivos | Hace usable el volumen de alertas. Reusa `ai/` recién mergeado. Ojo: agrupa el **código**, redacta el modelo. | ✅ |
| **IA #3** | Consulta en lenguaje natural del store | Valor de producto. Nunca SQL generado por el modelo: traducir a filtros cerrados. | ✅ |
| **IA #4** | Sugerencia de reglas (YARA-like / patrón de comando) | Solo tiene sentido después de #14: las reglas que sugiera deben poder aplicarse a algo. Nunca auto-aplicar. | ✅ |
| **RECON 1** | Wordlists SecLists (empaquetar/autodetectar) | Desbloquea el ffuf de verdad; hoy depende de lo que haya en el host. | parcial |
| **RECON 2** | Exponer en el TUI el diff entre sesiones y el prompt de `.pcap` | La lógica pura ya está (`diff.diff_findings`, `capture(pcap=…)`); falta el menú. | ❌ (TUI) |
| **#6** | Bandeja + escaneo de fondo + toast | Es lo que haría que se sienta terminado, pero un icono no se testea. `ctypes`/`Shell_NotifyIconW` para no romper el 0-deps. | ❌ (ojos) |
| **#9** | Empaquetado `.exe` (PyInstaller) | Para que corra sin Python instalado. PyInstaller es dependencia **de build**, no de runtime: no rompe el 0-deps del producto. A futuro, firma de código propia para no auto-alertar. | ❌ (manual) |

**Deuda honesta, no silenciada:** los procesos protegidos (lsass, PPL) no
exponen sus módulos sin driver de kernel (`injectwatch`); ese flanco lo cubre
`procwatch` por padre anómalo y así seguirá. Y el host Windows del usuario no
tiene nmap/ffuf/tcpdump: las corridas reales de RECON degradan ahí, hay que
probarlas en Kali/Linux.
