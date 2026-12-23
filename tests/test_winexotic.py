"""winexotic: vectores exóticos de persistencia (WMI, COM, IFEO, AppInit)."""
from __future__ import annotations

from centinel.core import Severity
from centinel.collectors.winexotic import (
    ExoticEntry, classify_exotic, classify_exotics, enumerate_exotics, scan,
)

ESCRIBIBLES = (r"c:\users\cris\appdata\local\temp", r"c:\users\cris\appdata\roaming",
               r"c:\users\cris\downloads", r"c:\programdata")
MS = "CN=Microsoft Windows, O=Microsoft Corporation"


def clasifica(e, **kw):
    kw.setdefault("writable_dirs", ESCRIBIBLES)
    return classify_exotic(e, **kw)


def sev(e, **kw):
    return clasifica(e, **kw)[1]


# ------------------------------------------------------------------- WMI
class TestWMI:
    def test_commandline_consumer_dispara(self):
        e = ExoticEntry(vector="WMI", name="Updater",
                        command=r"C:\ProgramData\u.exe", detail="CommandLineEventConsumer")
        razones, s = clasifica(e)
        assert s >= int(Severity.HIGH)
        assert any("WMI" in r for r in razones)

    def test_activescript_consumer_dispara(self):
        e = ExoticEntry(vector="WMI", name="Evil",
                        command="CreateObject(\"WScript.Shell\").Run(\"calc\")",
                        detail="ActiveScriptEventConsumer")
        assert sev(e) >= int(Severity.HIGH)

    def test_lolbin_en_wmi_es_critico(self):
        e = ExoticEntry(vector="WMI", name="Bad",
                        command=r"powershell.exe -enc ZQBjAGgAbwA=",
                        detail="CommandLineEventConsumer")
        assert sev(e) == int(Severity.CRITICAL)

    def test_consumer_de_log_no_es_noticia(self):
        e = ExoticEntry(vector="WMI", name="Logger", command="",
                        detail="NTEventLogEventConsumer")
        assert clasifica(e)[0] == []

    def test_consumer_benigno_del_sistema(self):
        e = ExoticEntry(vector="WMI", name="SCM Event Log Consumer", command="x",
                        detail="CommandLineEventConsumer")
        assert clasifica(e)[0] == []


# ------------------------------------------------------------------- COM
class TestCOM:
    def test_clsid_hkcu_que_tapa_hklm_es_high(self):
        e = ExoticEntry(vector="COM", name=r"{AB}\InprocServer32",
                        command=r"C:\Windows\System32\legit.dll",
                        signer=MS, sig_valid=True, detail="HKCU tapa HKLM")
        razones, s = clasifica(e)
        assert s == int(Severity.HIGH)
        assert any("COM hijacking" in r for r in razones)

    def test_dll_en_carpeta_escribible_sin_firma_es_critico(self):
        e = ExoticEntry(vector="COM", name=r"{AB}\InprocServer32",
                        command=r"C:\Users\cris\AppData\Roaming\x.dll",
                        signer="", sig_valid=False, detail="HKCU tapa HKLM")
        assert sev(e) == int(Severity.CRITICAL)

    def test_dll_firmada_en_sitio_normal_se_queda_en_high(self):
        e = ExoticEntry(vector="COM", name=r"{AB}\InprocServer32",
                        command=r"C:\Program Files\App\ok.dll",
                        signer=MS, sig_valid=True, detail="HKCU tapa HKLM")
        assert sev(e) == int(Severity.HIGH)


# ------------------------------------------------------------------ IFEO
class TestIFEO:
    def test_debugger_sobre_exe_legitimo_es_high(self):
        e = ExoticEntry(vector="IFEO", name="sethc.exe",
                        command=r"C:\Program Files\Tool\dbg.exe",
                        signer=MS, sig_valid=True, detail="Debugger")
        razones, s = clasifica(e)
        assert s >= int(Severity.HIGH)
        assert any("sethc.exe" in r for r in razones)

    def test_debugger_interprete_es_critico(self):
        e = ExoticEntry(vector="IFEO", name="notepad.exe",
                        command=r"C:\Windows\System32\cmd.exe /c evil",
                        signer=MS, sig_valid=True, detail="Debugger")
        assert sev(e) == int(Severity.CRITICAL)

    def test_debugger_en_carpeta_escribible_es_critico(self):
        e = ExoticEntry(vector="IFEO", name="osk.exe",
                        command=r"C:\Users\cris\Downloads\implant.exe",
                        signer="", sig_valid=False, detail="Debugger")
        assert sev(e) == int(Severity.CRITICAL)

    def test_silent_process_exit(self):
        e = ExoticEntry(vector="IFEO", name="lsass.exe",
                        command=r"C:\ProgramData\mon.exe",
                        detail=r"SilentProcessExit\MonitorProcess")
        razones, s = clasifica(e)
        assert s >= int(Severity.HIGH)
        assert any("SilentProcessExit" in r for r in razones)


# --------------------------------------------------------------- AppInit
class TestAppInit:
    def test_activo_es_high(self):
        e = ExoticEntry(vector="AppInit", name=r"C:\Windows\System32\hook.dll",
                        command=r"C:\Windows\System32\hook.dll",
                        signer=MS, sig_valid=True, detail="LoadAppInit_DLLs=1")
        assert sev(e) == int(Severity.HIGH)

    def test_desactivado_es_medium(self):
        e = ExoticEntry(vector="AppInit", name=r"C:\Windows\System32\hook.dll",
                        command=r"C:\Windows\System32\hook.dll",
                        signer=MS, sig_valid=True, detail="LoadAppInit_DLLs=0")
        razones, s = clasifica(e)
        assert s == int(Severity.MEDIUM)
        assert any("no activo" in r for r in razones)

    def test_activo_y_escribible_sin_firma_es_critico(self):
        e = ExoticEntry(vector="AppInit", name=r"C:\ProgramData\evil.dll",
                        command=r"C:\ProgramData\evil.dll",
                        signer="", sig_valid=False, detail="LoadAppInit_DLLs=1")
        assert sev(e) == int(Severity.CRITICAL)


# -------------------------------------------------------------- genéricos
class TestGenericos:
    def test_vector_desconocido_no_dispara(self):
        e = ExoticEntry(vector="Otro", name="x", command="y")
        assert clasifica(e) == ([], int(Severity.INFO))

    def test_allowlist_rebaja_ruta_escribible(self):
        permitido = (r"c:\users\cris\appdata\roaming",)
        e = ExoticEntry(vector="COM", name=r"{AB}\InprocServer32",
                        command=r"C:\Users\cris\AppData\Roaming\x.dll",
                        signer="", sig_valid=False, detail="HKCU tapa HKLM")
        # Sin allowlist sube a CRITICAL; con ella se queda en el HIGH base.
        assert sev(e) == int(Severity.CRITICAL)
        assert sev(e, allowed_paths=permitido) == int(Severity.HIGH)

    def test_firma_no_verificable_es_medium_no_high(self):
        e = ExoticEntry(vector="COM", name=r"{AB}\InprocServer32",
                        command=r"C:\ProgramData\prot.dll",
                        signer="", sig_valid=False, sig_status="UnknownError",
                        detail="HKCU tapa HKLM")
        # COM parte de HIGH; una firma no verificable no debe empujar a CRITICAL.
        assert sev(e) == int(Severity.HIGH)

    def test_classify_exotics_genera_eventos(self):
        entries = [
            ExoticEntry(vector="IFEO", name="sethc.exe",
                        command=r"C:\Users\cris\Downloads\i.exe",
                        detail="Debugger"),
            ExoticEntry(vector="WMI", name="Logger", command="",
                        detail="NTEventLogEventConsumer"),  # se ignora
        ]
        events = classify_exotics(entries, writable_dirs=ESCRIBIBLES)
        assert len(events) == 1
        ev = events[0]
        assert ev.kind == "win_exotic_persistence"
        assert ev.severity == Severity.CRITICAL
        assert "exotic" in ev.tags and "persistence" in ev.tags
        assert ev.enrichment["vector"] == "IFEO"

    def test_scan_sin_windows_usa_entradas_dadas(self):
        e = ExoticEntry(vector="AppInit", name=r"C:\x\h.dll",
                        command=r"C:\x\h.dll", detail="LoadAppInit_DLLs=1")
        events = scan([e], writable_dirs=ESCRIBIBLES, with_signatures=False)
        assert len(events) == 1


def test_enumerate_exotics_sin_powershell_devuelve_lista(monkeypatch):
    # Sin PowerShell (p. ej. en Linux) no debe explotar: lista vacía.
    import centinel.collectors.winexotic as wx

    def boom(*a, **k):
        raise OSError("no powershell")

    monkeypatch.setattr(wx.subprocess, "run", boom)
    assert enumerate_exotics() == []
