# PyInstaller-Bauanleitung für die einzelne NetzwerkScan.exe
# Aufruf (unter Windows): pyinstaller NetzwerkScan.spec
from PyInstaller.utils.hooks import collect_submodules

block_cipher = None

a = Analysis(
    ["start.py"],
    pathex=[],
    datas=[("netzwerkscan/ui", "netzwerkscan/ui")],
    # scapy lädt seine Protokoll-Module dynamisch, daher explizit einsammeln
    hiddenimports=collect_submodules("scapy.layers") + ["scapy.all"],
    excludes=["tkinter", "matplotlib", "numpy", "IPython"],
    noarchive=False,
)
pyz = PYZ(a.pure, a.zipped_data, cipher=block_cipher)

exe = EXE(
    pyz,
    a.scripts,
    a.binaries,
    a.datas,
    [],
    name="NetzwerkScan",
    icon="assets/netzwerkscan.ico",
    console=False,      # kein schwarzes Konsolenfenster
    uac_admin=True,     # Admin-Rechte anfordern (nötig für OS-Erkennung, MAC-Adressen und Live-Mithören)
    upx=False,          # UPX-gepackte Dateien lösen häufiger Fehlalarme bei Virenscannern aus
    version=None,
)
