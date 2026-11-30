# -*- mode: python ; coding: utf-8 -*-


a = Analysis(
    ['main.py'],
    pathex=[],
    binaries=[],
    datas=[('cyberhunt_logo.png', '.')],
    hiddenimports=['toolkit', 'pcap_analyzer', 'http_tools', 'http_proxy', 'live_capture', 'neon_theme', 'advanced_tabs', 'help_center', 'more_tabs', 'icons_rc', 'crypto_lab', 'mcp_bridge', 'cryptography', 'cryptography.hazmat.backends.openssl', 'dpkt', 'dpkt.pcap', 'dpkt.pcapng', 'bs4', 'requests', 'urllib3'],
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=[],
    noarchive=False,
    optimize=0,
)
pyz = PYZ(a.pure)

exe = EXE(
    pyz,
    a.scripts,
    a.binaries,
    a.datas,
    [],
    name='CyberHunt_v5_Upgrade',
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=True,
    upx_exclude=[],
    runtime_tmpdir=None,
    console=False,
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
    icon=['cyberhunt.ico'],
)
