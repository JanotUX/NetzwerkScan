from netzwerkscan.core import subnets


def test_cidr_ip_und_bereich():
    erg = subnets.eingabe_pruefen("10.0.0.0/21, 10.1.0.5\n10.2.0.10-10.2.0.20")
    assert erg.ok
    assert [z.art for z in erg.ziele] == ["netz", "ip", "bereich"]
    assert erg.anzahl_adressen == 2048 + 1 + 11


def test_kommentare_und_leerzeichen_im_bereich():
    erg = subnets.eingabe_pruefen("# Büro\n10.0.0.1 - 10.0.0.4  # Drucker")
    assert erg.ok
    assert erg.ziele[0].anzahl == 4


def test_fehlerhafte_eingaben():
    erg = subnets.eingabe_pruefen("10.0.0.0/33\nabc\n10.0.0.9-10.0.0.1\n10.0.0.1-2-3")
    assert not erg.ok
    assert len(erg.fehler) == 4


def test_nicht_normalisiertes_netz_warnt():
    erg = subnets.eingabe_pruefen("10.0.3.7/21")
    assert erg.ziele[0].nmap_ziel == "10.0.0.0/21"
    assert any("10.0.0.0/21" in w for w in erg.warnungen)


def test_doppelt_und_ueberlappend():
    erg = subnets.eingabe_pruefen("10.0.0.0/21\n10.0.0.0/21\n10.0.4.0/24")
    assert len(erg.ziele) == 2
    assert any("doppelt" in w for w in erg.warnungen)
    assert any("überschneiden" in w for w in erg.warnungen)


def test_grosses_netz_warnt():
    erg = subnets.eingabe_pruefen("10.0.0.0/8")
    assert any("sehr lange" in w for w in erg.warnungen)


def test_nmap_argumente_mit_ausnahmen():
    ziele, ausnahmen = subnets.nmap_argumente("10.0.0.0/24", "10.0.0.1\n10.0.0.8-10.0.0.15")
    assert ziele == ["10.0.0.0/24"]
    assert ausnahmen == ["10.0.0.1", "10.0.0.8/29"]


def test_keine_optionen_einschleusbar():
    # Eingaben dürfen niemals als nmap-Option durchgereicht werden.
    erg = subnets.eingabe_pruefen("--script=evil 10.0.0.1 -oN x")
    assert not erg.ok
