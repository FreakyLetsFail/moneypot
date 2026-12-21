# Automatische Laufzeitupdates

Die automatische Installation ist pro Host optional. Nur für dedizierte Linux-VMs mit systemd und lokalem Docker-Standardsocket. Der Hive nimmt keine Fernsteuerung der Sensoren vor. Auf jedem Rechner entscheidet der lokale Betreiber, ob er diesem Release-Kanal vertraut. Die Anwendung bleibt ein Pilot.

## Aktivieren

1. Einen geprüften Checkout verwenden. Den Hive bzw. Sensor zuerst mit der aktuellen Installation starten. Vorhandene Installationen einmal manuell auf die Version mit lokal gebauten Ködern und Forwarder-Healthcheck bringen. Eine separate, verschlüsselte Sicherung erstellen. An einem Testsensor beginnen.
2. Python ab 3.10, curl, Docker Engine ab 28, Compose v2 oder höher, systemd und eine aktuelle GitHub CLI mit `gh attestation verify` installieren. Die Dienste laufen als root mit Zugriff auf Docker. Die Projektdateien vor Änderungen durch andere Benutzer schützen.
3. Im selben Verzeichnis mit denselben lokalen Compose-Einstellungen wie bei der Installation **genau einen** der beiden Befehle je Rolle ausführen.

```bash
# Auf der Sensor-VM
sudo ./install-updates.sh sensor

# Auf dem Hive
sudo ./install-updates.sh hive
```

Der Installer speichert die aufgelöste lokale Compose-Konfiguration unter `/var/lib/moneypot-updates/ROLLE/` mit Zugriff nur für root. Sie kann sensible Werte enthalten. Die Einbindung der Secret-Dateien bleibt erhalten. Bei einem Wechsel lokaler Einstellungen, der Compose-Dateien oder der Container den Timer anhalten, die reguläre Installation mit den gewünschten Parametern ausführen und die Rolle erneut registrieren. Die Registrierung übernimmt die aktuelle lokale Konfiguration. Sie prüft keine externen Einstellungen am Reverse Proxy. Die einmal aktivierte SSH-Verlegung beim Aktualisieren nicht erneut anfordern.

## Betrieb und Wartungsfenster

Täglich um 03:00 Uhr Ortszeit mit bis zu 45 Minuten zufälliger Verzögerung. Ausgefallene Termine holt systemd nach. Beim Wechsel der Images kommt es zu einer kurzen Unterbrechung der jeweiligen Dienste. Die systemd-Timer lassen sich standortweise staffeln. Die Beispiele verwenden `sensor`. Für den Hive jeweils `hive` einsetzen.

```bash
sudo systemctl list-timers 'moneypot-update@*'
sudo systemctl start moneypot-update@sensor.service
sudo journalctl -u moneypot-update@sensor.service -n 100 --no-pager
sudo systemctl disable --now moneypot-update@sensor.timer
```

Die letzte Zeile deaktiviert künftige Starts. Einen laufenden Wechsel abwarten. Die systemd-Fehler und den freien Plattenplatz extern überwachen. Die Anwendung versendet selbst keine Meldungen über fehlgeschlagene Hostupdates. Alte Image-Tags und der Build-Cache belegen Platz. Die aktive und vorherige Version behalten.

Für eine isolierte Zone kann ein interner HTTPS-Spiegel die beiden unveränderten Dateien `moneypot.tar.gz` und `moneypot.jsonl` bereitstellen. Optional `/etc/moneypot-updates/sensor.env` oder `hive.env` mit Eigentümer root und Modus 0600 anlegen.

```ini
MP_UPDATE_URL=https://updates.example.org/moneypot
HTTPS_PROXY=https://proxy.example.org:8443
```

Ohne Spiegel lädt der Timer von den [GitHub Releases](https://github.com/FreakyLetsFail/moneypot/releases). Den Zugriff auf GitHub und die Vertrauensinformationen für Sigstore einplanen. Für den Build benötigen Docker und BuildKit eigene Freigaben bzw. einen Proxy für Registries, npm und PyPI. Der Telemetrie-Proxy und der Sensor-Key werden hierfür nicht verwendet. Niemals TLS-Prüfungen ausschalten. Der Kanal ist kein vollständig offline arbeitender Installer.

## Freigabe und Rücknahme

- Dependabot erstellt Aktualisierungsvorschläge. Die tägliche Pipeline prüft die Lockdateien, bekannte Paketrisiken und alle vier Laufzeitimages. Sie erstellt eine SPDX-Stückliste pro Image und blockiert die Freigabe bei hohen oder kritischen Grype-Treffern mit verfügbarer Korrektur. Die Imageprüfung läuft auf AMD64. Die Sensor-Funktionstests laufen auf AMD64 und ARM64. Auch ohne verfügbare Korrektur müssen Warnungen der Hersteller und betroffene Funktionen bewertet werden.
- Ein Maintainer startet in GitHub Actions **Sign pilot update** auf `main`. Der Workflow verlangt erfolgreiche Push-Prüfungen für genau diesen Commit. Nur abwärtskompatible Releases freigeben. Änderungen am Datenbankschema, am Deployment, am seccomp-Profil, an den Installern und am Update-Dienst erfordern eine gesonderte Prüfung und gegebenenfalls eine manuelle Migration.
- Der Timer prüft das Archiv vor dem Entpacken mit der [GitHub CLI](https://cli.github.com/manual/gh_attestation_verify). Die Regeln binden die Signatur an das Projekt, den Release-Workflow auf `main`, einen GitHub-gehosteten Runner und den Quellcommit. Der erste Start vertraut der angebotenen signierten Version. Danach lehnt der Dienst niedrigere Freigabenummern ab. Ein Spiegel kann Updates zurückhalten. Eine Signatur bestätigt die Herkunft. Sie schließt Fehler oder kompromittierte Maintainer nicht aus.
- Der Dienst baut die Images lokal aus den signierten Quellen. Ausschließlich der lokale Compose-Plan bestimmt Ports, Mounts und Berechtigungen. Bei Fehlern vor dem Wechsel laufen die bisherigen Container weiter. Bei einem Startfehler versucht der Dienst die vorherigen Images wiederherzustellen. Ein offener Vorgang wird beim Aufräumen oder beim nächsten Dienststart erneut aufgegriffen. Bei wiederholten Fehlern Timer deaktivieren, Journal und Container prüfen. Den Ordner mit dem Update-Zustand und die Images mit Tag `previous` erhalten.
- Vor einem Hive-Wechsel legt der Dienst eine SQLite-Kopie im Hive-Volume unter `/data/pre-update.sqlite` an. Sie wird beim nächsten Wechsel ersetzt. Die Rücknahme wechselt die Images und behält die laufenden Daten. Eine Datenbankrücksicherung erfordert eine bewusste Entscheidung, weil dabei neuere Ereignisse verloren gehen können.
- Betriebssystem, Kernel, Docker, GitHub CLI, Reverse Proxy und lokale Richtlinien über das Patchmanagement des Unternehmens pflegen. Die Update-Timer ändern weder Hostpakete noch SSH- oder Firewall-Einstellungen.
