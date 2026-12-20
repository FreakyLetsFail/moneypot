# Interne Köder in einem isolierten Netzsegment

Moneypot beobachtet, welche Geräte Kontakt zu eigens bereitgestellten Ködern aufnehmen. Ein Kontakt allein beweist keinen Angriff. Moneypot verändert weder die Erreichbarkeit der Quelle noch bestehende Regeln der Standortfirewall.

Für jeden Standort oder jedes beobachtete Segment eine eigene Linux-VM in einem freigegebenen internen Netz verwenden. Der Sensor sendet Ereignisse ausgehend über HTTPS an den Hive. Er öffnet keinen Verwaltungsport und nimmt keine Befehle vom Hive entgegen. Keine Portweiterleitung aus dem Internet einrichten.

## Was wird sichtbar?

| Dienst | Lokaler TCP-Port | Beobachtung |
| --- | ---: | --- |
| [Cowrie](https://github.com/cowrie/cowrie/tree/484021d) SSH | 2222 | Verbindung und Anmeldeversuch |
| Cowrie Telnet | 2223 | Verbindung und Anmeldeversuch |
| [OpenCanary](https://github.com/thinkst/opencanary/tree/dedc8e3) HTTP | 8080 | Anfragen und Anmeldeversuche an der simulierten Weboberfläche |
| OpenCanary MySQL | 3306 | Verbindung und Anmeldeversuch |
| OpenCanary Redis | 6379 | Vom Köder gemeldete Befehlsereignisse |

Die Kombination deckt Fernzugriffe und typische interne Dienste ab. Cowrie weist Anmeldungen ab. SFTP und SSH-Weiterleitung sind aus. Ein genehmigter Test gegen HTTP kann durch die Weiterleitung zur Anmeldeseite zwei Ereignisse auslösen. Bei Redis kann ein Verbindungsaufbau ohne Protokolldaten unbemerkt bleiben. Allgemeiner Netzverkehr und Aktivitäten auf anderen Rechnern sind für den Sensor unsichtbar.

Die Quell-IP ist die aus Sicht des Köders beobachtete Adresse. NAT, Reverse Proxys oder Docker-Bridges können sie verändern. Bei Loopback-Tests ist oft nur die Adresse einer Docker-Bridge sichtbar. Bei der Inbetriebnahme einen autorisierten Testzugriff aus dem vorgesehenen Netz mit der tatsächlichen Quell-IP vergleichen. Inventarscanner und Wartungstests bei der Auswertung berücksichtigen.

## Voraussetzungen

- Linux amd64 oder arm64, Bash, GNU Coreutils, `flock` aus util-linux, lokale [Docker Engine ab 28](https://docs.docker.com/engine/network/port-publishing/) im Rootbetrieb ohne UID-Umsetzung sowie ein aktuelles Compose-Plugin mit `--wait-timeout` und `pull --policy missing`.
- Vertrauenswürdiger, vor Änderungen geschützter Checkout. Die Dateien in `decoys/` müssen für die Container lesbar sein (Dateien 0644, Verzeichnisse 0755). Die Konfiguration enthält keine Schlüssel.
- Für Downloads und Builds bei Bedarf [Docker-Proxy](https://docs.docker.com/engine/daemon/proxy/) und BuildKit gesondert einrichten. Der beim Installer angegebene Proxy gilt für die Telemetrie.
- Pro Installation ein eigener Hive-Schlüssel, synchronisierte Uhr und ein HTTPS-Uploadhost mit gültigem Zertifikat.

## Installation und Funktionstest

1. Im Hive einen Sensor anlegen und den einmal angezeigten Schlüssel sicher übernehmen.
2. Im Projektverzeichnis `sudo ./install-sensor.sh` aufrufen. Hive-Adresse inklusive `https://`, Sensor-Key und bei Bedarf Proxy-URL und PEM-Dateipfad eingeben. Die fünf Ports sind zunächst ausschließlich an `127.0.0.1` gebunden.
3. Im Hive das letzte Empfangssignal prüfen. Mit `curl -fsSL http://127.0.0.1:8080/ -o /dev/null` ein Testereignis erzeugen und die HTTP-Anzeige im Hive kontrollieren. Der Heartbeat bestätigt die Verbindung zum Forwarder. Die lokalen Docker-Healthchecks prüfen die Listener und die Verfügbarkeit der Metadatendateien ohne Testverkehr.
4. Erst nach geprüfter Netztrennung den Installer mit `--bind` und der konkreten privaten IPv4-Adresse der Sensor-VM erneut ausführen. Er akzeptiert nur Loopback und [RFC-1918-Adressen](https://datatracker.ietf.org/doc/html/rfc1918#section-3). Keine Wildcard und keine öffentliche Adresse verwenden.

Für automatisierte Installationen je eine Zeile in geschützten Dateien angeben. Ohne `--proxy-file` verbindet sich der Sensor bei Verwendung von `--token-file` direkt. Das Beispiel prüft und speichert nur die Konfiguration. Zum Start `--no-start` weglassen.

```bash
sudo ./install-sensor.sh --hive https://ingest.example.org \
  --token-file /secure/sensor-token --proxy-file /secure/proxy-url \
  --ca /secure/ca-bundle.pem --bind 10.40.20.21 --no-start
```

Der Proxy muss CONNECT zum Hive erlauben. Eine Beispieladresse ist `https://proxy.example.org:3128`. Sonderzeichen in Zugangsdaten URL-kodieren. Bei HTTP-Proxys ist der Weg zum Proxy selbst unverschlüsselt, einschließlich etwaiger Basic-Anmeldedaten. Für den Hive ist TLS verbindlich. Ein eigenes PEM-Bundle ersetzt den Standardvertrauensspeicher und muss alle nötigen Vertrauensanker für Hive und ggf. HTTPS-Proxy enthalten. TLS-Inspektion könnte den Schlüssel offenlegen. Den Hive deshalb von der Entschlüsselung ausnehmen.

## Isolation am Standort

Die folgenden Eigenschaften müssen am Standort bereits gegeben sein. Docker-Bridges allein garantieren keine Isolation. [Veröffentlichte Docker-Ports können lokale Firewall-Regeln umgehen](https://docs.docker.com/engine/network/packet-filtering-firewalls/).

- Nur das vorgesehene interne Segment erreicht die Köder. Die Hostverwaltung liegt in einem eigenen Administrationsnetz.
- Die Köder auf `mp-cowrie` und `mp-canary` können auf eingehende Verbindungen antworten. Sie können selbst keine neuen Verbindungen zu Hostdiensten, anderen Sensoren, Produktionssystemen, Cloud-Metadaten oder ins Internet aufbauen.
- Der Forwarder auf `mp-uplink` erreicht nur den vorgesehenen Proxy oder direkt den Hive auf TCP 443 sowie die erforderliche interne DNS-Auflösung. Bei Proxybetrieb ist der Hive nicht direkt erreichbar. Auch IPv6 berücksichtigen.

## Betrieb und Datenschutz

```bash
sudo docker compose --env-file /etc/moneypot-sensor/sensor.env -f sensor.compose.yaml ps
sudo docker compose --env-file /etc/moneypot-sensor/sensor.env -f sensor.compose.yaml logs --tail 30 sensor
```

Zum Stoppen `sudo docker compose --env-file /etc/moneypot-sensor/sensor.env -f sensor.compose.yaml down` verwenden. Für Updates und neue Schlüssel den Installer mit allen Parametern erneut ausführen. `--no-start` ersetzt nur die Dateien. Erst beim Neuerstellen der Container werden Änderungen wirksam. Beim Wechsel der Sensoridentität die Queue zuerst leeren lassen. Alte Schlüssel im Hive widerrufen.

Die Ausgabemodule reduzieren Ereignisse vor dem Schreiben auf Zeit, Quell-IP, Ereignistyp, ggf. Protokoll und Zielport. Sie übernehmen keine Benutzernamen, Passwörter, URLs oder Befehlsinhalte. Die Docker-Konsolen der Köder werden nicht gespeichert. Der Forwarder erhält nur Lesezugriff auf die Metadaten. Nur er bekommt das geschützte Verzeichnis `/etc/moneypot-sensor/secrets`.

Unter `/var/lib/moneypot-sensor/{cowrie,opencanary}` rotiert pro Köder eine Datei bei 4 MiB mit einer Sicherung. Diese Größenbegrenzung ist keine zeitbasierte Löschfrist. IP-Adressen sind sowohl dort als auch in der [lokalen Warteschlange](../sensor/README.md) im Klartext enthalten. Aufbewahrung, Zugriff, Verschlüsselung und Quoten am Standort festlegen. Bei schneller Rotation oder einem Ausfall des Forwarders können ungelesene Ereignisse verloren gehen. Nach einem Upgrade von älteren Pilotversionen bestehende Rohlogs einschließlich Sicherungen gesondert prüfen und nach den lokalen Vorgaben bereinigen. Der Installer löscht keine vorhandenen Ereignisse.
